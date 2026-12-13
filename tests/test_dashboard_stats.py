"""Tests for the Overview statistics (app/services/dashboard.py and the / route)."""

import json
import re
from datetime import datetime, timezone
from pathlib import Path

import pytest

from app import create_app
from app.config import Config, MTTA_TARGET_MINUTES
from app.database.db import get_db, init_db
from app.database.seed import seed_database
from app.services.dashboard import (
    build_dashboard,
    format_age,
    format_stamp,
    incident_display_id,
)
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

SAMPLE = Path(__file__).resolve().parent.parent / "app" / "database" / "sample_security_events.csv"
NOW = datetime(2026, 12, 1, 4, 12, 30, tzinfo=timezone.utc)


def make_app(tmp_path, populated, **config):
    tmp_path.mkdir(parents=True, exist_ok=True)
    app = create_app(test_config={"DATABASE": str(tmp_path / "t.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test", **config})
    with app.app_context():
        init_db()
        seed_database()
        if populated:
            db = get_db()
            ingest_file(db, SAMPLE)
            run_detection(db)
            db.commit()
    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path, populated=True)


@pytest.fixture
def empty_app(tmp_path):
    return make_app(tmp_path, populated=False)


def stats(app, now=NOW):
    with app.app_context():
        return build_dashboard(get_db(), now=now)


def run_sql(app, sql, params=()):
    with app.app_context():
        db = get_db()
        cursor = db.execute(sql, params)
        db.commit()
        return cursor.lastrowid


_counter = iter(range(10_000))


def add_event(app, when, host="h1", source="auth"):
    n = next(_counter)
    run_sql(app, """INSERT INTO security_events (batch_id, source_line, event_time, log_source,
                    event_type, outcome, host, raw_line) VALUES (1, ?, ?, ?, 'login', 'failure', ?, 'raw')""",
            (1000 + n, when, source, host))


def add_alert(app, last, severity="low", created="2026-12-01T00:00:00Z", status="new",
              acked=None, rule="SNT-1001", risk=10, first=None, indicator=None):
    n = next(_counter)
    return run_sql(app, """INSERT INTO alerts (rule_id, dedup_key, severity, risk_score, risk_factors,
                    summary, first_event_time, last_event_time, created_at, status, acknowledged_at,
                    indicator_id) VALUES (?, ?, ?, ?, '[{"factor":"x","points":1,"detail":""}]',
                    ?, ?, ?, ?, ?, ?, ?)""",
                   (rule, f"d{n}", severity, risk, f"summary {n}", first or last, last, created,
                    status, acked, indicator))


def add_incident(app, title, severity, status="new", assigned=None, created="2026-12-01T09:00:00Z"):
    closed = ("2026-12-02T00:00:00Z", "true_positive") if status == "closed" else (None, None)
    return run_sql(app, """INSERT INTO incidents (title, summary, severity, status, assigned_to,
                    created_at, updated_at, closed_at, resolution)
                    VALUES (?, 'what happened', ?, ?, ?, ?, ?, ?, ?)""",
                   (title, severity, status, assigned, created, created, *closed))


def html(app):
    return app.test_client().get("/").get_data(as_text=True)


# ---------------------------------------------------------------- normal data

def test_sample_data_window_chart_and_kpis(app):
    s = stats(app)
    assert s["feed"]["as_of"] == "2026-11-30T10:05:00Z"
    rows = s["chart_data"]["rows"]
    assert len(rows) == 24
    assert rows[0]["start"] == "2026-11-29T11:00:00Z" and rows[-1]["start"] == "2026-11-30T10:00:00Z"
    by_hour = {r["start"][11:13]: r for r in rows if r["start"].startswith("2026-11-30")}
    assert [by_hour[h]["events"] for h in ("08", "09", "10")] == [5, 3, 2]
    assert (by_hour["08"]["high"], by_hour["09"]["critical"], by_hour["09"]["high"]) == (1, 2, 1)
    assert sum(r["events"] for r in rows) == 10

    k = s["kpis"]
    assert (k["alerts_24h"], k["events_24h"], k["hosts"], k["log_sources"]) == (4, 10, 6, 3)
    assert k["awaiting_triage"] == 4 and k["mtta_minutes"] is None
    assert k["mtta_target_minutes"] == 15
    assert s["platform_status"] == [("Data source", "sample_security_eve…", False),
                                    ("Rules enabled", "4 / 4", True)]


def test_alert_kpi_matches_chart_sum(app):
    s = stats(app)
    rows = s["chart_data"]["rows"]
    assert s["kpis"]["alerts_24h"] == sum(r[x] for r in rows for x in ("critical", "high", "medium", "low"))


def test_window_is_anchored_to_data_not_the_clock(app):
    far_future = datetime(2030, 1, 1, tzinfo=timezone.utc)
    s = stats(app, now=far_future)
    assert s["feed"]["as_of"] == "2026-11-30T10:05:00Z" and s["kpis"]["alerts_24h"] == 4
    assert s["kpis"]["oldest_waiting"].endswith(" h")           # days/hours since creation


# ---------------------------------------------------------------- chart buckets

def test_hourly_bucket_boundaries_and_zero_fill(tmp_path):
    app = make_app(tmp_path, populated=True)
    # window: 2026-11-29T11:00 .. 2026-11-30T10:59
    add_event(app, "2026-11-29T10:59:59Z")             # one second before the window: excluded
    add_event(app, "2026-11-29T11:00:00Z")             # first second of the window: bucket 0
    add_event(app, "2026-11-29T11:59:59Z")             # still bucket 0
    add_event(app, "2026-11-29T12:00:00Z")             # bucket 1
    add_alert(app, "2026-11-29T10:59:59Z", "low")      # outside
    add_alert(app, "2026-11-29T12:30:00Z", "medium")   # bucket 1
    rows = stats(app)["chart_data"]["rows"]
    assert rows[0]["events"] == 2 and rows[1]["events"] == 1
    assert rows[1]["medium"] == 1 and rows[0]["low"] == 0
    assert [r["events"] for r in rows[2:20]] == [0] * 18          # empty hours stay zero
    starts = [r["start"] for r in rows]
    assert starts == sorted(starts) and len(set(starts)) == 24
    assert stats(app)["kpis"]["events_24h"] == 10 + 3


def test_chart_json_in_page_matches_service(app):
    page = html(app)
    payload = json.loads(re.search(r'id="volume-data">(.*?)</script>', page, re.S).group(1))
    assert payload["as_of"] == "2026-11-30T10:05:00Z" and len(payload["rows"]) == 24
    assert payload["annotations"] == []


# ---------------------------------------------------------------- previous period

def test_missing_previous_period_is_not_invented(app):
    k = stats(app)["kpis"]
    assert k["alerts_prev_24h"] == 0 and k["alerts_change_pct"] is None
    page = html(app)
    assert "No alerts in previous 24 h" in page and "% vs previous 24 h" not in page


@pytest.mark.parametrize("previous, text, arrow", [
    (2, "100% vs previous 24 h", "▲"),
    (8, "50% vs previous 24 h", "▼"),
    (4, "No change vs previous 24 h", None),
])
def test_change_versus_previous_24h(tmp_path, previous, text, arrow):
    app = make_app(tmp_path, populated=True)
    for _ in range(previous):                       # previous window: 2026-11-28T11:00 .. 2026-11-29T10:59
        add_alert(app, "2026-11-29T05:00:00Z")
    k = stats(app)["kpis"]
    assert k["alerts_24h"] == 4 and k["alerts_prev_24h"] == previous
    page = html(app)
    assert text in page
    if arrow:
        assert arrow in page


# ---------------------------------------------------------------- KPIs

def test_awaiting_triage_and_oldest_waiting(tmp_path):
    app = make_app(tmp_path, populated=True)
    run_sql(app, "UPDATE alerts SET created_at = '2026-12-01T00:00:00Z'")
    run_sql(app, "UPDATE alerts SET created_at = '2026-11-30T23:00:00Z' WHERE id = 1")
    k = stats(app)["kpis"]
    assert k["awaiting_triage"] == 4 and k["oldest_waiting"] == "5 h 12 min"   # 23:00 -> 04:12:30
    run_sql(app, "UPDATE alerts SET status = 'triaged', acknowledged_at = '2026-12-01T01:00:00Z' WHERE id = 1")
    k = stats(app)["kpis"]
    assert k["awaiting_triage"] == 3 and k["oldest_waiting"] == "4 h 12 min"   # oldest 'new' is now 00:00


def test_no_waiting_alerts_message(tmp_path):
    app = make_app(tmp_path, populated=True)
    run_sql(app, "UPDATE alerts SET status = 'triaged', acknowledged_at = '2026-12-09T00:00:00Z'")
    k = stats(app)["kpis"]
    assert k["awaiting_triage"] == 0 and k["oldest_waiting"] is None
    assert "No alerts waiting" in html(app)


def test_mtta_is_a_real_median_or_nothing(tmp_path):
    app = make_app(tmp_path, populated=True)
    assert stats(app)["kpis"]["mtta_minutes"] is None
    assert "No acknowledged alerts yet" in html(app)
    # 5, 10 and 30 minutes -> median 10
    for minutes in (5, 10, 30):
        add_alert(app, "2026-11-30T10:00:00Z", status="triaged", created="2026-12-01T00:00:00Z",
                  acked=f"2026-12-01T00:{minutes:02d}:00Z")
    assert stats(app)["kpis"]["mtta_minutes"] == 10
    page = html(app)
    assert re.search(r'metric-value">10<span class="metric-unit"> min', page)
    run_sql(app, "UPDATE alerts SET acknowledged_at = '2026-12-01T00:20:00Z' WHERE acknowledged_at = '2026-12-01T00:30:00Z'")
    assert stats(app)["kpis"]["mtta_minutes"] == 10            # 5, 10, 20


def test_mtta_even_count_rounds_median(tmp_path):
    app = make_app(tmp_path, populated=False)
    run_sql(app, "INSERT INTO ingestion_batches (source_name, file_sha256) VALUES ('f', ?)", ("a" * 64,))
    for minutes in (10, 20):
        add_alert(app, "2026-11-30T10:00:00Z", status="triaged",
                  acked=f"2026-12-01T00:{minutes:02d}:00Z")
    assert stats(app)["kpis"]["mtta_minutes"] == 15


def test_mtta_never_goes_negative(tmp_path):
    app = make_app(tmp_path, populated=False)
    add_alert(app, "2026-11-30T10:00:00Z", status="triaged", created="2026-12-01T00:10:00Z",
              acked="2026-12-01T00:05:00Z")                 # acknowledged "before" creation: bad data
    assert stats(app)["kpis"]["mtta_minutes"] == 0


def test_mtta_target_is_a_policy_constant(tmp_path):
    assert MTTA_TARGET_MINUTES == 15 and Config.MTTA_TARGET_MINUTES == 15
    default_app = make_app(tmp_path / "default", populated=True)
    assert "target ≤ 15 min" in html(default_app)
    custom_app = make_app(tmp_path / "custom", populated=True, MTTA_TARGET_MINUTES=20)
    assert "target ≤ 20 min" in html(custom_app)


# ---------------------------------------------------------------- incidents

def test_no_incidents_is_an_honest_empty_state(app):
    s = stats(app)
    assert s["open_incident_total"] == 0 and s["priority"] is None and s["incidents"] == []
    page = html(app)
    assert "No open incidents" in page and "None open" in page
    assert "Other open incidents" not in page and 'class="priority"' not in page


def test_incidents_counts_priority_and_annotation(app):
    a1 = add_alert(app, "2026-11-30T08:08:00Z", "high", risk=70, first="2026-11-30T08:00:00Z")
    a2 = add_alert(app, "2026-11-30T09:10:00Z", "critical", risk=92, rule="SNT-1003")
    crit = add_incident(app, "Exfiltration from server-02", "critical", "investigating", "J. Doe")
    high = add_incident(app, "Brute force on admin", "high")
    add_incident(app, "Old one", "critical", "closed")
    run_sql(app, "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?), (?, ?)", (crit, a2, high, a1))

    s = stats(app)
    assert s["open_incident_total"] == 2
    assert s["open_by_severity"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}
    p = s["priority"]
    assert p["id"] == "INC-2026-%04d" % crit and p["title"] == "Exfiltration from server-02"
    assert (p["owner"], p["alerts"], p["risk"], p["status"]) == ("J. Doe", 1, 92, "Investigating")
    assert [i["id"] for i in s["incidents"]] == ["INC-2026-%04d" % high]
    assert s["incidents"][0]["owner"] == "Unassigned"
    stages = dict(p["stages"])
    assert stages["Exfiltration"] is True and stages["Credential access"] is False
    notes = s["chart_data"]["annotations"]
    assert {n["id"] for n in notes} == {"INC-2026-%04d" % crit, "INC-2026-%04d" % high}
    assert {n["start"] for n in notes} == {"2026-11-30T09:00:00Z", "2026-11-30T08:00:00Z"}

    page = html(app)
    assert "Exfiltration from server-02" in page and "Other open incidents" in page
    assert "Old one" not in page                       # closed incidents are not open
    assert re.search(r'metric-value">2</dd>\s*<dd class="metric-note"><span class="txt-sev is-critical">1 critical', page)


# ---------------------------------------------------------------- activity

def test_activity_is_real_newest_first_with_dates_for_older_days(tmp_path):
    app = make_app(tmp_path, populated=False)
    run_sql(app, """INSERT INTO ingestion_batches (source_name, file_sha256, status, rows_total, rows_accepted,
                    started_at, completed_at) VALUES ('seed.csv', ?, 'completed', 3, 3,
                    '2026-12-09T08:00:00Z', '2026-12-09T09:00:00Z')""", ("b" * 64,))
    add_event(app, "2026-11-30T10:00:00Z")
    add_alert(app, "2026-11-30T10:00:00Z", "high", created="2026-12-09T10:00:00Z")
    add_alert(app, "2026-11-30T10:00:00Z", "low", created="2026-12-08T23:30:00Z", indicator=1)
    items = stats(app)["activity"]
    assert [i["iso"] for i in items] == sorted((i["iso"] for i in items), reverse=True)
    labels = {i["kind"]: i["label"] for i in items}
    assert labels["detection"] == "10:00"                      # newest day: time only
    assert labels["intel"] == "Dec 08 23:30"                   # older day: date + time
    assert any(i["kind"] == "automation" and "seed.csv" in i["text"] for i in items)
    assert any(i["kind"] == "intel" and "TI-0001" in i["text"] for i in items)
    assert len(items) <= 9


def test_activity_keeps_the_newest_items_when_there_are_many(tmp_path):
    app = make_app(tmp_path, populated=False)
    run_sql(app, "INSERT INTO ingestion_batches (source_name, file_sha256) VALUES ('f', ?)", ("c" * 64,))
    add_event(app, "2026-11-30T10:00:00Z")
    for day in range(1, 13):
        add_alert(app, "2026-11-30T10:00:00Z", created=f"2026-12-{day:02d}T08:00:00Z")
    isos = [i["iso"] for i in stats(app)["activity"]]
    assert isos == [f"2026-12-{day:02d}T08:00:00Z" for day in range(12, 3, -1)]     # newest 9


def test_incident_notes_appear_as_analyst_activity(app):
    inc = add_incident(app, "Case", "high")
    run_sql(app, "INSERT INTO incident_notes (incident_id, author, note_type, body, created_at) "
                 "VALUES (?, 'sam', 'comment', 'Looked at the logs', '2099-01-01T00:00:00Z')", (inc,))
    top = stats(app)["activity"][0]
    assert top["kind"] == "analyst" and top["text"].startswith("sam on INC-2026-")


def test_activity_never_contains_demo_entries(app):
    text = " ".join(i["text"] for i in stats(app)["activity"])
    for demo in ("S. Okafor", "m.haddad", "web-app-03", "db-prod-01", "TI-0019"):
        assert demo not in text


# ---------------------------------------------------------------- empty database

def test_empty_database_statistics(empty_app):
    s = stats(empty_app)
    assert s["feed"]["as_of"] is None and s["chart_data"] is None
    k = s["kpis"]
    assert (k["alerts_24h"], k["events_24h"], k["hosts"], k["awaiting_triage"], k["mtta_minutes"]) == \
        (None, 0, 0, 0, None)
    assert s["open_incident_total"] == 0 and s["priority"] is None and s["activity"] == []
    assert s["platform_status"] == [("Data source", "No data imported yet", False),
                                    ("Rules enabled", "4 / 4", True)]


def test_empty_database_page_shows_honest_empty_states(empty_app):
    response = empty_app.test_client().get("/")
    page = response.get_data(as_text=True)
    assert response.status_code == 200
    for text in ("No events ingested yet", "No alerts yet", "No open incidents", "No activity yet",
                 "No data window yet", "from imported security logs"):
        assert text in page
    assert 'id="volume-data"' not in page and 'id="alert-table"' not in page


# ---------------------------------------------------------------- page-level guarantees

def test_no_demo_values_remain(app):
    page = html(app)
    for demo in ("m.haddad", "S. Okafor", "Tier 2", "46,470", "INC-2026-0142", "INC-2026-0144",
                 "41 assets", "monitored assets", "26 / 26", "20261128", "Synthetic generator",
                 "4 h 12 min", "vpn-gw-02", "db-prod-01"):
        assert demo not in page, demo
    assert 'class="user-chip"' not in page


def test_wording_and_data_timestamp(app):
    page = html(app)
    assert "across 6 observed hosts" in page and "6 observed hosts · 3 log sources" in page
    # The old "data as of" label implied the clock time; it is now a genuine
    # "Last refreshed" stamp (see tests/test_overview_refresh.py) and the window is labelled.
    assert "data as of" not in page and "Synthetic feed" not in page
    assert "Event data window: 2026-11-29 11:00 → 2026-11-30 10:05 UTC" in page


def test_sidebar_badges_are_real(app):
    page = html(app)
    alerts_link = re.search(r'<a class="nav-link" href="/alerts".*?</a>', page, re.S).group(0)
    assert 'nav-badge">4<' in alerts_link
    incidents_link = re.search(r'<a class="nav-link" href="#"[^>]*>(?:(?!</a>).)*Incidents.*?</a>', page, re.S)
    assert incidents_link is None or "nav-badge" not in incidents_link.group(0)


def test_risk_factor_points_are_signed_correctly(app):
    factors = ('[{"factor":"up","points":15,"detail":""},{"factor":"down","points":-5,"detail":""},'
               '{"factor":"none","points":0,"detail":""},{"factor":"odd","points":null,"detail":""}]')
    run_sql(app, "UPDATE alerts SET risk_factors = ? WHERE id = 1", (factors,))
    page = html(app)
    detail = re.search(r'id="detail-ALT-00001".*?</tbody>', page, re.S).group(0)
    values = re.findall(r'<li><span>(\w+)</span><span class="mono">([^<]*)</span>', detail)
    assert values[:4] == [("up", "+15"), ("down", "-5"), ("none", "0"), ("odd", "0")]
    assert "+-" not in page


def test_alerts_page_still_works(app):
    response = app.test_client().get("/alerts")
    assert response.status_code == 200
    assert response.get_data(as_text=True).count('<tbody class="alert"') == 4


# ---------------------------------------------------------------- helpers

@pytest.mark.parametrize("seconds, text", [
    (0, "under 1 min"), (59, "under 1 min"), (60, "1 min"), (3599, "59 min"),
    (3600, "1 h 0 min"), (15120, "4 h 12 min"), (86400, "1 d 0 h"), (270000, "3 d 3 h"), (-50, "under 1 min"),
])
def test_format_age(seconds, text):
    from datetime import timedelta
    assert format_age(timedelta(seconds=seconds)) == text


def test_format_stamp_and_display_id():
    assert format_stamp("2026-12-09T10:05:00Z", "2026-12-09") == "10:05"
    assert format_stamp("2026-12-08T23:30:00Z", "2026-12-09") == "Dec 08 23:30"
    assert format_stamp("2026-12-08T23:30:00Z", None) == "23:30"
    assert incident_display_id(42, "2026-05-01T00:00:00Z") == "INC-2026-0042"


# --------------------------------------------------------------------------- #
# Route / template / service contract
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("fixture_name", ["app", "empty_app"])
def test_overview_route_renders_and_passes_the_full_service_context(request, fixture_name):
    """GET / must render, and the route must hand the template everything
    build_dashboard() returns (a missing 'kpis' once broke 22 tests)."""
    from flask import template_rendered

    flask_app = request.getfixturevalue(fixture_name)
    captured = []

    def record(sender, template, context, **extra):
        captured.append((template.name, context))

    template_rendered.connect(record, flask_app)
    try:
        response = flask_app.test_client().get("/")
    finally:
        template_rendered.disconnect(record, flask_app)

    assert response.status_code == 200
    context = next(ctx for name, ctx in captured if name == "dashboard.html")

    with flask_app.app_context():
        expected_keys = set(build_dashboard(get_db()))
    assert expected_keys <= set(context), expected_keys - set(context)
    assert "kpis" in context and "alerts_24h" in context["kpis"]