"""Tests for the Reports section (run: python -m pytest)."""

import ast
import csv
import html
import io
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db, init_db
from app.database.seed import seed_database
from app.services import intel as intel_service
from app.services import reports as svc
from app.services.dashboard import build_dashboard
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "app" / "database" / "sample_security_events.csv"
SLUGS = [r["slug"] for r in svc.CATALOG]
NOW = datetime(2026, 6, 15, 12, 0, 0, tzinfo=timezone.utc)
BOM = b"\xef\xbb\xbf"


def make_app(tmp_path, events=False, detect=False, seed=True, name="t.sqlite"):
    app = create_app(test_config={"DATABASE": str(tmp_path / name), "TESTING": True, "SECRET_KEY": "test"})
    with app.app_context():
        init_db()
        if seed:
            seed_database()
        db = get_db()
        if events:
            ingest_file(db, SAMPLE)
        if events and detect:
            run_detection(db)
        db.commit()
    return app


@pytest.fixture
def app(tmp_path):
    """Rules and indicators only; every test adds the records it needs, with known dates."""
    return make_app(tmp_path)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def sample_app(tmp_path):
    return make_app(tmp_path, events=True, detect=True, name="sample.sqlite")


@pytest.fixture
def blank_app(tmp_path):
    return make_app(tmp_path, seed=False, name="blank.sqlite")


# ----------------------------------------------------------------------------- data helpers

def run(app, query, *params):
    with app.app_context():
        db = get_db()
        cur = db.execute(query, params)
        rows = cur.fetchall()
        db.commit()
        return rows if rows else cur.lastrowid


def scalar(app, query, *params):
    with app.app_context():
        return get_db().execute(query, params).fetchone()[0]


_dedup = iter(range(1, 10_000_000))


def add_alert(app, first="2026-03-10T10:00:00Z", rule="SNT-1001", severity="high", risk=70, status="new",
              acked=None, created=None, src_ip=None, username=None, host=None, indicator=None, summary="s",
              last=None):
    if status != "new" and acked is None:
        acked = first
    return run(
        app,
        """INSERT INTO alerts (rule_id, dedup_key, severity, risk_score, risk_factors, summary, src_ip, username,
                               host, indicator_id, first_event_time, last_event_time, status, acknowledged_at,
                               created_at)
           VALUES (?, ?, ?, ?, '[{"factor":"x"}]', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        rule, f"k{next(_dedup)}", severity, risk, summary, src_ip, username, host, indicator, first,
        last or first, status, acked, created or first)


def add_incident(app, created="2026-03-10T11:00:00Z", status="new", resolution=None, closed=None, assignee=None,
                 title="Incident", severity="high", alerts=(), summary=""):
    if status == "closed" and closed is None:
        closed = created
    iid = run(
        app,
        """INSERT INTO incidents (title, summary, severity, status, assigned_to, resolution, closed_at, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
        title, summary, severity, status, assignee, resolution, closed, created)
    for alert_id in alerts:
        run(app, "INSERT INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)", iid, alert_id)
    return iid


def add_batch(app, started="2026-03-10T09:00:00Z", status="completed", total=10, accepted=10, rejected=0,
              name="file.csv", reason=None):
    if status == "failed":
        total = accepted = rejected = 0
        reason = reason or "unreadable"
    completed = None if status == "processing" else started
    n = scalar(app, "SELECT COUNT(*) FROM ingestion_batches") + 1
    return run(
        app,
        """INSERT INTO ingestion_batches (source_name, file_sha256, status, rows_total, rows_accepted, rows_rejected,
                                          failure_reason, started_at, completed_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        name, f"{n:064x}", status, total, accepted, rejected, reason, started, completed)


def add_event(app, batch, line, time="2026-03-10T09:30:00Z", source="auth", outcome="success", raw="raw",
              truth=None, **cols):
    fields = {"batch_id": batch, "source_line": line, "event_time": time, "log_source": source,
              "event_type": "x", "outcome": outcome, "raw_line": raw, "ground_truth_label": truth, **cols}
    return run(app, f"INSERT INTO security_events ({', '.join(fields)}) VALUES ({', '.join('?' * len(fields))})",
               *fields.values())


def period(app, **args):
    with app.app_context():
        return svc.parse_period(args, get_db())


def build(app, slug, now=NOW, **args):
    with app.app_context():
        db = get_db()
        return svc.build_report(db, slug, svc.parse_period(args, db), now)


def fig(report, key):
    groups = [g["figures"] for g in report["groups"]]
    for items in [report["figures"], *groups]:
        for f in items:
            if f["key"] == key:
                return f
    raise KeyError(key)


def section(report, key):
    return next(s for s in report["sections"] if s["key"] == key)


def text(resp):
    return html.unescape(resp.get_data(as_text=True))


def parse_csv(resp):
    raw = resp.get_data()
    assert raw.startswith(BOM)
    return list(csv.reader(io.StringIO(raw.decode("utf-8-sig"), newline="")))


def snapshot(app):
    with app.app_context():
        return list(get_db().iterdump())


# ----------------------------------------------------------------------------- catalogue & navigation

def test_catalogue_lists_all_six_reports_with_view_and_csv_links(client):
    resp = client.get("/reports")
    body = text(resp)
    assert resp.status_code == 200 and len(SLUGS) == 6
    for r in svc.CATALOG:
        assert r["title"] in body
        assert f'href="/reports/{r["slug"]}"' in body and f'href="/reports/{r["slug"]}.csv"' in body


def test_sidebar_reports_link_is_real_and_active(client):
    body = client.get("/reports").get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/reports"[^>]*>', body).group(0)
    assert 'aria-current="page"' in link and "data-planned" not in link
    assert "data-planned" not in body                    # Reports was the last planned item
    for url in ("/", "/alerts", "/events", "/incidents", "/ingestion", "/rules", "/threat-intel"):
        assert 'href="/reports"' in client.get(url).get_data(as_text=True)


def test_all_existing_pages_still_render(client):
    for url in ("/", "/alerts", "/events", "/incidents", "/ingestion", "/rules", "/threat-intel", "/threat-intel/new"):
        assert client.get(url).status_code == 200, url


@pytest.mark.parametrize("slug", SLUGS)
def test_every_report_and_csv_renders_on_an_empty_database(blank_app, slug):
    client = blank_app.test_client()
    resp = client.get(f"/reports/{slug}")
    assert resp.status_code == 200 and "Traceback" not in resp.get_data(as_text=True)
    csv_resp = client.get(f"/reports/{slug}.csv")
    assert csv_resp.status_code == 200 and csv_resp.get_data().startswith(BOM)


@pytest.mark.parametrize("slug", SLUGS)
def test_every_report_renders_on_real_sample_data(sample_app, slug):
    client = sample_app.test_client()
    assert client.get(f"/reports/{slug}").status_code == 200
    rows = parse_csv(client.get(f"/reports/{slug}.csv"))
    minimum = 1 if slug == "incident-report" else 2          # the sample data has no incidents: header only
    assert len(rows) >= minimum and "ground_truth" not in " ".join(rows[0]).lower()


@pytest.mark.parametrize("path", ["/reports/nope", "/reports/nope.csv", "/reports/ALERT-SUMMARY", "/reports/..%2f"])
def test_unknown_reports_are_404(client, path):
    resp = client.get(path)
    assert resp.status_code == 404


def test_unknown_report_shows_a_not_found_state(client):
    assert "Report not found" in client.get("/reports/nope").get_data(as_text=True)


def test_csv_route_is_not_swallowed_by_the_html_route(client):
    assert client.get("/reports/alert-summary.csv").headers["Content-Type"].startswith("text/csv")
    assert client.get("/reports/alert-summary").headers["Content-Type"].startswith("text/html")


def test_report_page_links_back_to_the_catalogue(client):
    body = client.get("/reports/alert-summary?from=2026-01-01&to=2026-02-01").get_data(as_text=True)
    assert 'href="/reports?from=2026-01-01&amp;to=2026-02-01"' in body and "Back to reports" in body


# ----------------------------------------------------------------------------- reporting period

def test_default_period_is_the_date_range_in_the_database(app):
    add_alert(app, first="2026-03-05T10:00:00Z")
    add_incident(app, created="2026-03-09T01:00:00Z")
    p = period(app)
    assert (p.date_from, p.date_to) == ("2026-03-05", "2026-03-09")
    assert p.start == "2026-03-05T00:00:00Z" and p.end == "2026-03-10T00:00:00Z"
    assert not p.custom and p.as_args() == {} and p.notices == []


def test_default_period_considers_alerts_incidents_batches_and_events(app):
    batch = add_batch(app, started="2026-01-02T00:00:00Z")
    add_event(app, batch, 1, time="2025-12-30T23:00:00Z")
    add_alert(app, first="2026-02-01T00:00:00Z")
    add_incident(app, created="2026-04-04T00:00:00Z")
    assert (period(app).date_from, period(app).date_to) == ("2025-12-30", "2026-04-04")


def test_default_period_is_not_the_last_30_days(app):
    add_alert(app, first="2024-01-01T10:00:00Z")
    p = period(app)
    assert p.date_from == p.date_to == "2024-01-01"
    assert fig(build(app, "alert-summary"), "total")["raw"] == 1             # old data is still reported


def test_empty_database_has_no_period_and_no_bound(blank_app):
    p = period(blank_app)
    assert p.date_from is None and p.start is None and p.end is None
    assert p.label == "No dated records in the database" and not p.has_data_range
    body = text(blank_app.test_client().get("/reports"))
    assert "holds no dated records yet" in body


def test_from_and_to_are_inclusive_to_the_second(app):
    add_alert(app, first="2026-03-09T23:59:59Z")
    add_alert(app, first="2026-03-10T00:00:00Z")
    add_alert(app, first="2026-03-10T23:59:59Z")
    add_alert(app, first="2026-03-11T00:00:00Z")
    assert fig(build(app, "alert-summary", **{"from": "2026-03-10", "to": "2026-03-10"}), "total")["raw"] == 2
    assert fig(build(app, "alert-summary", **{"from": "2026-03-10"}), "total")["raw"] == 3
    assert fig(build(app, "alert-summary", **{"to": "2026-03-09"}), "total")["raw"] == 1
    assert fig(build(app, "alert-summary"), "total")["raw"] == 4


@pytest.mark.parametrize("bad", ["abc", "2026-13-01", "2026-02-30", "26-01-01", "2026/01/01", "2026-1-1",
                                 "2026-01-01\r\nX: y", "'; DROP TABLE alerts;--", "../../etc/passwd"])
def test_invalid_dates_are_ignored_with_a_notice(app, bad):
    add_alert(app)
    p = period(app, **{"from": bad})
    assert any("invalid 'from' date" in n for n in p.notices)
    assert p.date_from == "2026-03-10" and p.arg_from == ""          # fell back to the data range
    assert scalar(app, "SELECT COUNT(*) FROM alerts") == 1


def test_from_after_to_is_rejected_and_defaults_return(app):
    add_alert(app, first="2026-03-01T00:00:00Z")
    add_alert(app, first="2026-03-20T00:00:00Z")
    p = period(app, **{"from": "2026-03-15", "to": "2026-03-05"})
    assert any("'from' is after 'to'" in n for n in p.notices)
    assert (p.date_from, p.date_to) == ("2026-03-01", "2026-03-20") and p.as_args() == {}


def test_one_sided_range_after_the_data_end_is_rejected(app):
    add_alert(app, first="2026-03-01T00:00:00Z")
    p = period(app, **{"from": "2026-04-01"})
    assert any("after 'to'" in n for n in p.notices) and p.date_to == "2026-03-01"


def test_invalid_period_notice_is_shown_on_pages(client, app):
    add_alert(app)
    assert "Ignored an invalid 'from' date" in text(client.get("/reports?from=nope"))
    assert "Ignored an invalid 'to' date" in text(client.get("/reports/alert-summary?to=nope"))


def test_period_is_shown_in_utc_on_the_catalogue_and_reports(app, client):
    add_alert(app)
    body = text(client.get("/reports?from=2026-03-01&to=2026-03-31"))
    assert "2026-03-01 to 2026-03-31 (UTC, both days included)" in body and "From (UTC)" in body
    body = text(client.get("/reports/alert-summary?from=2026-03-01&to=2026-03-31"))
    assert "2026-03-01 to 2026-03-31 (UTC" in body and "UTC" in body.split("Generated")[1][:60]


def test_period_is_carried_into_links_only_when_chosen(client, app):
    add_alert(app)
    plain = client.get("/reports").get_data(as_text=True)
    assert 'href="/reports/alert-summary"' in plain and "from=" not in plain.split("Available reports")[1]
    chosen = client.get("/reports?from=2026-03-01&to=2026-03-31").get_data(as_text=True)
    assert 'href="/reports/alert-summary?from=2026-03-01&amp;to=2026-03-31"' in chosen
    assert 'href="/reports/alert-summary.csv?from=2026-03-01&amp;to=2026-03-31"' in chosen


def test_each_report_filters_on_its_documented_timestamp(app):
    inside, outside = "2026-03-10T12:00:00Z", "2026-05-10T12:00:00Z"
    add_alert(app, first=inside, created=outside)                  # alerts: first_event_time, not created_at
    add_alert(app, first=outside, created=inside)
    add_incident(app, created=inside)
    add_incident(app, created=outside)
    add_batch(app, started=inside)
    add_batch(app, started=outside)
    args = {"from": "2026-03-01", "to": "2026-03-31"}
    assert fig(build(app, "alert-summary", **args), "total")["raw"] == 1
    assert fig(build(app, "incident-report", **args), "created")["raw"] == 1
    assert fig(build(app, "ingestion-quality", **args), "imports")["raw"] == 1
    assert "first_event_time" in build(app, "alert-summary")["basis"]
    assert "created_at" in build(app, "incident-report")["basis"]
    assert "started_at" in build(app, "ingestion-quality")["basis"]
    assert "snapshot" in build(app, "rule-performance")["basis"]
    assert "snapshot" in build(app, "threat-intelligence")["basis"]


# ----------------------------------------------------------------------------- alert summary

@pytest.fixture
def alerts_app(app):
    add_alert(app, first="2026-03-10T08:00:00Z", rule="SNT-1001", severity="high", risk=75, status="triaged",
              acked="2026-03-10T08:10:00Z", created="2026-03-10T08:00:00Z", src_ip="203.0.113.10", username="admin",
              host="server-01")
    add_alert(app, first="2026-03-10T09:00:00Z", rule="SNT-1001", severity="high", risk=65, src_ip="203.0.113.10")
    add_alert(app, first="2026-03-10T10:00:00Z", rule="SNT-1002", severity="medium", risk=45, status="triaged",
              acked="2026-03-10T10:30:00Z", created="2026-03-10T10:00:00Z", src_ip="198.51.100.9", host="server-01")
    add_alert(app, first="2026-03-10T11:00:00Z", rule="SNT-1003", severity="critical", risk=90)
    return app


def test_alert_summary_counts_come_from_the_database(alerts_app):
    r = build(alerts_app, "alert-summary")
    assert fig(r, "total")["raw"] == 4
    assert fig(r, "acknowledged")["raw"] == (2, 4) and fig(r, "acknowledged")["value"] == "2 of 4"
    assert fig(r, "awaiting")["raw"] == 2
    assert fig(r, "max_risk")["raw"] == 90
    assert {row[0]: row[1] for row in section(r, "severity")["rows"]} == {"Critical": 1, "High": 2, "Medium": 1, "Low": 0}
    assert {row[0]: row[1] for row in section(r, "status")["rows"]} == {
        "New": 2, "Triaged": 2, "Suppressed": 0, "False positive": 0}
    rules = {row[0]["id"]: (row[3], row[4]) for row in section(r, "rules")["rows"]}
    assert rules == {"SNT-1001": (2, 1), "SNT-1002": (1, 0), "SNT-1003": (1, 1)}


def test_alert_summary_top_sources(alerts_app):
    r = build(alerts_app, "alert-summary")
    assert section(r, "src_ip")["rows"][0] == ["203.0.113.10", 2, 75]
    assert [row[0] for row in section(r, "src_ip")["rows"]] == ["203.0.113.10", "198.51.100.9"]
    assert section(r, "host")["rows"][0][:2] == ["server-01", 2]
    assert [row[0] for row in section(r, "username")["rows"]] == ["admin"]       # NULL users are not listed


def test_alert_summary_mtta_is_the_median_of_acknowledged_alerts(alerts_app):
    f = fig(build(alerts_app, "alert-summary"), "mtta")
    assert f["raw"] == 20 and f["value"] == "20 min" and "2 acknowledged" in f["note"]     # median(10, 30)


def test_mtta_matches_the_overview_kpi(sample_app):
    run(sample_app, "UPDATE alerts SET status = 'triaged', acknowledged_at = '2026-12-12T10:00:00Z', "
                    "created_at = '2026-12-12T09:50:00Z' WHERE id = 1")
    run(sample_app, "UPDATE alerts SET status = 'triaged', acknowledged_at = '2026-12-12T10:30:00Z', "
                    "created_at = '2026-12-12T10:00:00Z' WHERE id = 2")
    run(sample_app, "UPDATE alerts SET status = 'triaged', acknowledged_at = '2026-12-12T10:07:00Z', "
                    "created_at = '2026-12-12T10:00:00Z' WHERE id = 3")
    with sample_app.app_context():
        db = get_db()
        overview = build_dashboard(db)["kpis"]["mtta_minutes"]
        period_ = svc.parse_period({}, db)
        report = svc.build_report(db, "alert-summary", period_, NOW)
    assert overview == 10 and fig(report, "mtta")["raw"] == overview


def test_mtta_agrees_with_the_overview_when_nothing_is_acknowledged(sample_app):
    with sample_app.app_context():
        db = get_db()
        assert build_dashboard(db)["kpis"]["mtta_minutes"] is None
        assert fig(svc.build_report(db, "alert-summary", svc.parse_period({}, db), NOW), "mtta")["raw"] is None


def test_zero_alerts_is_unavailable_not_zero_percent(app):
    add_incident(app)                                                  # a dated record, but no alert
    r = build(app, "alert-summary")
    assert fig(r, "total")["raw"] == 0 and fig(r, "total")["value"] == "0"
    for key in ("acknowledged", "in_incident", "mtta", "max_risk"):
        assert fig(r, key)["raw"] is None and fig(r, key)["value"] == "—", key
    assert "No alerts were raised in this period." == r["empty_message"]
    assert section(r, "severity")["rows"] == [] and "No alerts in this period" in section(r, "severity")["empty"]


def test_zero_is_a_real_zero_when_alerts_exist(alerts_app):
    run(alerts_app, "UPDATE alerts SET status = 'triaged', acknowledged_at = created_at WHERE status = 'new'")
    f = fig(build(alerts_app, "alert-summary"), "awaiting")
    assert f["raw"] == 0 and f["value"] == "0"


def test_alerts_in_an_incident_ratio(alerts_app):
    add_incident(alerts_app, alerts=[1, 2])
    f = fig(build(alerts_app, "alert-summary"), "in_incident")
    assert f["raw"] == (2, 4) and f["value"] == "2 of 4"


def test_alert_summary_page_renders_the_figures_and_tables(alerts_app):
    body = text(alerts_app.test_client().get("/reports/alert-summary"))
    assert 'data-figure="total"' in body and "Alerts by severity" in body and "203.0.113.10" in body
    assert "2 of 4" in body and "20 min" in body and "Alerts by detection rule" in body


# ----------------------------------------------------------------------------- incident report

@pytest.fixture
def incident_app(app):
    a = [add_alert(app, first=f"2026-03-1{n}T08:00:00Z") for n in range(1, 8)]
    add_incident(app, created="2026-03-10T08:00:00Z", status="closed", resolution="false_positive",
                 closed="2026-03-10T10:00:00Z", assignee="Sara", severity="low", alerts=[a[0]])
    add_incident(app, created="2026-03-10T09:00:00Z", status="closed", resolution="true_positive",
                 closed="2026-03-10T09:30:00Z", assignee="Sara", severity="high", alerts=[a[1]])
    add_incident(app, created="2026-03-10T10:00:00Z", status="closed", resolution="benign_activity",
                 closed="2026-03-10T13:00:00Z", assignee="Omar", severity="medium", alerts=[a[2]])
    add_incident(app, created="2026-03-10T11:00:00Z", status="closed", resolution="duplicate",
                 closed="2026-03-10T11:05:00Z", assignee="Omar", severity="low", alerts=[a[3]])
    add_incident(app, created="2026-03-11T08:00:00Z", status="investigating", assignee="Sara", severity="critical",
                 title="Open one", alerts=[a[4]])
    add_incident(app, created="2026-03-09T08:00:00Z", status="new", title="Oldest open", alerts=[a[5]])
    return app


def test_incident_report_counts(incident_app):
    r = build(incident_app, "incident-report")
    assert fig(r, "created")["raw"] == 6
    assert fig(r, "open")["value"] == "2 of 6" and fig(r, "closed")["value"] == "4 of 6"
    assert fig(r, "unassigned_open")["raw"] == 1 and fig(r, "linked_alerts")["raw"] == 6
    assert {row[0]: row[1] for row in section(r, "status")["rows"]} == {
        "Open": 1, "In progress": 1, "Contained": 0, "Resolved": 4}
    assert {row[0]: row[1] for row in section(r, "severity")["rows"]} == {"Critical": 1, "High": 2, "Medium": 1, "Low": 2}
    assert {row[0]: row[1] for row in section(r, "resolution")["rows"]} == {
        "True positive": 1, "False positive": 1, "Benign activity": 1, "Duplicate": 1}


def test_incident_median_time_to_resolve(incident_app):
    f = fig(build(incident_app, "incident-report"), "mttr")       # 120, 30, 180, 5 minutes -> median 75
    assert f["raw"] == 75 and f["value"] == "1 h 15 min" and "4 resolved" in f["note"]


def test_incident_false_positive_ratio_uses_verdicts_only(incident_app):
    f = fig(build(incident_app, "incident-report"), "false_positives")
    assert f["raw"] == (1, 3) and f["value"] == "1 of 3" and "small sample" in f["note"]    # duplicate and open excluded


def test_incident_open_list_is_oldest_first_with_age_to_generation_time(incident_app):
    rows = section(build(incident_app, "incident-report"), "open")["rows"]
    assert [r[1] for r in rows] == ["Oldest open", "Open one"]
    assert rows[0][0] == {"text": "INC-2026-%04d" % rows[0][0]["id"], "link": "incident", "id": rows[0][0]["id"]}
    assert rows[0][4] == "Unassigned" and rows[0][6] == "98 d 4 h"


def test_incident_workload_by_assignee(incident_app):
    rows = section(build(incident_app, "incident-report"), "workload")["rows"]
    assert rows == [["Sara", 3, 1, 2], ["Omar", 2, 0, 2], ["Unassigned", 1, 1, 0]]


def test_incident_cohort_respects_the_period(incident_app):
    r = build(incident_app, "incident-report", **{"from": "2026-03-11", "to": "2026-03-11"})
    assert fig(r, "created")["raw"] == 1 and fig(r, "closed")["raw"] == (0, 1)


def test_no_incidents_gives_unavailable_figures_and_empty_states(app):
    add_alert(app)
    r = build(app, "incident-report")
    assert fig(r, "created")["raw"] == 0
    for key in ("open", "closed", "mttr", "unassigned_open", "linked_alerts", "false_positives"):
        assert fig(r, key)["raw"] is None and fig(r, key)["value"] == "—", key
    assert r["empty_message"] == "No incidents were created in this period."
    assert "No open incidents" in section(r, "open")["empty"]


def test_all_incidents_open_has_no_resolution_table_or_mttr(app):
    add_incident(app)
    r = build(app, "incident-report")
    assert fig(r, "mttr")["raw"] is None and "has been resolved" in fig(r, "mttr")["note"]
    assert section(r, "resolution")["rows"] == []


def test_incident_page_links_to_incidents(incident_app):
    body = text(incident_app.test_client().get("/reports/incident-report"))
    assert re.search(r'href="/incidents/\d+">INC-2026-\d{4}</a>', body) and "Workload by assignee" in body


# ----------------------------------------------------------------------------- rule performance

def test_rule_performance_lists_every_rule_with_period_counts(alerts_app):
    r = build(alerts_app, "rule-performance")
    rows = {row[0]["id"]: row for row in section(r, "rules")["rows"]}
    assert set(rows) == {"SNT-1001", "SNT-1002", "SNT-1003", "SNT-1004"}
    assert rows["SNT-1001"][5] == 2 and rows["SNT-1001"][6] == 1 and rows["SNT-1004"][5] == 0
    assert fig(r, "with_alerts")["value"] == "3 of 4" and fig(r, "silent")["raw"] == 1
    narrowed = build(alerts_app, "rule-performance", **{"from": "2026-03-10", "to": "2026-03-09"})
    assert len(section(narrowed, "rules")["rows"]) == 4                              # rules are a snapshot


def test_rule_alert_counts_follow_the_period_but_rules_are_always_listed(app):
    add_alert(app, first="2026-03-10T10:00:00Z", rule="SNT-1001")
    add_alert(app, first="2026-04-10T10:00:00Z", rule="SNT-1001")
    r = build(app, "rule-performance", **{"from": "2026-04-01", "to": "2026-04-30"})
    rows = {row[0]["id"]: row for row in section(r, "rules")["rows"]}
    assert len(rows) == 4 and rows["SNT-1001"][5] == 1


def test_false_positive_rate_uses_confirmed_resolutions_only(app):
    ids = [add_alert(app, first=f"2026-03-1{n}T08:00:00Z", rule="SNT-1001") for n in range(1, 8)]
    add_incident(app, status="closed", resolution="false_positive", alerts=[ids[0]], created="2026-03-10T08:00:00Z")
    add_incident(app, status="closed", resolution="true_positive", alerts=[ids[1]], created="2026-03-10T08:00:00Z")
    add_incident(app, status="closed", resolution="benign_activity", alerts=[ids[2]], created="2026-03-10T08:00:00Z")
    add_incident(app, status="closed", resolution="duplicate", alerts=[ids[3]], created="2026-03-10T08:00:00Z")
    add_incident(app, status="investigating", alerts=[ids[4]], created="2026-03-10T08:00:00Z")      # not confirmed
    run(app, "UPDATE alerts SET status = 'false_positive', acknowledged_at = created_at WHERE id = ?", ids[5])
    r = build(app, "rule-performance")
    row = next(x for x in section(r, "rules")["rows"] if x[0]["id"] == "SNT-1001")
    assert row[8] == 3 and row[9] == "1 of 3 · small sample"      # one verdict per resolution; nothing else counts
    assert fig(r, "false_positives")["value"] == "1 of 3"


def test_false_positive_rate_without_verdicts_is_unavailable(alerts_app):
    r = build(alerts_app, "rule-performance")
    row = next(x for x in section(r, "rules")["rows"] if x[0]["id"] == "SNT-1001")
    assert row[8] == 0 and row[9] is None
    f = fig(r, "false_positives")
    assert f["raw"] is None and f["value"] == "—" and "No analyst verdicts" in f["note"]


def test_a_larger_sample_is_not_flagged_small(app):
    ids = [add_alert(app, first=f"2026-03-{10 + n}T08:00:00Z") for n in range(5)]
    for n, alert in enumerate(ids):
        add_incident(app, created="2026-03-10T08:00:00Z", status="closed", alerts=[alert],
                     resolution="false_positive" if n < 2 else "true_positive")
    f = fig(build(app, "rule-performance"), "false_positives")
    assert f["value"] == "2 of 5" and "small sample" not in f["note"]
    row = next(x for x in section(build(app, "rule-performance"), "rules")["rows"] if x[0]["id"] == "SNT-1001")
    assert row[9] == "2 of 5"


def test_disabled_rules_are_shown_as_disabled(alerts_app):
    run(alerts_app, "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'SNT-1002'")
    r = build(alerts_app, "rule-performance")
    row = next(x for x in section(r, "rules")["rows"] if x[0]["id"] == "SNT-1002")
    assert row[2] == "Disabled" and fig(r, "disabled")["raw"] == 1 and fig(r, "enabled")["value"] == "3 of 4"
    assert fig(r, "silent")["raw"] == 1                                        # only SNT-1004 is enabled and silent


def test_rule_report_without_rules_is_empty(blank_app):
    r = build(blank_app, "rule-performance")
    assert r["empty_message"] == "No detection rules are defined."
    assert fig(r, "enabled")["raw"] is None and fig(r, "disabled")["raw"] is None and fig(r, "silent")["raw"] is None


# ----------------------------------------------------------------------------- threat intelligence

@pytest.fixture
def intel_app(app):
    now = NOW.strftime("%Y-%m-%dT%H:%M:%SZ")
    run(app, "UPDATE threat_indicators SET expires_at = '2027-01-01T00:00:00Z' WHERE id = 1")
    run(app, "INSERT INTO threat_indicators (indicator_type, value, confidence, expires_at) "
             "VALUES ('ip', '192.0.2.1', 'low', '2026-06-15T11:59:59Z')")           # expired one second before NOW
    run(app, "INSERT INTO threat_indicators (indicator_type, value, confidence, is_active) "
             "VALUES ('user_agent', 'badbot', 'high', 0)")
    run(app, "INSERT INTO threat_indicators (indicator_type, value, confidence, expires_at) "
             "VALUES ('domain', 'edge.test', 'medium', ?)", now)                    # expires exactly now: still active
    add_alert(app, first="2026-03-10T08:00:00Z", rule="SNT-1004", indicator=1)
    add_alert(app, first="2026-03-11T08:00:00Z", rule="SNT-1004", indicator=1)
    add_alert(app, first="2026-03-12T08:00:00Z", rule="SNT-1004", indicator=2)
    return app


def test_threat_intel_status_counts_follow_the_intel_service(intel_app):
    r = build(intel_app, "threat-intelligence")
    with intel_app.app_context():
        stats = intel_service.summary(get_db(), NOW.strftime("%Y-%m-%dT%H:%M:%SZ"))
    assert (fig(r, "indicators")["raw"], fig(r, "active")["raw"], fig(r, "expired")["raw"],
            fig(r, "disabled")["raw"]) == (stats["total"], stats["active"], stats["expired"], stats["disabled"])
    assert (stats["total"], stats["active"], stats["expired"], stats["disabled"]) == (5, 3, 1, 1)


def test_each_indicator_status_matches_the_threat_intel_page(intel_app):
    r = build(intel_app, "threat-intelligence")
    shown = {row[1]: row[6] for row in section(r, "indicators")["rows"]}
    with intel_app.app_context():
        db = get_db()
        engine = {i["value"]: i["status"].capitalize() for i in intel_service.list_indicators(
            db, intel_service.parse_filters({}), NOW.strftime("%Y-%m-%dT%H:%M:%SZ"))["indicators"]}
    assert shown == engine and shown["192.0.2.1"] == "Expired" and shown["edge.test"] == "Active"
    assert shown["badbot"] == "Disabled"


def test_threat_intel_hits_are_real_and_period_limited(intel_app):
    r = build(intel_app, "threat-intelligence")
    hits = {row[1]: row[8] for row in section(r, "indicators")["rows"]}
    assert hits["198.51.100.25"] == 2 and hits["suspicious-example.test"] == 1 and hits["badbot"] == 0
    assert section(r, "indicators")["rows"][0][1] == "198.51.100.25"                 # most hits first
    assert fig(r, "hit_alerts")["raw"] == 3 and fig(r, "active_with_hits")["value"] == "2 of 3"
    narrowed = build(intel_app, "threat-intelligence", **{"from": "2026-03-12", "to": "2026-03-12"})
    assert fig(narrowed, "hit_alerts")["raw"] == 1 and len(section(narrowed, "indicators")["rows"]) == 5


def test_threat_intel_grouping_tables(intel_app):
    r = build(intel_app, "threat-intelligence")
    types = {row[0]: row[1:] for row in section(r, "indicator_type")["rows"]}
    assert types["IP address"] == [2, 1, 2] and types["Domain"] == [2, 2, 1] and types["User agent"] == [1, 0, 0]
    assert {row[0]: row[1] for row in section(r, "confidence")["rows"]} == {"High": 2, "Medium": 2, "Low": 1}


def test_intel_rule_state_is_shown_from_the_database(intel_app):
    assert fig(build(intel_app, "threat-intelligence"), "intel_rule")["value"] == "Enabled"
    run(intel_app, "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'SNT-1004'")
    assert fig(build(intel_app, "threat-intelligence"), "intel_rule")["value"] == "Disabled"


def test_empty_watchlist_report(blank_app):
    r = build(blank_app, "threat-intelligence")
    assert r["empty_message"] == "The threat indicator watchlist is empty."
    for key in ("active", "expired", "disabled", "active_with_hits"):
        assert fig(r, key)["raw"] is None, key
    assert fig(r, "indicators")["raw"] == 0 and fig(r, "intel_rule")["raw"] is None


def test_indicator_list_is_capped_on_the_page_but_complete_in_the_csv(app, monkeypatch):
    monkeypatch.setattr(svc, "INDICATOR_LIST_LIMIT", 3)
    for n in range(5):
        run(app, "INSERT INTO threat_indicators (indicator_type, value, confidence) VALUES ('ip', ?, 'low')", f"192.0.2.{n}")
    r = build(app, "threat-intelligence")
    assert len(section(r, "indicators")["rows"]) == 3 and "Showing 3 of 7" in section(r, "indicators")["note"]
    rows = parse_csv(app.test_client().get("/reports/threat-intelligence.csv"))
    assert len(rows) == 1 + 7


# ----------------------------------------------------------------------------- ingestion & data quality

def test_ingestion_report_sums_real_batches(app):
    b1 = add_batch(app, started="2026-03-10T09:00:00Z", total=10, accepted=8, rejected=2, status="completed_with_errors")
    b2 = add_batch(app, started="2026-03-11T09:00:00Z", total=20, accepted=20)
    add_batch(app, started="2026-03-12T09:00:00Z", status="failed")
    add_event(app, b1, 1, source="auth", outcome="failure", time="2026-03-10T08:00:00Z")
    add_event(app, b1, 2, source="auth", time="2026-03-10T08:30:00Z")
    add_event(app, b2, 1, source="dns", time="2026-03-11T08:00:00Z")
    run(app, "INSERT INTO ingestion_errors (batch_id, line_number, field_name, reason) VALUES (?, 3, 'event_time', 'bad time')", b1)
    run(app, "INSERT INTO ingestion_errors (batch_id, line_number, field_name, reason) VALUES (?, 4, 'event_time', 'bad time')", b1)
    run(app, "INSERT INTO ingestion_errors (batch_id, line_number, field_name, reason) VALUES (?, 5, NULL, 'odd row')", b1)

    r = build(app, "ingestion-quality")
    assert fig(r, "imports")["raw"] == 3 and fig(r, "rows_read")["raw"] == 30 and fig(r, "rows_accepted")["raw"] == 28
    assert fig(r, "rows_rejected")["value"] == "2 of 30" and fig(r, "failed")["raw"] == 1 and fig(r, "events")["raw"] == 3
    assert fig(r, "coverage")["raw"] == "2026-03-10 08:00 to 2026-03-11 08:00"
    assert section(r, "reasons")["rows"] == [["bad time", "event_time", 2], ["odd row", "—", 1]]
    assert {row[0]: row[1] for row in section(r, "sources")["rows"]} == {"auth": 2, "dns": 1}
    assert {row[0]: row[1] for row in section(r, "status")["rows"]}["Failed"] == 1


def test_ingestion_period_filters_on_started_at(app):
    b = add_batch(app, started="2026-03-10T09:00:00Z")
    add_event(app, b, 1, time="2025-01-01T00:00:00Z")                  # old event, but the import is in the period
    add_batch(app, started="2026-04-10T09:00:00Z")
    r = build(app, "ingestion-quality", **{"from": "2026-03-01", "to": "2026-03-31"})
    assert fig(r, "imports")["raw"] == 1 and fig(r, "events")["raw"] == 1


def test_zero_rows_read_makes_the_rejection_rate_unavailable(app):
    add_batch(app, status="failed")
    f = fig(build(app, "ingestion-quality"), "rows_rejected")
    assert f["raw"] is None and f["value"] == "—" and "No rows read" in f["note"]


def test_no_imports_gives_unavailable_figures(app):
    add_alert(app)
    r = build(app, "ingestion-quality")
    assert fig(r, "imports")["raw"] == 0 and r["empty_message"] == "No imports started in this period."
    for key in ("rows_read", "rows_accepted", "failed", "events", "coverage"):
        assert fig(r, key)["raw"] is None, key


def test_ingestion_with_a_real_import_and_bad_rows(tmp_path):
    app = make_app(tmp_path)
    good = SAMPLE.read_text(encoding="utf-8").splitlines()
    bad = tmp_path / "bad.csv"
    bad.write_text("\n".join(good[:3] + ["not-a-date,auth,login,failed,x,h,1.2.3.4,1,1.2.3.5,1,TCP,EG,,,1,1,"]) + "\n")
    with app.app_context():
        db = get_db()
        result = ingest_file(db, bad)
        db.commit()
    r = build(app, "ingestion-quality", now=NOW)
    assert fig(r, "rows_rejected")["raw"] == (result.rows_rejected, result.rows_total) and result.rows_rejected == 1
    assert section(r, "reasons")["rows"]


# ----------------------------------------------------------------------------- executive summary

def test_executive_summary_uses_the_same_figures_as_the_individual_reports(sample_app):
    run(sample_app, "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'SNT-1002'")
    ex = build(sample_app, "executive-summary")
    reports = {s: build(sample_app, s) for s in SLUGS if s != "executive-summary"}
    expectations = {
        "alert-summary": ("total", "acknowledged", "awaiting", "mtta", "max_risk"),
        "incident-report": ("created", "open", "mttr", "unassigned_open", "false_positives"),
        "rule-performance": ("enabled", "with_alerts", "disabled", "silent", "false_positives"),
        "threat-intelligence": ("indicators", "active", "expired", "hit_alerts"),
        "ingestion-quality": ("imports", "rows_rejected", "events", "failed"),
    }
    groups = {g["slug"]: g for g in ex["groups"] if g["slug"]}
    attention = {f["label"]: f for f in next(g for g in ex["groups"] if g["slug"] is None)["figures"]}
    assert set(groups) == set(expectations)
    for slug, keys in expectations.items():
        for key in keys:
            source = fig(reports[slug], key)
            shown = [f for f in groups[slug]["figures"] if f["key"] == key] or \
                    [f for f in attention.values() if f["key"] == key]
            assert shown and shown[0]["raw"] == source["raw"] and shown[0]["value"] == source["value"], (slug, key)


def test_executive_summary_follows_the_period(app):
    add_alert(app, first="2026-03-10T10:00:00Z")
    add_alert(app, first="2026-05-10T10:00:00Z")
    ex = build(app, "executive-summary", **{"from": "2026-03-01", "to": "2026-03-31"})
    assert fig(ex, "total")["raw"] == 1


def test_executive_summary_attention_list(alerts_app):
    run(alerts_app, "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'SNT-1004'")
    add_batch(alerts_app, status="failed")
    ex = build(alerts_app, "executive-summary")
    attention = {f["key"]: f["raw"] for f in next(g for g in ex["groups"] if g["slug"] is None)["figures"]}
    assert attention["awaiting"] == 2 and attention["disabled"] == 1 and attention["failed"] == 1
    assert attention["expired"] == 0                       # a real zero: the watchlist exists


def test_executive_summary_page_and_empty_state(blank_app):
    body = text(blank_app.test_client().get("/reports/executive-summary"))
    assert "There is no data in this period yet." in body and "Needs attention" in body
    assert "—" in body


def test_executive_summary_page_links_to_each_report(sample_app):
    body = sample_app.test_client().get("/reports/executive-summary").get_data(as_text=True)
    for slug in SLUGS[:-1]:
        assert f'href="/reports/{slug}"' in body


# ----------------------------------------------------------------------------- CSV

def test_csv_response_headers(sample_app):
    resp = sample_app.test_client().get("/reports/alert-summary.csv")
    assert resp.status_code == 200 and resp.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert resp.headers["Content-Disposition"] == 'attachment; filename="sentinel-alert-summary-2026-11-30_to_2026-12-12.csv"' \
        or re.fullmatch(r'attachment; filename="sentinel-alert-summary-\d{4}-\d{2}-\d{2}_to_\d{4}-\d{2}-\d{2}\.csv"',
                        resp.headers["Content-Disposition"])
    assert resp.headers["Cache-Control"] == "no-store" and resp.headers["X-Content-Type-Options"] == "nosniff"


def test_csv_is_utf8_with_a_bom_and_crlf(sample_app):
    raw = sample_app.test_client().get("/reports/alert-summary.csv").get_data()
    assert raw[:3] == BOM and raw[3:4] != b"\xef"             # exactly one BOM
    assert b"\r\n" in raw and raw.decode("utf-8-sig")


def test_csv_non_ascii_survives_the_round_trip(app):
    add_alert(app, summary="Zürich — 東京 ✓", username="añb")
    rows = parse_csv(app.test_client().get("/reports/alert-summary.csv"))
    assert rows[1][-1] == "Zürich — 東京 ✓" and rows[1][11] == "añb"


@pytest.mark.parametrize("slug,header", [
    ("alert-summary", ["Alert ID", "Rule ID", "Rule name", "Severity", "Risk score", "Status", "First event (UTC)",
                       "Last event (UTC)", "Created (UTC)", "Acknowledged (UTC)", "Source IP", "User", "Host",
                       "Threat indicator", "Events", "Incident", "Summary"]),
    ("incident-report", ["Incident", "Title", "Severity", "Status", "Assigned to", "Resolution", "Created (UTC)",
                         "Updated (UTC)", "Resolved (UTC)", "Alerts", "Summary"]),
    ("rule-performance", ["Rule ID", "Name", "Enabled now", "Severity", "Base score", "Tactic", "Technique",
                          "Alerts in period", "New alerts", "Last alert (UTC)", "True positives", "False positives",
                          "Benign", "Confirmed verdicts"]),
    ("threat-intelligence", ["Indicator", "Type", "Value", "Category", "Confidence", "Source", "Status (at export)",
                             "Expires (UTC)", "Alerts in period", "Last alert (UTC)"]),
    ("ingestion-quality", ["Batch", "File", "Status", "Rows read", "Rows accepted", "Rows rejected", "Events stored",
                           "Started (UTC)", "Finished (UTC)", "Failure reason"]),
    ("executive-summary", ["Section", "Figure", "Value", "Note"]),
])
def test_csv_headers_are_fixed(client, slug, header):
    assert parse_csv(client.get(f"/reports/{slug}.csv"))[0] == header


def test_csv_rows_match_the_database(sample_app):
    client = sample_app.test_client()
    alerts = parse_csv(client.get("/reports/alert-summary.csv"))
    assert len(alerts) - 1 == scalar(sample_app, "SELECT COUNT(*) FROM alerts")
    assert {r[0] for r in alerts[1:]} == {f"ALT-{i[0]:05d}" for i in run(sample_app, "SELECT id FROM alerts")}
    assert len(parse_csv(client.get("/reports/rule-performance.csv"))) - 1 == 4
    assert len(parse_csv(client.get("/reports/threat-intelligence.csv"))) - 1 == 2
    batch = parse_csv(client.get("/reports/ingestion-quality.csv"))
    assert len(batch) == 2 and batch[1][1] == "sample_security_events.csv" and batch[1][6] == "10"


def test_csv_respects_the_period(app):
    add_alert(app, first="2026-03-10T10:00:00Z")
    add_alert(app, first="2026-05-10T10:00:00Z")
    resp = app.test_client().get("/reports/alert-summary.csv?from=2026-03-01&to=2026-03-31")
    assert len(parse_csv(resp)) == 2
    assert 'filename="sentinel-alert-summary-2026-03-01_to_2026-03-31.csv"' in resp.headers["Content-Disposition"]


def test_csv_executive_summary_rows_match_the_page_figures(sample_app):
    rows = parse_csv(sample_app.test_client().get("/reports/executive-summary.csv"))
    page = build(sample_app, "executive-summary", now=datetime.now(timezone.utc))
    expected = [(g["title"], f["label"], f["value"]) for g in page["groups"] for f in g["figures"]]
    assert [(r[0], r[1], r[2]) for r in rows[1:]] == expected


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@SUM(A1)", "\tcmd", "\rcmd", "\ncmd",
                                   '=HYPERLINK("http://evil.example","x")', "-2+3", "@cmd|' /C calc'!A0"])
def test_formula_like_text_is_neutralised(value):
    assert svc.csv_safe(value) == "'" + value


@pytest.mark.parametrize("value", ["normal", "a=b", "x+y", "1-2", "email@example.com", "", " =leading space", "'quoted"])
def test_ordinary_text_is_not_altered(value):
    assert svc.csv_safe(value) == value


def test_csv_safe_passes_numbers_and_handles_none():
    assert svc.csv_safe(-5) == -5 and svc.csv_safe(0) == 0 and svc.csv_safe(3.5) == 3.5
    assert svc.csv_safe(None) == "" and svc.csv_safe(True) == "true"


def test_untrusted_values_in_every_text_export_are_neutralised(app):
    evil = ['=cmd|"/C calc"!A0', "+SUM(1)", "-1+1", "@SUM(A1)", "\t=1", "\r=1", "\n=1"]
    for n, value in enumerate(evil):
        add_alert(app, first=f"2026-03-10T10:0{n}:00Z", summary=value, username=value.lower(), host=value.lower())
        add_incident(app, title=value, summary=value, assignee=value, created=f"2026-03-10T11:0{n}:00Z")
        add_batch(app, started=f"2026-03-10T12:0{n}:00Z", name=value)
        run(app, "INSERT INTO threat_indicators (indicator_type, value, confidence, source, threat_category) "
                 "VALUES ('user_agent', ?, 'low', ?, 'x')", value.lower(), value)
    client = app.test_client()
    for slug, columns in (("alert-summary", (11, 12, 16)), ("incident-report", (1, 4, 10)),
                          ("ingestion-quality", (1,)), ("threat-intelligence", (2, 5))):
        rows = parse_csv(client.get(f"/reports/{slug}.csv"))[1:]
        assert rows, slug
        for row in rows:
            for index in columns:
                cell = row[index]
                if cell:
                    assert not cell.startswith(svc._FORMULA_PREFIXES), (slug, index, cell)
    values = [r[16] for r in parse_csv(client.get("/reports/alert-summary.csv"))[1:]]
    assert "'=cmd|\"/C calc\"!A0" in values and "'\t=1" in values and "'\r=1" in values and "'\n=1" in values


def test_csv_quoting_of_commas_quotes_tabs_and_newlines_round_trips(app):
    tricky = ['plain, with comma', 'He said "hi"', "line one\nline two", "crlf\r\nbreak", "tab\there", 'a,"b",c\n']
    for n, value in enumerate(tricky):
        add_alert(app, first=f"2026-03-10T10:0{n}:00Z", summary=value)
    rows = parse_csv(app.test_client().get("/reports/alert-summary.csv"))
    assert [r[16] for r in rows[1:]] == tricky


def test_csv_raw_bytes_quote_embedded_separators(app):
    add_alert(app, summary='a,"b"\nc')
    raw = app.test_client().get("/reports/alert-summary.csv").get_data().decode("utf-8-sig")
    assert '"a,""b""\nc"' in raw


def test_csv_row_limit_refuses_instead_of_truncating(app, monkeypatch):
    for n in range(5):
        add_alert(app, first=f"2026-03-10T10:0{n}:00Z")
    monkeypatch.setattr(svc, "EXPORT_ROW_LIMIT", 4)
    resp = app.test_client().get("/reports/alert-summary.csv")
    body = text(resp)
    assert resp.status_code == 413 and "more than 4 rows" in body and "Narrow the reporting period" in body
    assert resp.headers["Content-Type"].startswith("text/html")


def test_csv_exactly_at_the_limit_is_allowed(app, monkeypatch):
    for n in range(4):
        add_alert(app, first=f"2026-03-10T10:0{n}:00Z")
    monkeypatch.setattr(svc, "EXPORT_ROW_LIMIT", 4)
    assert len(parse_csv(app.test_client().get("/reports/alert-summary.csv"))) == 5


def test_narrowing_the_period_gets_under_the_limit(app, monkeypatch):
    add_alert(app, first="2026-03-10T10:00:00Z")
    add_alert(app, first="2026-03-11T10:00:00Z")
    add_alert(app, first="2026-03-12T10:00:00Z")
    monkeypatch.setattr(svc, "EXPORT_ROW_LIMIT", 2)
    client = app.test_client()
    assert client.get("/reports/alert-summary.csv").status_code == 413
    assert client.get("/reports/alert-summary.csv?from=2026-03-10&to=2026-03-11").status_code == 200


def test_default_row_limit_is_50000():
    assert svc.EXPORT_ROW_LIMIT == 50_000


@pytest.mark.parametrize("params", [
    {"from": "../../etc/passwd"}, {"from": "2026-01-01\r\nSet-Cookie: x=1"}, {"to": '";x="'},
    {"from": "2026-01-01", "to": "2026-01-02/../x"},
])
def test_filenames_never_contain_user_input(app, params):
    add_alert(app)
    resp = app.test_client().get("/reports/alert-summary.csv", query_string=params)
    disposition = resp.headers["Content-Disposition"]
    assert re.fullmatch(r'attachment; filename="sentinel-alert-summary-[0-9_a-z-]+\.csv"', disposition), disposition
    assert "\r" not in disposition and "\n" not in disposition and ".." not in disposition


def test_filename_for_an_empty_database_is_still_fixed(blank_app):
    resp = blank_app.test_client().get("/reports/alert-summary.csv")
    assert resp.headers["Content-Disposition"] == 'attachment; filename="sentinel-alert-summary-all.csv"'


# ----------------------------------------------------------------------------- raw_line / ground_truth_label

def _string_constants_without_docstrings(source: str):
    tree = ast.parse(source)
    docstrings = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.ClassDef)):
            body = node.body
            if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
                docstrings.add(id(body[0].value))
    return [n.value for n in ast.walk(tree)
            if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in docstrings]


def test_the_service_never_selects_raw_line_or_the_ground_truth_label():
    for const in _string_constants_without_docstrings((ROOT / "app/services/reports.py").read_text(encoding="utf-8")):
        assert "raw_line" not in const and "ground_truth" not in const, const[:80]


def test_the_report_templates_never_mention_raw_line_or_the_ground_truth_label():
    for name in ("reports.html", "report_view.html"):
        source = (ROOT / "app/templates" / name).read_text(encoding="utf-8")
        assert "raw_line" not in source and "ground_truth" not in source


@pytest.mark.parametrize("slug", SLUGS)
def test_secret_event_fields_do_not_appear_in_any_report_or_export(app, slug):
    batch = add_batch(app)
    add_event(app, batch, 1, raw="SECRET-RAW-LINE-9f3", truth="SECRET-TRUTH-LABEL-7c1", src_ip="198.51.100.25",
              domain="suspicious-example.test")
    add_alert(app, summary="visible summary")
    client = app.test_client()
    for url in (f"/reports/{slug}", f"/reports/{slug}.csv"):
        body = client.get(url).get_data(as_text=True)
        assert "SECRET-RAW-LINE-9f3" not in body and "SECRET-TRUTH-LABEL-7c1" not in body, url
    header = parse_csv(client.get(f"/reports/{slug}.csv"))[0]
    assert not any("raw" in h.lower() or "truth" in h.lower() for h in header)


# ----------------------------------------------------------------------------- printing

def test_report_pages_are_print_ready(sample_app):
    body = sample_app.test_client().get("/reports/alert-summary").get_data(as_text=True)
    assert re.search(r'<body class="[^"]*is-report', body)
    assert 'data-print' in body and "Print / Save as PDF" in body
    assert body.count("no-print") >= 3                                         # back link, buttons, period form
    assert "Reporting period" in body and "Generated" in body and "(UTC" in body


def test_other_pages_do_not_get_the_report_print_class(client):
    for url in ("/", "/alerts", "/reports", "/rules", "/threat-intel", "/incidents"):
        assert "is-report" not in client.get(url).get_data(as_text=True).split("</head>")[1].split("<main")[0], url


def test_print_css_is_scoped_to_report_pages():
    css = (ROOT / "app/static/css/style.css").read_text(encoding="utf-8")
    blocks = re.findall(r"@media print\s*\{(.*)\}\s*$", css, re.S)
    assert len(blocks) == 1 and css.count("@media print") == 1
    selectors = [s.strip() for rule in re.findall(r"([^{}]+)\{[^{}]*\}", blocks[0]) for s in rule.split(",")]
    assert selectors and all(s.startswith("body.is-report") for s in selectors), \
        [s for s in selectors if not s.startswith("body.is-report")]
    for hidden in (".sidebar", ".topbar", ".no-print"):
        assert f"body.is-report {hidden}" in blocks[0]


def test_print_button_is_wired_in_javascript():
    js = (ROOT / "app/static/js/app.js").read_text(encoding="utf-8")
    assert "[data-print]" in js and "window.print()" in js and "initPrintButtons();" in js


# ----------------------------------------------------------------------------- errors and safety

def test_report_database_error_is_safe(client, monkeypatch):
    def boom(*a, **k):
        raise sqlite3.OperationalError("disk I/O error /secret/db.sqlite")

    monkeypatch.setattr(svc, "build_report", boom)
    resp = client.get("/reports/alert-summary")
    assert resp.status_code == 500 and "could not be built" in resp.get_data(as_text=True)
    assert "/secret" not in resp.get_data(as_text=True)


def test_csv_database_error_is_safe(client, monkeypatch):
    monkeypatch.setattr(svc, "export_csv", lambda *a, **k: (_ for _ in ()).throw(sqlite3.DatabaseError("x")))
    resp = client.get("/reports/alert-summary.csv")
    assert resp.status_code == 500 and "could not be built" in resp.get_data(as_text=True)
    assert not resp.get_data().startswith(BOM)


def test_catalogue_database_error_is_safe(client, monkeypatch):
    monkeypatch.setattr(svc, "parse_period", lambda *a, **k: (_ for _ in ()).throw(sqlite3.DatabaseError("x")))
    resp = client.get("/reports")
    assert resp.status_code == 500 and "could not be built" in resp.get_data(as_text=True)


def test_missing_tables_do_not_leak_errors(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "x.sqlite"), "TESTING": True, "SECRET_KEY": "k"})
    client = app.test_client()
    for url in ("/reports", "/reports/alert-summary", "/reports/alert-summary.csv", "/reports/executive-summary"):
        resp = client.get(url)
        assert resp.status_code == 500 and "Traceback" not in resp.get_data(as_text=True), url


def test_reports_are_read_only(sample_app):
    before = snapshot(sample_app)
    client = sample_app.test_client()
    for slug in SLUGS:
        client.get(f"/reports/{slug}")
        client.get(f"/reports/{slug}.csv")
        client.get(f"/reports/{slug}?from=2026-01-01&to=2026-12-31")
    client.get("/reports")
    assert snapshot(sample_app) == before


def test_only_get_is_allowed(client):
    for url in ("/reports", "/reports/alert-summary", "/reports/alert-summary.csv"):
        assert client.post(url).status_code == 405, url


def test_the_service_has_no_web_dependencies_and_no_string_built_sql():
    source = (ROOT / "app/services/reports.py").read_text(encoding="utf-8")
    imports = [l for l in source.splitlines() if l.startswith(("import ", "from "))]
    assert not any("flask" in l or "request" in l for l in imports)
    assert not re.search(r"\.execute\([^)]*(\.format\(|%\s*[(a-z])", source)


def test_sql_injection_through_dates_is_impossible(app):
    add_alert(app)
    resp = app.test_client().get("/reports/alert-summary", query_string={"from": "2026-01-01'; DROP TABLE alerts;--"})
    assert resp.status_code == 200 and scalar(app, "SELECT COUNT(*) FROM alerts") == 1


def test_text_values_are_html_escaped_in_report_pages(app):
    add_alert(app, username="<script>alert(1)</script>", host="<img src=x onerror=alert(1)>")
    add_incident(app, title="<b>bold</b>")
    run(app, "UPDATE ingestion_batches SET source_name = source_name")
    client = app.test_client()
    for slug in ("alert-summary", "incident-report"):
        raw = client.get(f"/reports/{slug}").get_data(as_text=True)
        assert "<script>alert(1)</script>" not in raw and "<img src=x" not in raw and "<b>bold</b>" not in raw


def test_mtta_rounds_half_minutes_like_the_overview(sample_app):
    run(sample_app, "UPDATE alerts SET status = 'triaged', acknowledged_at = '2026-12-12T10:01:30Z', "
                    "created_at = '2026-12-12T10:00:00Z' WHERE id = 1")                   # 90 seconds
    with sample_app.app_context():
        db = get_db()
        overview = build_dashboard(db)["kpis"]["mtta_minutes"]
        report = svc.build_report(db, "alert-summary", svc.parse_period({}, db), NOW)
    assert overview == 2 and fig(report, "mtta")["raw"] == 2


def test_ingestion_is_selected_by_start_time_not_finish_time_in_page_and_csv(app):
    batch = add_batch(app, started="2026-03-10T09:00:00Z")
    run(app, "UPDATE ingestion_batches SET completed_at = '2026-09-01T00:00:00Z' WHERE id = ?", batch)
    add_batch(app, started="2026-08-30T09:00:00Z")
    args = {"from": "2026-03-01", "to": "2026-03-31"}
    assert fig(build(app, "ingestion-quality", **args), "imports")["raw"] == 1
    rows = parse_csv(app.test_client().get("/reports/ingestion-quality.csv?from=2026-03-01&to=2026-03-31"))
    assert len(rows) == 2 and rows[1][0] == str(batch)