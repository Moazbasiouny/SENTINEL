"""Tests for the Events page and event detail (run: python -m pytest)."""

import html
import re
import sqlite3
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db, init_db
from app.database.seed import seed_database
from app.services import events as events_service
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

SAMPLE = Path(__file__).resolve().parent.parent / "app" / "database" / "sample_security_events.csv"
HEADER = "event_time,log_source,event_type,outcome,username,host,src_ip,dst_ip,dst_port,domain,custom_note"


def make_app(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "t.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test"})
    with app.app_context():
        init_db()
        seed_database()
    return app


def write_csv(tmp_path, name, rows):
    path = tmp_path / name
    path.write_text(HEADER + "\n" + "\n".join(rows) + "\n", encoding="utf-8")
    return path


def import_csv(app, path):
    with app.app_context():
        return ingest_file(get_db(), path)


@pytest.fixture
def empty_app(tmp_path):
    return make_app(tmp_path)


@pytest.fixture
def empty_client(empty_app):
    return empty_app.test_client()


@pytest.fixture
def app(tmp_path):
    """120 generated events (3 hosts, 3 types, 3 outcomes) plus the sample file."""
    app = make_app(tmp_path)
    kinds = [("auth", "auth.login", "failed"), ("firewall", "network.connection", "blocked"),
             ("dns", "dns.query", "allowed")]
    rows = []
    for i in range(120):
        source, etype, outcome = kinds[i % 3]
        rows.append(
            f"2026-11-{1 + i // 24:02d}T{i % 24:02d}:00:00Z,{source},{etype},{outcome},"
            f"user{i % 4},host-{i % 3},198.51.100.{i % 250 + 1},10.0.0.{i % 5 + 1},"
            f"{443 if i % 2 else 22},{'evil.example' if i == 7 else ''},note-{i}"
        )
    import_csv(app, write_csv(tmp_path, "generated.csv", rows))
    import_csv(app, SAMPLE)
    with app.app_context():
        db = get_db()
        run_detection(db)
        db.commit()
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def total_events(app):
    with app.app_context():
        return get_db().execute("SELECT COUNT(*) FROM security_events").fetchone()[0]


def listed_ids(page):
    return [int(i) for i in re.findall(r'aria-label="Open event (\d+)"', page)]


def get(client, **params):
    return client.get("/events", query_string=params)


# --------------------------------------------------------------------------- #
# Page, navigation, real data
# --------------------------------------------------------------------------- #

def test_events_page_lists_real_stored_events(app, client):
    resp = get(client)
    page = resp.get_data(as_text=True)

    assert resp.status_code == 200
    assert f"{total_events(app)} events in database" in page
    assert "Showing 1–50 of 130 events" in page
    assert len(listed_ids(page)) == 50
    for header in ("ID", "Time (UTC)", "Source IP", "Destination IP", "Event type",
                   "Host", "Outcome", "Alerts", "Import"):
        assert f">{header}</th>" in page
    # a row built from the generated file
    assert "198.51.100." in page and "generated.csv" in page


def test_rows_match_the_database_exactly(app, client):
    page = get(client, per_page=25).get_data(as_text=True)
    ids = listed_ids(page)
    with app.app_context():
        expected = [r[0] for r in get_db().execute(
            "SELECT id FROM security_events ORDER BY event_time DESC, id DESC LIMIT 25")]
    assert ids == expected


def test_sidebar_link_is_active_on_events_pages(client):
    page = get(client).get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/events"[^>]*>', page).group(0)
    assert 'aria-current="page"' in link
    assert 'data-planned' not in link
    for url in ("/", "/alerts", "/ingestion"):
        assert 'href="/events"' in client.get(url).get_data(as_text=True)


def test_other_pages_still_render(client):
    for url in ("/", "/alerts", "/ingestion"):
        assert client.get(url).status_code == 200


# --------------------------------------------------------------------------- #
# Empty database
# --------------------------------------------------------------------------- #

def test_empty_database_shows_empty_state(empty_client):
    resp = empty_client.get("/events")
    page = resp.get_data(as_text=True)
    assert resp.status_code == 200
    assert "No events yet" in page
    assert 'href="/ingestion"' in page
    assert "event-table" not in page and "Apply filters" not in page
    assert "0 events in database" in page


def test_empty_database_detail_is_404(empty_client):
    resp = empty_client.get("/events/1")
    assert resp.status_code == 404
    assert "Event not found" in resp.get_data(as_text=True)


# --------------------------------------------------------------------------- #
# Search and filters
# --------------------------------------------------------------------------- #

def rows_for(client, **params):
    resp = get(client, per_page=100, **params)
    assert resp.status_code == 200
    return resp.get_data(as_text=True)


def count_matching(app, where, *params):
    with app.app_context():
        return get_db().execute(f"SELECT COUNT(*) FROM security_events WHERE {where}", params).fetchone()[0]


@pytest.mark.parametrize("query,where,param", [
    ("host-1", "host = ?", "host-1"),
    ("user2", "username = ?", "user2"),
    ("evil.example", "domain = ?", "evil.example"),
    ("198.51.100.5", "src_ip LIKE ?", "%198.51.100.5%"),   # substring search
])
def test_search_matches_the_expected_field(app, client, query, where, param):
    expected = count_matching(app, where, param)
    page = rows_for(client, q=query)
    assert expected > 0
    assert f"of {expected} matching event" in page or f"of {expected} matching events" in page


def test_search_by_event_id(app, client):
    page = rows_for(client, q="7")
    assert 'aria-label="Open event 7"' in page


def test_search_treats_wildcards_literally(client):
    # "%" and "_" are SQL wildcards: they must match only a literal % or _.
    assert "No matching events" in rows_for(client, q="%")
    assert "No matching events" in rows_for(client, q="host_1")      # would match host-1 as a wildcard
    assert "matching event" in rows_for(client, q="host-1")


def test_search_is_safe_against_sql_injection(app, client):
    resp = get(client, q="'; DROP TABLE security_events; --")
    assert resp.status_code == 200
    assert "No matching events" in resp.get_data(as_text=True)
    assert total_events(app) == 130


def test_outcome_filter(app, client):
    page = rows_for(client, outcome="blocked")
    expected = count_matching(app, "outcome = 'blocked'")
    assert f"of {expected} matching events" in page
    assert 'class="outcome is-failure"' not in page


def test_log_source_event_type_and_batch_filters(app, client):
    assert "of 40 matching events" in rows_for(client, log_source="firewall")
    assert "of 40 matching events" in rows_for(client, event_type="dns.query")
    assert "of 120 matching events" in rows_for(client, batch="1")
    page = re.sub(r"<option.*?</option>", "", rows_for(client, batch="2"))
    assert "sample_security_events.csv" in page and "generated.csv" not in page


def test_date_range_filter(app, client):
    expected = count_matching(app, "event_time >= '2026-11-01T00:00:00Z' AND event_time <= '2026-11-01T23:59:59Z'"
                                   " AND batch_id = 1")
    page = rows_for(client, date_from="2026-11-01", date_to="2026-11-01", batch="1")
    assert f"of {expected} matching events" in page
    assert "2026-11-02" not in re.sub(r"<option.*?</option>", "", page)


def test_alerted_filter_uses_real_alert_links(app, client):
    with app.app_context():
        linked = get_db().execute(
            "SELECT COUNT(DISTINCT event_id) FROM alert_events").fetchone()[0]
    assert linked > 0
    assert f"of {linked} matching events" in rows_for(client, alerted="yes")
    assert f"of {130 - linked} matching events" in rows_for(client, alerted="no")


def test_alerted_rows_show_highest_alert_severity(app, client):
    page = rows_for(client, alerted="yes")
    assert re.search(r'<span class="sev is-(critical|high|medium|low)">', page)


def test_event_with_several_alerts_shows_the_highest_severity(app, client):
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    with app.app_context():
        db = get_db()
        alerts = db.execute("SELECT id, severity FROM alerts ORDER BY id").fetchall()
        low, high = None, None
        for a in alerts:
            for b in alerts:
                if rank[a["severity"]] < rank[b["severity"]]:
                    low, high = a, b
        assert low is not None, "sample data needs two alerts with different severities"
        # An event that only the LOW alert used, so the HIGH alert is the extra link.
        event_id = db.execute(
            "SELECT event_id FROM alert_events WHERE alert_id = ? AND event_id NOT IN "
            "(SELECT event_id FROM alert_events WHERE alert_id = ?) LIMIT 1",
            (low["id"], high["id"])).fetchone()[0]
        db.execute("INSERT INTO alert_events (alert_id, event_id) VALUES (?, ?)", (high["id"], event_id))
        db.commit()

    page = rows_for(client, q=str(event_id))
    row = re.search(rf'aria-label="Open event {event_id}".*?</tr>', page, re.S).group(0)
    assert f'sev is-{high["severity"]}' in row and "×2" in row
    assert f'sev is-{low["severity"]}' not in row


def test_filters_combine(app, client):
    expected = count_matching(app, "outcome = 'blocked' AND host = 'host-1' AND batch_id = 1")
    assert expected == 40
    page = rows_for(client, outcome="blocked", q="host-1", batch="1")
    assert f"of {expected} matching event" in page


def test_sort_order(client):
    newest = listed_ids(rows_for(client, sort="newest"))
    oldest = listed_ids(rows_for(client, sort="oldest"))
    assert newest[0] != oldest[0]
    assert get(client, sort="oldest").get_data(as_text=True).count("Open event") >= 50


def test_no_match_shows_empty_filter_state_with_reset(client):
    page = rows_for(client, q="zzz-no-such-thing")
    assert "No matching events" in page and "Reset" in page
    assert "No events match the current filters" in page


def test_filter_form_keeps_selected_values(client):
    page = rows_for(client, q="host-1", outcome="failure", sort="oldest")
    assert 'value="host-1"' in page
    assert re.search(r'<option value="failure" selected>', page)
    assert re.search(r'<option value="oldest" selected>', page)


# --------------------------------------------------------------------------- #
# Invalid filter values
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("params,notice", [
    ({"outcome": "exploded"}, "unknown outcome"),
    ({"batch": "abc"}, "invalid import batch"),
    ({"batch": "-3"}, "invalid import batch"),
    ({"date_from": "2026-13-45"}, "invalid 'from' date"),
    ({"date_to": "yesterday"}, "invalid 'to' date"),
    ({"date_from": "2026-12-05", "date_to": "2026-12-01"}, "'from' is after 'to'"),
    ({"alerted": "maybe"}, "unknown alert filter"),
    ({"sort": "random"}, "unknown sort order"),
    ({"per_page": "100000"}, "unsupported page size"),
    ({"page": "abc"}, "invalid page number"),
    ({"log_source": "x" * 200}, "too long"),
])
def test_invalid_filters_are_ignored_with_a_notice(client, params, notice):
    resp = get(client, **params)
    page = html.unescape(resp.get_data(as_text=True))
    assert resp.status_code == 200
    assert notice in page
    assert "Showing 1–50 of 130 events" in page          # as if the filter was absent


def test_long_search_is_shortened(client):
    page = get(client, q="a" * 500).get_data(as_text=True)
    assert "shortened to 100 characters" in page


def test_filter_values_are_escaped_in_the_page(client):
    page = get(client, q='"><script>alert(1)</script>').get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page


# --------------------------------------------------------------------------- #
# Pagination
# --------------------------------------------------------------------------- #

def test_pagination_walks_every_event_once(client):
    seen = []
    for page_no in (1, 2, 3):
        page = get(client, page=page_no).get_data(as_text=True)
        assert f"Page {page_no} of 3" in page
        seen.extend(listed_ids(page))
    assert len(seen) == 130 == len(set(seen))


def test_pagination_ranges_and_links(client):
    page = get(client, page=2).get_data(as_text=True)
    assert "Showing 51–100 of 130 events" in page
    assert 'rel="prev"' in page and 'rel="next"' in page
    assert "page=3" in page

    first = get(client).get_data(as_text=True)
    assert 'rel="prev"' not in first and 'rel="next"' in first

    last = get(client, page=3).get_data(as_text=True)
    assert "Showing 101–130 of 130 events" in last
    assert 'rel="next"' not in last


def test_pagination_keeps_filters(client):
    page = get(client, outcome="blocked", per_page=25).get_data(as_text=True)
    next_link = re.search(r'<a class="btn" href="([^"]+)" rel="next"', page).group(1)
    assert "outcome=blocked" in next_link and "per_page=25" in next_link
    assert get(client, outcome="blocked", per_page=25, page=2).status_code == 200


def test_page_past_the_end_is_clamped_to_the_last_page(client):
    page = get(client, page=999).get_data(as_text=True)
    assert "Page 3 of 3" in page and "Showing 101–130 of 130 events" in page


def test_page_size_choices(client):
    assert len(listed_ids(get(client, per_page=25).get_data(as_text=True))) == 25
    assert len(listed_ids(get(client, per_page=100).get_data(as_text=True))) == 100


def test_single_page_has_no_pager(client):
    page = get(client, log_source="dns").get_data(as_text=True)
    assert 'class="pager"' not in page


# --------------------------------------------------------------------------- #
# Event detail
# --------------------------------------------------------------------------- #

def test_event_detail_shows_all_stored_fields(app, client):
    with app.app_context():
        row = dict(get_db().execute(
            "SELECT * FROM security_events WHERE batch_id = 1 AND source_line = 9").fetchone())
    resp = client.get(f"/events/{row['id']}")
    page = html.unescape(resp.get_data(as_text=True))

    assert resp.status_code == 200
    assert f"Event {row['id']}" in page
    for value in (row["event_time"], row["log_source"], row["event_type"], row["username"],
                  row["host"], row["src_ip"], row["dst_ip"], str(row["dst_port"])):
        assert value in page
    assert row["raw_line"] in page                       # original stored row
    assert "Original stored row" in page
    assert '"custom_note"' in page and "note-" in page    # extra column kept in details
    assert "generated.csv" in page and "CSV line" in page
    assert 'href="/ingestion?batch=1"' in page


def test_event_detail_shows_missing_values_as_dash(app, client):
    with app.app_context():
        event_id = get_db().execute(
            "SELECT id FROM security_events WHERE domain IS NULL AND src_port IS NULL LIMIT 1").fetchone()[0]
    page = client.get(f"/events/{event_id}").get_data(as_text=True)
    assert re.search(r"<dt>Domain</dt>\s*<dd>—</dd>", page)
    assert re.search(r"<dt>Source port</dt>\s*<dd>—</dd>", page)


def test_event_detail_lists_related_alerts(app, client):
    with app.app_context():
        row = get_db().execute(
            "SELECT ae.event_id, a.id, a.rule_id FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id LIMIT 1"
        ).fetchone()
    page = client.get(f"/events/{row['event_id']}").get_data(as_text=True)
    assert f"ALT-{row['id']:05d}" in page and row["rule_id"] in page


def test_event_without_alerts_says_so(app, client):
    with app.app_context():
        event_id = get_db().execute(
            "SELECT id FROM security_events WHERE id NOT IN (SELECT event_id FROM alert_events) LIMIT 1"
        ).fetchone()[0]
    assert "No alert has used this event as evidence." in client.get(f"/events/{event_id}").get_data(as_text=True)


def test_event_detail_back_link_keeps_the_list_view(client):
    page = client.get("/events/1", query_string={"outcome": "blocked", "page": "2", "q": "x<y"}).get_data(as_text=True)
    back = re.search(r'<a href="([^"]+)">‹ Back to events</a>', page).group(1)
    assert back.startswith("/events?") and "outcome=blocked" in back and "page=2" in back
    assert "<y" not in back


def test_list_links_to_detail_and_carries_filters(client):
    page = get(client, outcome="blocked").get_data(as_text=True)
    link = re.search(r'href="(/events/\d+\?[^"]*)" aria-label="Open event', page).group(1)
    assert "outcome=blocked" in link
    assert client.get(link).status_code == 200


@pytest.mark.parametrize("path,status", [("/events/999999", 404), ("/events/abc", 404), ("/events/0", 404),
                                          ("/events/-1", 404)])
def test_unknown_event_ids_are_404(client, path, status):
    assert client.get(path).status_code == status


def test_raw_text_is_escaped_in_detail(app, client, tmp_path):
    path = write_csv(tmp_path, "xss.csv", [
        "2026-12-01T00:00:00Z,auth,login,failed,bob,h1,203.0.113.5,10.0.0.1,22,,<script>alert(9)</script>"])
    import_csv(app, path)
    with app.app_context():
        event_id = get_db().execute("SELECT MAX(id) FROM security_events").fetchone()[0]
    page = client.get(f"/events/{event_id}").get_data(as_text=True)
    assert "<script>alert(9)</script>" not in page
    assert "&lt;script&gt;alert(9)&lt;/script&gt;" in page


# --------------------------------------------------------------------------- #
# Database errors
# --------------------------------------------------------------------------- #

def test_database_error_on_list_is_reported_safely(client, monkeypatch):
    def boom(db, filters):
        raise sqlite3.OperationalError("disk I/O error at /secret/path.sqlite")

    monkeypatch.setattr(events_service, "list_events", boom)
    resp = get(client)
    page = resp.get_data(as_text=True)
    assert resp.status_code == 500
    assert "could not be loaded" in page
    assert "/secret/path" not in page and "Traceback" not in page


def test_database_error_on_detail_is_reported_safely(client, monkeypatch):
    def boom(db, event_id):
        raise sqlite3.DatabaseError("malformed")

    monkeypatch.setattr(events_service, "get_event", boom)
    resp = client.get("/events/1")
    assert resp.status_code == 500
    assert "could not be loaded" in resp.get_data(as_text=True)


def test_missing_table_is_a_safe_error(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "blank.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "k"})      # schema never created
    resp = app.test_client().get("/events")
    assert resp.status_code == 500
    assert "could not be loaded" in resp.get_data(as_text=True)


# --------------------------------------------------------------------------- #
# Service layer
# --------------------------------------------------------------------------- #

def test_parse_filters_defaults_and_as_args():
    f = events_service.parse_filters({})
    assert f.as_args() == {} and f.active_count == 0 and f.notices == []

    f = events_service.parse_filters({"q": " bob ", "outcome": "FAILURE", "batch": "3", "page": "2"})
    assert f.as_args() == {"q": "bob", "outcome": "failure", "batch": 3, "page": 2}
    assert f.active_count == 3
    assert f.as_args(page="") == {"q": "bob", "outcome": "failure", "batch": 3}


def test_events_page_does_not_touch_detection(app, client):
    """Browsing events is read-only: no alerts or events change."""
    with app.app_context():
        before = tuple(get_db().execute(
            "SELECT (SELECT COUNT(*) FROM alerts), (SELECT COUNT(*) FROM security_events),"
            " (SELECT COUNT(*) FROM alert_events)").fetchone())
    get(client, q="host"); client.get("/events/1")
    with app.app_context():
        after = tuple(get_db().execute(
            "SELECT (SELECT COUNT(*) FROM alerts), (SELECT COUNT(*) FROM security_events),"
            " (SELECT COUNT(*) FROM alert_events)").fetchone())
    assert before == after