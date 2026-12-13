"""Tests for the filtered Events CSV export (run: python -m pytest)."""

import ast
import csv
import hashlib
import io
import re
import sqlite3
from pathlib import Path

import pytest

from app.database.db import get_db
from app.services import events as events_service
from app.services.events import EXPORT_COLUMNS, EXPORT_FILENAME

# Reuse the fixtures and helpers of the existing Events tests (same data, same filters).
try:                                    # `python -m pytest` (project root on sys.path)
    from tests.test_events_page import (  # noqa: F401  (pytest fixtures)
        SAMPLE, app, client, empty_app, empty_client, get, listed_ids, total_events,
    )
except ImportError:                     # bare `pytest` (tests/ directory on sys.path)
    from test_events_page import (  # noqa: F401
        SAMPLE, app, client, empty_app, empty_client, get, listed_ids, total_events,
    )

ROOT = Path(__file__).resolve().parent.parent
BOM = b"\xef\xbb\xbf"


# --------------------------------------------------------------------------- helpers

def export(client, **params):
    return client.get("/events/export.csv", query_string=params)


def parse(resp):
    """Decode a CSV response (checks the BOM) into (header, rows-as-dicts)."""
    body = resp.get_data()
    assert body.startswith(BOM)
    reader = csv.reader(io.StringIO(body[len(BOM):].decode("utf-8"), newline=""))
    rows = list(reader)
    header, data = rows[0], rows[1:]
    return header, [dict(zip(header, r)) for r in data]


def ids(resp):
    return [int(r["Event ID"]) for r in parse(resp)[1]]


def sql(app, query, params=()):
    with app.app_context():
        db = get_db()
        cur = db.execute(query, params)
        db.commit()
        return [tuple(r) for r in cur.fetchall()] if cur.description else cur.lastrowid


def table_ids(client, **params):
    """Every id the Events TABLE shows for these filters, walking all pages."""
    params = {k: v for k, v in params.items() if k not in ("per_page", "page")}
    found, page = [], 1
    while True:
        html = get(client, per_page=100, page=page, **params).get_data(as_text=True)
        pages = int(re.search(r"Page \d+ of (\d+)", html).group(1)) if "Page " in html else 1
        found += listed_ids(html)
        if page >= pages:
            return found
        page += 1


def add_event(app, **values):
    """Insert one event row directly (to craft hostile values the CSV importer might reject)."""
    with app.app_context():
        db = get_db()
        batch = values.pop("batch_id", None)
        if batch is None:
            batch = db.execute("SELECT MIN(id) FROM ingestion_batches").fetchone()[0]
        line = db.execute("SELECT COALESCE(MAX(source_line), 0) + 1 FROM security_events WHERE batch_id = ?",
                          (batch,)).fetchone()[0]
        row = {"batch_id": batch, "source_line": line, "event_time": "2026-12-05T10:00:00Z",
               "log_source": "auth", "event_type": "auth.login", "outcome": "success",
               "raw_line": "RAW-LINE-SECRET,with,commas", "ground_truth_label": "GT-LABEL-SECRET"}
        row.update(values)
        cols = ", ".join(row)
        db.execute(f"INSERT INTO security_events ({cols}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
        db.commit()
        return db.execute("SELECT MAX(id) FROM security_events").fetchone()[0]


def add_batch(app, name):
    with app.app_context():
        db = get_db()
        db.execute(
            "INSERT INTO ingestion_batches (source_name, file_sha256, status, rows_total, rows_accepted, "
            "rows_rejected, started_at, completed_at) VALUES (?, ?, 'completed', 1, 1, 0, "
            "'2026-12-05T09:00:00Z', '2026-12-05T09:01:00Z')",
            (name, hashlib.sha256(name.encode()).hexdigest()))
        db.commit()
        return db.execute("SELECT MAX(id) FROM ingestion_batches").fetchone()[0]


# --------------------------------------------------------------------------- basics & headers

def test_export_without_filters_returns_every_event(app, client):
    resp = export(client)
    assert resp.status_code == 200
    header, rows = parse(resp)
    assert tuple(header) == EXPORT_COLUMNS
    assert len(rows) == total_events(app) == 130
    assert sorted(int(r["Event ID"]) for r in rows) == sorted(r[0] for r in sql(app, "SELECT id FROM security_events"))


def test_response_headers(client):
    resp = export(client)
    assert resp.headers["Content-Type"] == "text/csv; charset=utf-8"
    assert resp.headers["Content-Disposition"] == f'attachment; filename="{EXPORT_FILENAME}"'
    assert EXPORT_FILENAME == "sentinel-events.csv"
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"


def test_utf8_bom_header_and_crlf_line_endings(client):
    body = export(client).get_data()
    assert body.startswith(BOM) and not body.startswith(BOM + BOM)
    text = body[3:].decode("utf-8")
    assert text.split("\r\n", 1)[0] == ",".join(EXPORT_COLUMNS)
    assert text.endswith("\r\n") and "\n" not in text.replace("\r\n", "")


def test_filename_is_fixed_whatever_the_query(client):
    for params in ({}, {"q": 'x"; filename="evil.exe', "outcome": "failure"}, {"batch": "1", "sort": "oldest"},
                   {"q": "a\r\nSet-Cookie: x=1"}):
        resp = export(client, **params)
        assert resp.headers["Content-Disposition"] == 'attachment; filename="sentinel-events.csv"'
        assert "Set-Cookie" not in resp.headers


def test_only_get_is_allowed_and_detail_route_still_works(client):
    assert client.post("/events/export.csv").status_code == 405
    assert client.get("/events/export").status_code == 404
    assert client.get("/events/1").status_code == 200
    assert client.get("/events/999999").status_code == 404


def test_export_is_read_only(app, client):
    before = sql(app, "SELECT COUNT(*), MAX(id) FROM security_events")
    batches = sql(app, "SELECT COUNT(*) FROM ingestion_batches")
    export(client, q="a"); export(client)
    assert sql(app, "SELECT COUNT(*), MAX(id) FROM security_events") == before
    assert sql(app, "SELECT COUNT(*) FROM ingestion_batches") == batches


# --------------------------------------------------------------------------- all pages, not the current page

def test_export_includes_all_pages_and_ignores_paging(client):
    full = ids(export(client))
    for params in ({"per_page": 25}, {"per_page": 25, "page": 3}, {"page": 99}, {"per_page": 100, "page": 2}):
        assert ids(export(client, **params)) == full
    assert len(full) == 130 > 100                      # more than the largest page size


def test_export_matches_the_table_across_every_page(client):
    for params in ({}, {"outcome": "failure"}, {"sort": "oldest"}, {"alerted": "yes"}, {"q": "host-1"}):
        assert ids(export(client, **params)) == table_ids(client, **params), params


# --------------------------------------------------------------------------- each filter

def expected(app, where="1=1", params=(), order="DESC"):
    return [r[0] for r in sql(app, f"SELECT id FROM security_events WHERE {where} ORDER BY event_time {order}, id {order}", params)]


def test_filter_outcome(app, client):
    for outcome in ("failure", "blocked", "success", "unknown"):
        assert ids(export(client, outcome=outcome)) == expected(app, "outcome = ?", (outcome,))
    assert ids(export(client, outcome="FAILURE")) == expected(app, "outcome = 'failure'")


def test_filter_log_source_and_event_type(app, client):
    assert ids(export(client, log_source="firewall")) == expected(app, "log_source = 'firewall'")
    assert ids(export(client, event_type="dns.query")) == expected(app, "event_type = 'dns.query'")
    assert 0 < len(ids(export(client, log_source="firewall"))) < 130


def test_filter_import_batch(app, client):
    for (batch,) in sql(app, "SELECT id FROM ingestion_batches"):
        got = parse(export(client, batch=batch))[1]
        assert [int(r["Event ID"]) for r in got] == expected(app, "batch_id = ?", (batch,))
        assert {r["Import ID"] for r in got} <= {str(batch)}


def test_filter_date_range_is_inclusive_and_utc(app, client):
    assert ids(export(client, date_from="2026-11-02", date_to="2026-11-03")) == expected(
        app, "event_time >= '2026-11-02T00:00:00Z' AND event_time <= '2026-11-03T23:59:59Z'")
    assert ids(export(client, date_from="2026-11-30")) == expected(app, "event_time >= '2026-11-30T00:00:00Z'")
    assert ids(export(client, date_to="2026-11-01")) == expected(app, "event_time <= '2026-11-01T23:59:59Z'")
    one_day = ids(export(client, date_from="2026-11-05", date_to="2026-11-05"))
    assert len(one_day) == 24 and one_day == table_ids(client, date_from="2026-11-05", date_to="2026-11-05")


def test_date_to_includes_the_last_second_of_the_day(app, client):
    last = add_event(app, event_time="2026-12-20T23:59:59Z")
    first = add_event(app, event_time="2026-12-20T00:00:00Z")
    nxt = add_event(app, event_time="2026-12-21T00:00:00Z")
    got = ids(export(client, date_from="2026-12-20", date_to="2026-12-20"))
    assert set(got) == {first, last} and nxt not in got


def test_filter_alert_status(app, client):
    yes, no = ids(export(client, alerted="yes")), ids(export(client, alerted="no"))
    linked = {r[0] for r in sql(app, "SELECT DISTINCT event_id FROM alert_events")}
    assert yes and no and set(yes) == linked and not set(yes) & set(no)
    assert len(yes) + len(no) == 130


def test_alert_columns_match_the_table(app, client):
    rows = {int(r["Event ID"]): r for r in parse(export(client))[1]}
    html = get(client, per_page=100, outcome="failure").get_data(as_text=True)
    linked = {r[0]: (r[1], r[2]) for r in sql(
        app, "SELECT ae.event_id, COUNT(*), MAX(CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
             "WHEN 'medium' THEN 2 ELSE 1 END) FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id GROUP BY ae.event_id")}
    names = {4: "critical", 3: "high", 2: "medium", 1: "low"}
    assert linked
    for event_id, row in rows.items():
        if event_id in linked:
            assert row["Alerts"] == str(linked[event_id][0]) and row["Highest alert severity"] == names[linked[event_id][1]]
        else:
            assert row["Alerts"] == "0" and row["Highest alert severity"] == ""   # no severity without a real alert
    assert html


def test_filter_search_text(app, client):
    assert ids(export(client, q="evil.example")) == expected(app, "domain LIKE '%evil.example%'")
    assert ids(export(client, q="HOST-1")) == ids(export(client, q="host-1")) != []
    first_id = ids(export(client))[0]
    assert first_id in ids(export(client, q=str(first_id)))                    # numeric search also matches the id


def test_combined_filters(app, client):
    params = dict(outcome="failure", log_source="auth", date_from="2026-11-01", date_to="2026-11-04",
                  q="user1", sort="oldest")
    want = expected(app, "outcome='failure' AND log_source='auth' AND event_time >= '2026-11-01T00:00:00Z' "
                         "AND event_time <= '2026-11-04T23:59:59Z' AND (username LIKE '%user1%' OR host LIKE '%user1%' "
                         "OR src_ip LIKE '%user1%' OR dst_ip LIKE '%user1%' OR domain LIKE '%user1%' "
                         "OR event_type LIKE '%user1%' OR log_source LIKE '%user1%')", order="ASC")
    assert want
    assert ids(export(client, **params)) == want == table_ids(client, **params)
    assert ids(export(client, alerted="no", batch=2, outcome="failure")) == table_ids(client, alerted="no", batch=2, outcome="failure")


# --------------------------------------------------------------------------- search & special characters

def test_search_special_characters_are_literal_and_safe(app, client):
    add_event(app, host="we_ird%host", username="back\\slash", user_agent="q'uote\"d")
    add_event(app, host="plain-host")
    assert len(ids(export(client, q="we_ird%host"))) == 1
    assert len(ids(export(client, q="%"))) == 1                    # % is literal, not a wildcard
    underscore = sql(app, "SELECT id FROM security_events WHERE " + " OR ".join(
        f"instr({c}, '_') > 0" for c in ("username", "host", "src_ip", "dst_ip", "domain", "event_type", "log_source")))
    assert sorted(ids(export(client, q="_"))) == sorted(r[0] for r in underscore)   # _ is literal, not "any character"
    assert 0 < len(underscore) < 132
    assert len(ids(export(client, q="\\"))) == 1
    for hostile in ("' OR 1=1 --", "'; DROP TABLE security_events; --", '"', "ünï©ode ✓", "x" * 500):
        resp = export(client, q=hostile)
        assert resp.status_code == 200 and ids(resp) == [], hostile
    assert total_events(app) == 132                                # nothing was dropped


def test_overlong_search_is_shortened_like_the_page(client):
    assert ids(export(client, q="host-1" + "z" * 200)) == ids(export(client, q=("host-1" + "z" * 200)[:100]))


# --------------------------------------------------------------------------- sorting

def test_sorting_newest_and_oldest(app, client):
    newest, oldest = ids(export(client)), ids(export(client, sort="oldest"))
    assert newest == expected(app) == ids(export(client, sort="newest"))
    assert oldest == expected(app, order="ASC") == newest[::-1]
    times = [r["Event time (UTC)"] for r in parse(export(client, sort="oldest"))[1]]
    assert times == sorted(times)
    assert oldest == table_ids(client, sort="oldest")


def test_equal_timestamps_are_ordered_by_id_like_the_table(app, client):
    a = add_event(app, event_time="2026-12-09T00:00:00Z")
    b = add_event(app, event_time="2026-12-09T00:00:00Z")
    assert ids(export(client, date_from="2026-12-09")) == [b, a]
    assert ids(export(client, date_from="2026-12-09", sort="oldest")) == [a, b]


# --------------------------------------------------------------------------- empty states

def test_empty_database_gives_a_header_only_csv(empty_client):
    resp = export(empty_client)
    assert resp.status_code == 200
    assert resp.get_data() == BOM + (",".join(EXPORT_COLUMNS) + "\r\n").encode("utf-8")
    assert resp.headers["Content-Disposition"].startswith("attachment")


def test_empty_filtered_result_gives_a_header_only_csv(client):
    resp = export(client, q="no-such-thing-anywhere")
    assert resp.status_code == 200
    header, rows = parse(resp)
    assert tuple(header) == EXPORT_COLUMNS and rows == []
    assert export(client, date_from="2030-01-01").get_data().count(b"\r\n") == 1


# --------------------------------------------------------------------------- invalid filters

def test_invalid_filter_values_are_dropped_exactly_like_the_page(client):
    everything = ids(export(client))
    for params in ({"outcome": "bogus"}, {"alerted": "maybe"}, {"sort": "sideways"}, {"batch": "abc"},
                   {"batch": "-1"}, {"batch": "0"}, {"date_from": "not-a-date"}, {"date_to": "2026-13-45"},
                   {"date_from": "2026-12-01", "date_to": "2026-11-01"}, {"per_page": "7"}, {"page": "x"},
                   {"log_source": "a" * 65}, {"event_type": "b" * 65}):
        resp = export(client, **params)
        assert resp.status_code == 200, params
        assert ids(resp) == everything, params
        assert ids(resp) == table_ids(client, **params), params


def test_batch_filter_for_a_missing_import_is_empty_not_an_error(client):
    assert ids(export(client, batch=999999)) == []


# --------------------------------------------------------------------------- never export these

def test_raw_line_and_ground_truth_label_are_never_exported(app, client):
    add_event(app)
    resp = export(client)
    header, rows = parse(resp)
    body = resp.get_data(as_text=True)
    assert not any("raw" in h.lower() or "ground" in h.lower() or "label" in h.lower() for h in header)
    raw_lines = [r[0] for r in sql(app, "SELECT raw_line FROM security_events")]
    assert raw_lines and not any(raw in body for raw in raw_lines)
    labels = {r[0] for r in sql(app, "SELECT DISTINCT ground_truth_label FROM security_events WHERE ground_truth_label IS NOT NULL")}
    assert "suspicious" in labels and "GT-LABEL-SECRET" in labels
    cells = {value for row in rows for value in row.values()}
    assert not cells & labels                                          # no cell is a label value
    assert "GT-LABEL-SECRET" not in body and "RAW-LINE-SECRET" not in body
    assert not any("ground_truth" in value for value in cells)         # not even inside the extra-fields JSON


def test_service_never_selects_the_forbidden_columns():
    tree = ast.parse((ROOT / "app/services/events.py").read_text(encoding="utf-8"))
    sql_strings = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            sql_strings.append(node.value)
    export_sql = events_service._EXPORT_SQL + " ".join(events_service.EXPORT_COLUMNS)
    assert "raw_line" not in export_sql and "ground_truth_label" not in export_sql
    # get_event uses e.* for the detail page (not part of the export); the export code names columns one by one
    assert "e.*" not in export_sql
    assert any("raw_line" not in s and "ground_truth" not in s for s in sql_strings)


def test_export_reuses_the_table_filter_and_order_code():
    import inspect
    source = inspect.getsource(events_service.export_events)
    assert "_where(f)" in source and "_order_by(f)" in source
    assert "_order_by(f)" in inspect.getsource(events_service.list_events)


# --------------------------------------------------------------------------- formula injection & quoting

HOSTILE = {
    "username": "=cmd|' /c calc'!a0",
    "host": "@sum(1+1)",
    "domain": "-2+3.example",
    "user_agent": "\t=1+1",
    "details": '{"k": "=1+1"}',
}


def test_formula_like_values_are_neutralised(app, client):
    batch = add_batch(app, "=evil-file.csv")
    eid = add_event(app, batch_id=batch, **HOSTILE)
    row = {int(r["Event ID"]): r for r in parse(export(client))[1]}[eid]
    assert row["Username"] == "'=cmd|' /c calc'!a0"
    assert row["Host"] == "'@sum(1+1)"
    assert row["Domain"] == "'-2+3.example"
    assert row["User agent"] == "'\t=1+1"
    assert row["Import file"] == "'=evil-file.csv"
    assert row["Extra fields (JSON)"] == '{"k": "=1+1"}'              # starts with "{": not a formula


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r", "\n"])
def test_every_dangerous_prefix_is_neutralised(app, client, prefix):
    eid = add_event(app, user_agent=f"{prefix}payload")
    row = {int(r["Event ID"]): r for r in parse(export(client))[1]}[eid]
    assert row["User agent"] == f"'{prefix}payload"


def test_no_cell_in_the_whole_export_starts_with_a_formula_character(app, client):
    batch = add_batch(app, "@name.csv")
    for prefix in "=+-@\t\r\n":
        add_event(app, batch_id=batch, user_agent=f"{prefix}x", username=f"{prefix}y")
    for row in parse(export(client))[1]:
        for column, value in row.items():
            assert not value.startswith(("=", "+", "-", "@", "\t", "\r", "\n")), (column, value)


def test_commas_quotes_newlines_and_unicode_round_trip(app, client):
    nasty = 'a,b "quoted"\nsecond line, ünï©ode ✓'
    eid = add_event(app, user_agent=nasty)
    resp = export(client)
    assert {int(r["Event ID"]): r for r in parse(resp)[1]}[eid]["User agent"] == nasty
    assert resp.get_data().decode("utf-8-sig")                      # valid UTF-8
    # a Windows spreadsheet reader sees exactly the same number of records as events
    assert len(list(csv.reader(io.StringIO(resp.get_data(as_text=True)[1:], newline="")))) == 1 + total_events(app)


def test_numbers_are_not_mangled_and_blanks_are_empty(app, client):
    eid = add_event(app, src_port=0, bytes_out=0, bytes_in=7)
    row = {int(r["Event ID"]): r for r in parse(export(client))[1]}[eid]
    assert (row["Source port"], row["Bytes out"], row["Bytes in"]) == ("0", "0", "7")
    assert (row["Host"], row["Destination IP"], row["Protocol"]) == ("", "", "")      # NULL → empty, not "None"
    assert "None" not in export(client).get_data(as_text=True)


# --------------------------------------------------------------------------- useful & import metadata

def test_event_and_import_fields_are_correct(app, client):
    rows = parse(export(client, batch=2))[1] if sql(app, "SELECT 1 FROM ingestion_batches WHERE id = 2") else []
    sample_batch = sql(app, "SELECT id FROM ingestion_batches WHERE source_name = 'sample_security_events.csv'")[0][0]
    rows = parse(export(client, batch=sample_batch))[1]
    assert rows
    db_row = sql(app, "SELECT id, event_time, log_source, event_type, outcome, username, host, src_ip, src_port, dst_ip, "
                      "dst_port, protocol, geo_country, bytes_out, bytes_in, ingested_at, source_line, batch_id "
                      "FROM security_events WHERE id = ?", (int(rows[0]["Event ID"]),))[0]
    r = rows[0]
    assert (r["Event time (UTC)"], r["Log source"], r["Event type"], r["Outcome"]) == db_row[1:5]
    assert (r["Username"], r["Host"], r["Source IP"], r["Destination IP"]) == (db_row[5], db_row[6], db_row[7], db_row[9])
    assert r["Source port"] == str(db_row[8]) and r["Destination port"] == str(db_row[10])
    assert r["Protocol"] == db_row[11] and r["Country"] == db_row[12]
    assert r["Ingested (UTC)"] == db_row[15] and r["Source line"] == str(db_row[16])
    batch = sql(app, "SELECT source_name, status, started_at FROM ingestion_batches WHERE id = ?", (sample_batch,))[0]
    assert (r["Import ID"], r["Import file"], r["Import status"], r["Import started (UTC)"]) == (str(sample_batch), *batch)
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", r["Event time (UTC)"])


# --------------------------------------------------------------------------- streaming & row limit

def test_rows_are_streamed_in_chunks(app, monkeypatch):
    monkeypatch.setattr(events_service, "EXPORT_CHUNK", 7)
    with app.app_context():
        total, chunks = events_service.export_events(get_db(), events_service.parse_filters({}))
        parts = list(chunks)
    assert total == 130 and len(parts) == -(-130 // 7) == 19          # 7 rows per chunk, exactly
    assert parts[0].startswith(BOM) and all(not p.startswith(BOM) for p in parts[1:])
    text = b"".join(parts)[3:].decode("utf-8")
    assert text.count("Event ID") == 1                                   # the header only once
    assert len(list(csv.reader(io.StringIO(text, newline="")))) == 131


def test_export_over_the_chunk_boundary_matches_a_single_chunk(app, client, monkeypatch):
    whole = export(client).get_data()
    monkeypatch.setattr(events_service, "EXPORT_CHUNK", 13)
    assert export(client).get_data() == whole


def test_row_limit_is_enforced_with_a_clear_error(app, client, monkeypatch):
    monkeypatch.setattr(events_service, "EXPORT_ROW_LIMIT", 129)
    resp = export(client)
    page = resp.get_data(as_text=True)
    assert resp.status_code == 413
    assert "130 events" in page and "129-event limit" in page and "Narrow the filters" in page
    assert "attachment" not in resp.headers.get("Content-Disposition", "") and resp.mimetype == "text/html"
    narrowed = export(client, outcome="failure")
    assert narrowed.status_code == 200 and narrowed.mimetype == "text/csv"


def test_row_limit_boundary_is_inclusive(client, monkeypatch):
    monkeypatch.setattr(events_service, "EXPORT_ROW_LIMIT", 130)
    resp = export(client)
    assert resp.status_code == 200 and len(ids(resp)) == 130


def test_real_limit_is_documented_and_reasonable():
    assert events_service.EXPORT_ROW_LIMIT == 50_000 and 100 <= events_service.EXPORT_CHUNK <= 10_000


# --------------------------------------------------------------------------- database errors

def test_database_error_before_streaming_is_a_safe_500(client, monkeypatch):
    def boom(*a, **k):
        raise sqlite3.OperationalError("disk I/O error at /secret/path.sqlite")
    monkeypatch.setattr(events_service, "export_events", boom)
    resp = export(client)
    page = resp.get_data(as_text=True)
    assert resp.status_code == 500 and resp.mimetype == "text/html"
    assert "could not be exported" in page
    assert "/secret/path" not in page and "OperationalError" not in page and "Traceback" not in page
    assert "attachment" not in resp.headers.get("Content-Disposition", "")


def test_real_sqlite_failure_is_a_safe_500(app, client):
    sql(app, "ALTER TABLE security_events RENAME TO security_events_gone")
    resp = export(client)
    assert resp.status_code == 500 and "could not be exported" in resp.get_data(as_text=True)
    assert not resp.get_data().startswith(BOM)


def test_events_page_error_handling_is_unchanged(client, monkeypatch):
    def boom(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(events_service, "list_events", boom)
    resp = get(client)
    assert resp.status_code == 500 and "could not be loaded" in resp.get_data(as_text=True)


# --------------------------------------------------------------------------- button & filter preservation

def export_href(html):
    m = re.search(r'<a class="btn" id="export-csv" href="([^"]+)"', html)
    assert m, "Export CSV button missing"
    return m.group(1).replace("&amp;", "&")


def test_export_button_is_on_the_events_page(client):
    html = get(client).get_data(as_text=True)
    assert ">Export CSV</a>" in html
    assert export_href(html) == "/events/export.csv"
    assert "all pages" in html


def test_button_carries_every_active_filter_and_sort_but_not_paging(client):
    params = dict(q="host-1", outcome="failure", log_source="auth", event_type="auth.login", batch="1",
                  date_from="2026-11-01", date_to="2026-11-30", alerted="no", sort="oldest", per_page="25", page="2")
    href = export_href(get(client, **params).get_data(as_text=True))
    from urllib.parse import parse_qs, urlsplit
    assert urlsplit(href).path == "/events/export.csv"
    query = {k: v[0] for k, v in parse_qs(urlsplit(href).query).items()}
    assert query == {"q": "host-1", "outcome": "failure", "log_source": "auth", "event_type": "auth.login",
                     "batch": "1", "date_from": "2026-11-01", "date_to": "2026-11-30", "alerted": "no", "sort": "oldest"}


def test_button_drops_invalid_filters_and_escapes_text(client):
    href = export_href(get(client, outcome="bogus", q='"><script>x</script>').get_data(as_text=True))
    assert "bogus" not in href and "<script>" not in href and "outcome" not in href
    assert "%3Cscript%3E" in href


def test_following_the_button_exports_what_the_table_shows(client):
    params = dict(outcome="failure", sort="oldest", per_page="25", page="2")
    href = export_href(get(client, **params).get_data(as_text=True))
    assert ids(client.get(href)) == table_ids(client, outcome="failure", sort="oldest")


def test_button_when_filters_match_nothing_downloads_a_header_only_file(client):
    html = get(client, q="nothing-matches-this").get_data(as_text=True)
    assert "No matching events" in html and "Export CSV" in html
    assert ids(client.get(export_href(html))) == []


def test_no_button_when_the_database_is_empty(empty_client):
    html = get(empty_client).get_data(as_text=True)
    assert "No events yet" in html and "export-csv" not in html


# --------------------------------------------------------------------------- Events page regression

def test_events_page_regression(app, client):
    page = get(client).get_data(as_text=True)
    assert "Showing 1–50 of 130 events" in page and len(listed_ids(page)) == 50
    assert page.count('class="pager"') == 1 or "Page 1 of 3" in page
    assert "Apply filters" in page and 'id="event-table"' in page
    pager_links = re.findall(r'href="(/events\?[^"]*)"', page)
    assert pager_links and not any("export" in link for link in pager_links)
    detail = client.get(f"/events/{listed_ids(page)[0]}?outcome=failure")
    assert detail.status_code == 200 and "export.csv" not in detail.get_data(as_text=True)
    assert get(client, outcome="failure", per_page=25).get_data(as_text=True).count("Open event") >= 1