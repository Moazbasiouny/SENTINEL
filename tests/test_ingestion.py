"""Tests for app/services/ingestion.py (run from the project root: python -m pytest)."""

import sqlite3
from pathlib import Path

import pytest

from app.services import ingestion
from app.services.ingestion import (
    DuplicateImportError,
    IngestionError,
    ingest_file,
    read_csv_file,
    validate_event,
    validate_events,
)

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "app" / "database" / "schema.sql"
SAMPLE = ROOT / "app" / "database" / "sample_security_events.csv"

HEADER = (
    "event_time,log_source,event_type,outcome,username,host,src_ip,src_port,"
    "dst_ip,dst_port,protocol,geo_country,domain,user_agent,bytes_out,bytes_in,"
    "ground_truth_label"
)
GOOD = "2026-11-30T08:00:00Z,auth,login,failed,Admin,Server-01,203.0.113.10,51001,10.0.0.10,443,TCP,eg,,,120,80,suspicious"


@pytest.fixture
def db():
    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    yield conn
    conn.close()


def write(tmp_path, *lines, name="in.csv"):
    path = tmp_path / name
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def count(db, table):
    return db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def test_sample_csv_all_rows_accepted(db):
    r = ingest_file(db, SAMPLE)
    assert (r.status, r.rows_total, r.rows_accepted, r.rows_rejected) == ("completed", 10, 10, 0)
    rows = db.execute("SELECT * FROM security_events ORDER BY source_line").fetchall()
    assert [x["source_line"] for x in rows] == list(range(2, 12))
    assert {x["outcome"] for x in rows} == {"failure", "success"}
    assert {x["protocol"] for x in rows} == {"tcp", "udp"}
    assert all(isinstance(x["src_port"], int) and isinstance(x["bytes_out"], int) for x in rows)
    assert rows[6]["bytes_out"] == 1_200_000_000
    batch = db.execute("SELECT * FROM ingestion_batches").fetchone()
    assert batch["status"] == "completed" and batch["completed_at"] and batch["source_name"] == SAMPLE.name


def test_normalization(db, tmp_path):
    line = GOOD.replace("2026-11-30T08:00:00Z", "2026-11-30T10:00:00.9+02:00")
    ingest_file(db, write(tmp_path, HEADER, line))
    row = db.execute("SELECT * FROM security_events").fetchone()
    assert row["event_time"] == "2026-11-30T08:00:00Z"
    assert (row["username"], row["host"], row["geo_country"]) == ("admin", "server-01", "EG")
    assert row["raw_line"] == line


@pytest.mark.parametrize("bad_line, field", [
    (GOOD.replace("2026-11-30T08:00:00Z", "2026-11-30T08:00:00"), "event_time"),   # naive
    (GOOD.replace("2026-11-30T08:00:00Z", "2026-13-40T08:00:00Z"), "event_time"),
    (GOOD.replace(",failed,", ",weird,"), "outcome"),
    (GOOD.replace("203.0.113.10", "999.1.1.1"), "src_ip"),
    (GOOD.replace("203.0.113.10", ""), "src_ip"),
    (GOOD.replace(",51001,", ",70000,"), "src_port"),
    (GOOD.replace(",51001,", ",-1,"), "src_port"),
    (GOOD.replace(",120,80,", ",1.5,80,"), "bytes_out"),
    (GOOD.replace(",120,80,", ",120,-5,"), "bytes_in"),
    (GOOD.replace(",eg,", ",EGY,"), "geo_country"),
    (GOOD.replace("TCP", "x" * 17), "protocol"),
])
def test_invalid_rows_rejected_with_reason(db, tmp_path, bad_line, field):
    r = ingest_file(db, write(tmp_path, HEADER, GOOD, bad_line))
    assert (r.status, r.rows_total, r.rows_accepted, r.rows_rejected) == ("completed_with_errors", 2, 1, 1)
    err = r.errors[0]
    assert err.line_number == 3 and field in err.field_name and err.reason
    stored = db.execute("SELECT line_number, field_name, reason, raw_line FROM ingestion_errors").fetchone()
    assert stored["line_number"] == 3 and stored["raw_line"] == bad_line
    assert count(db, "security_events") == 1


def test_wrong_field_count_and_blank_lines(db, tmp_path):
    r = ingest_file(db, write(tmp_path, HEADER, GOOD, "", "a,b,c"))
    assert (r.rows_total, r.rows_accepted, r.rows_rejected, r.blank_lines_skipped) == (2, 1, 1, 1)
    assert r.errors[0].line_number == 4


def test_multiline_quoted_field_keeps_start_line(db, tmp_path):
    multi = GOOD.replace(",,,120", ',,"agent\nsecond line",120')
    r = ingest_file(db, write(tmp_path, HEADER, multi, GOOD.replace("51001", "51002")))
    assert r.rows_accepted == 2
    lines = [x[0] for x in db.execute("SELECT source_line FROM security_events ORDER BY id")]
    assert lines == [2, 4]


def test_unknown_columns_go_to_details(db, tmp_path):
    r = ingest_file(db, write(tmp_path, HEADER + ",session", GOOD + ",abc123"))
    assert r.extra_columns == ("session",)
    assert db.execute("SELECT details FROM security_events").fetchone()[0] == '{"session": "abc123"}'


def test_error_cap_keeps_true_rejected_count(db, tmp_path):
    bad = GOOD.replace("203.0.113.10", "nope")
    r = ingest_file(db, write(tmp_path, HEADER, GOOD, *[bad] * 7), max_errors=3)
    assert r.rows_rejected == 7 and len(r.errors) == 3 and r.errors_truncated
    assert count(db, "ingestion_errors") == 3
    assert db.execute("SELECT rows_rejected FROM ingestion_batches").fetchone()[0] == 7


def test_duplicate_import_refused_and_nothing_added(db):
    ingest_file(db, SAMPLE)
    with pytest.raises(DuplicateImportError) as exc:
        ingest_file(db, SAMPLE)
    assert exc.value.existing_batch_id == 1
    assert (count(db, "ingestion_batches"), count(db, "security_events")) == (1, 10)
    assert not db.in_transaction


def test_all_rows_rejected_is_failed_and_retryable(db, tmp_path):
    path = write(tmp_path, HEADER, GOOD.replace("203.0.113.10", "nope"))
    r = ingest_file(db, path)
    assert r.status == "failed" and r.rows_accepted == 0 and r.rows_rejected == 1 and r.failure_reason
    assert count(db, "security_events") == 0
    # same name, corrected content -> different hash, and a failed batch never blocks retries
    assert ingest_file(db, path).status == "failed"
    assert count(db, "ingestion_batches") == 2


@pytest.mark.parametrize("content, text", [
    (b"", "empty"),
    (b"event_time,outcome\n1,2\n", "Missing required columns"),
    (b"\xff\xfe\x00bad", "UTF-8"),
])
def test_file_level_failures_are_recorded_not_raised(db, tmp_path, content, text):
    path = tmp_path / "bad.csv"
    path.write_bytes(content)
    r = ingest_file(db, path)
    assert r.status == "failed" and text in r.failure_reason
    assert count(db, "security_events") == 0


def test_database_failure_rolls_back_everything(db, tmp_path, monkeypatch):
    path = write(tmp_path, HEADER, GOOD, GOOD.replace("51001", "51002"))
    # Make the schema reject the 2nd row, as if validation and schema had drifted apart.
    original = ingestion._parse_csv_text

    def corrupt(text, max_errors=1000):
        parsed = original(text, max_errors)
        parsed.events[1]["outcome"] = "NOT-ALLOWED"
        return parsed

    monkeypatch.setattr(ingestion, "_parse_csv_text", corrupt)
    with pytest.raises(IngestionError) as exc:
        ingest_file(db, path)
    assert count(db, "security_events") == 0 and count(db, "ingestion_errors") == 0
    # only the audit row for the failed attempt remains, and it is 'failed'
    batches = db.execute("SELECT status, rows_total FROM ingestion_batches").fetchall()
    assert [tuple(b) for b in batches] == [("failed", 0)]
    assert exc.value.batch_id is not None and not db.in_transaction


def test_open_transaction_is_refused(db, tmp_path):
    db.execute("BEGIN")
    db.execute("INSERT INTO ingestion_batches (source_name, file_sha256) VALUES ('x', ?)", ("0" * 64,))
    with pytest.raises(IngestionError):
        ingest_file(db, write(tmp_path, HEADER, GOOD))
    assert db.in_transaction          # caller's work untouched


def test_source_name_is_filename_only(db, tmp_path):
    r = ingest_file(db, write(tmp_path, HEADER, GOOD), source_name="C:\\Users\\me\\logs/evil.csv")
    assert r.source_name == "evil.csv"
    with pytest.raises(ValueError):
        ingest_file(db, write(tmp_path, HEADER, GOOD, name="b.csv"), source_name="dir/")


def test_ground_truth_label_never_affects_validation(db, tmp_path):
    lines = [GOOD.replace("suspicious", label) for label in ("", "normal", "x" * 300)]
    r = ingest_file(db, write(tmp_path, HEADER, *lines))
    assert (r.rows_total, r.rows_accepted, r.rows_rejected) == (3, 3, 0)
    labels = [x[0] for x in db.execute("SELECT ground_truth_label FROM security_events ORDER BY source_line")]
    assert labels == [None, "normal", "x" * 100]


def test_legacy_functions_still_work(tmp_path):
    rows = read_csv_file(SAMPLE)
    assert len(rows) == 10
    valid, invalid = validate_events(rows)
    assert len(valid) == 10 and invalid == []
    rows[0]["src_ip"] = ""
    valid, invalid = validate_events(rows)
    assert invalid[0]["line_number"] == 2 and invalid[0]["raw_data"] is rows[0]
    assert validate_event({"event_time": "", "outcome": "?"})
    with pytest.raises(ValueError, match="Missing required columns"):
        read_csv_file(write(tmp_path, "a,b", "1,2"))


def test_flask_wrapper_uses_get_db(tmp_path):
    from app import create_app
    from app.database.db import init_db
    from app.services.ingestion import ingest_csv

    app = create_app(test_config={"DATABASE": str(tmp_path / "t.db")})
    with app.app_context():
        init_db()
        assert ingest_csv(SAMPLE).rows_accepted == 10


def test_timestamps_before_1970_rejected(db, tmp_path):
    r = ingest_file(db, write(tmp_path, HEADER, GOOD, GOOD.replace("2026-11-30T08:00:00Z", "1969-12-31T23:59:59Z")))
    assert r.rows_rejected == 1 and "1970" in r.errors[0].reason