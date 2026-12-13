"""Tests for the Data Ingestion page (run: python -m pytest)."""

import io
import re
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db, init_db
from app.database.seed import seed_database
from app.services import uploads
from app.services.detection import run_detection
from app.services.ingestion import IngestionError, IngestionResult

SAMPLE = Path(__file__).resolve().parent.parent / "app" / "database" / "sample_security_events.csv"

HEADER = ("event_time,log_source,event_type,outcome,username,host,src_ip,"
          "src_port,dst_ip,dst_port,protocol,geo_country,domain,user_agent,"
          "bytes_out,bytes_in,ground_truth_label")
GOOD_ROW = ("2026-11-30T08:00:00Z,auth,login,failed,admin,server-01,203.0.113.10,"
            "51001,10.0.0.10,443,TCP,EG,,,120,80,suspicious")


def csv_text(*rows, header=HEADER):
    return "\n".join([header, *rows]) + "\n"


def make_app(tmp_path, **extra):
    app = create_app(test_config={"DATABASE": str(tmp_path / "t.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test", **extra})
    with app.app_context():
        init_db()
        seed_database()
    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


@pytest.fixture
def client(app):
    return app.test_client()


def upload(client, content, name="events.csv", follow=True, field="file"):
    if isinstance(content, str):
        content = content.encode("utf-8")
    return client.post(
        "/ingestion/upload",
        data={field: (io.BytesIO(content), name)},
        content_type="multipart/form-data",
        follow_redirects=follow,
    )


def db_scalar(app, sql, *params):
    with app.app_context():
        return get_db().execute(sql, params).fetchone()[0]


def batches(app):
    return db_scalar(app, "SELECT COUNT(*) FROM ingestion_batches")


def events(app):
    return db_scalar(app, "SELECT COUNT(*) FROM security_events")


def stat(page, name):
    match = re.search(rf'data-stat="{name}">(\d+)<', page)
    assert match, f"stat {name} not on page"
    return int(match.group(1))


# --------------------------------------------------------------------------- #
# Page and navigation
# --------------------------------------------------------------------------- #

def test_page_shows_form_and_format_guidance(client):
    resp = client.get("/ingestion")
    page = resp.get_data(as_text=True)

    assert resp.status_code == 200
    assert 'enctype="multipart/form-data"' in page
    assert 'name="file"' in page and 'accept=".csv' in page
    for column in ("event_time", "log_source", "event_type", "outcome", "src_ip", "dst_ip"):
        assert column in page
    assert "10 MB" in page
    assert "Nothing imported yet" in page
    assert "0 events in database" in page


def test_sidebar_links_to_ingestion_on_every_page(client):
    for url in ("/", "/alerts", "/ingestion"):
        page = client.get(url).get_data(as_text=True)
        assert 'href="/ingestion"' in page, url

    page = client.get("/ingestion").get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/ingestion"[^>]*>', page).group(0)
    assert 'aria-current="page"' in link


def test_overview_and_alerts_still_render(client):
    assert client.get("/").status_code == 200
    assert client.get("/alerts").status_code == 200


# --------------------------------------------------------------------------- #
# Successful import
# --------------------------------------------------------------------------- #

def test_successful_upload_is_stored_and_reported_from_the_database(app, client):
    resp = upload(client, SAMPLE.read_bytes(), name="sample_security_events.csv")
    page = resp.get_data(as_text=True)

    stored = events(app)
    assert resp.status_code == 200
    assert stored > 0 and batches(app) == 1

    with app.app_context():
        batch = get_db().execute("SELECT * FROM ingestion_batches").fetchone()
    assert batch["status"] == "completed"
    assert batch["source_name"] == "sample_security_events.csv"
    assert batch["rows_accepted"] == stored == batch["rows_total"]

    assert f"Imported all {stored} rows." in page
    assert stat(page, "received") == stat(page, "accepted") == stat(page, "stored") == stored
    assert stat(page, "rejected") == 0
    assert "Import summary · batch 1" in page
    assert batch["file_sha256"] in page
    assert "UTC" in page


def test_post_redirects_so_refreshing_does_not_resubmit(client):
    resp = upload(client, csv_text(GOOD_ROW), follow=False)
    assert resp.status_code == 303
    assert resp.headers["Location"].endswith("/ingestion?batch=1")


def test_uploaded_events_reach_the_detection_engine(app, client):
    upload(client, SAMPLE.read_bytes())
    stored = events(app)

    with app.app_context():
        db = get_db()
        result = run_detection(db)
        db.commit()
        alerts = db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]

    assert result["events_analyzed"] == stored
    assert alerts > 0


def test_summary_offers_run_detection_returning_to_alerts(client):
    page = upload(client, csv_text(GOOD_ROW)).get_data(as_text=True)
    assert 'action="/run-detection"' in page
    assert 'name="next" value="alerts"' in page


def test_uppercase_extension_is_accepted(app, client):
    resp = upload(client, csv_text(GOOD_ROW), name="EVENTS.CSV")
    assert resp.status_code == 200 and events(app) == 1


def test_client_file_name_is_reduced_to_a_plain_name(app, client):
    upload(client, csv_text(GOOD_ROW), name="../../etc/evil.csv")
    assert db_scalar(app, "SELECT source_name FROM ingestion_batches") == "evil.csv"


def test_service_receives_a_private_temp_file_that_is_removed(app, client, monkeypatch):
    seen = {}
    real = uploads.ingest_file

    def spy(db, path, source_name=None, *args, **kwargs):
        seen["path"], seen["name"] = Path(path), source_name
        assert seen["path"].exists()
        return real(db, path, source_name, *args, **kwargs)

    monkeypatch.setattr(uploads, "ingest_file", spy)
    upload(client, csv_text(GOOD_ROW), name="my events.csv")

    assert seen["path"].name == "upload.csv"       # never the client's name
    assert seen["name"] == "my events.csv"
    assert not seen["path"].exists()               # temp file cleaned up


# --------------------------------------------------------------------------- #
# Rejected uploads (nothing is imported, no batch is created)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("name", ["events.txt", "events.csv.exe", "events", "events.xlsx"])
def test_invalid_extension_is_rejected(app, client, name):
    resp = upload(client, csv_text(GOOD_ROW), name=name)
    assert resp.status_code == 400
    assert "is not a .csv file" in resp.get_data(as_text=True)
    assert batches(app) == 0 and events(app) == 0


def test_missing_file_field_is_rejected(app, client):
    resp = client.post("/ingestion/upload", data={}, content_type="multipart/form-data")
    assert resp.status_code == 400
    assert "No file was selected" in resp.get_data(as_text=True)
    assert batches(app) == 0


def test_empty_file_name_is_rejected(app, client):
    resp = upload(client, b"", name="")
    assert resp.status_code == 400
    assert "No file was selected" in resp.get_data(as_text=True)
    assert batches(app) == 0


@pytest.mark.parametrize("content", [b"", b"  \n\r\n \n"])
def test_empty_upload_is_rejected(app, client, content):
    resp = upload(client, content)
    assert resp.status_code == 400
    assert "is empty" in resp.get_data(as_text=True)
    assert batches(app) == 0


def test_file_over_the_size_limit_is_rejected(tmp_path):
    app = make_app(tmp_path, MAX_CONTENT_LENGTH=2048)
    client = app.test_client()
    big = csv_text(*[GOOD_ROW] * 100)
    assert len(big) > 2048

    resp = upload(client, big)

    assert resp.status_code == 413
    assert "larger than the 2 KB upload limit" in resp.get_data(as_text=True)
    assert batches(app) == 0 and events(app) == 0


def test_file_that_slips_under_the_request_limit_is_still_checked(app, client, monkeypatch):
    monkeypatch.setattr(uploads, "max_upload_bytes", lambda config: 10)
    resp = upload(client, csv_text(GOOD_ROW))
    assert resp.status_code == 400
    assert "upload limit" in resp.get_data(as_text=True)
    assert batches(app) == 0


# --------------------------------------------------------------------------- #
# Files the ingestion service refuses or partly rejects
# --------------------------------------------------------------------------- #

def test_missing_required_columns_fails_and_can_be_fixed(app, client):
    bad = "event_time,log_source,event_type\n2026-11-30T08:00:00Z,auth,login\n"
    page = upload(client, bad).get_data(as_text=True)

    assert "Missing required columns: dst_ip, host, outcome, src_ip, username" in page
    assert "No events were imported" in page
    assert "Imported all" not in page
    assert events(app) == 0
    assert db_scalar(app, "SELECT status FROM ingestion_batches") == "failed"

    # A failed batch must not block the corrected file.
    page = upload(client, csv_text(GOOD_ROW)).get_data(as_text=True)
    assert "Imported all 1 rows." in page
    assert events(app) == 1


def test_malformed_rows_are_reported_and_valid_rows_still_imported(app, client):
    content = csv_text(
        GOOD_ROW,
        "not-a-time,auth,login,failed,admin,server-01,203.0.113.10,51001,10.0.0.10,443,TCP,EG,,,120,80,x",
        "2026-11-30T08:05:00Z,auth,login,failed,admin,server-01,203.0.113.999,51001,10.0.0.10,443,TCP,EG,,,1,1,x",
        "2026-11-30T08:06:00Z,auth,login",
        '2026-11-30T08:07:00Z,auth,login,"unterminated,admin',
    )
    resp = upload(client, content)
    page = resp.get_data(as_text=True)

    assert resp.status_code == 200
    assert stat(page, "accepted") == 1
    assert stat(page, "rejected") == stat(page, "received") - 1
    assert stat(page, "stored") == 1 == events(app)
    assert "Completed with errors" in page
    assert "Rejected rows" in page
    assert "invalid timestamp" in page
    assert "not a valid IPv4/IPv6 address" in page
    assert "expected 17 fields but found 3" in page
    # Rejected rows are kept for review, with their line numbers.
    assert db_scalar(app, "SELECT COUNT(*) FROM ingestion_errors") == stat(page, "rejected")
    assert db_scalar(app, "SELECT MIN(line_number) FROM ingestion_errors") == 3


def test_all_rows_invalid_is_reported_as_failed(app, client):
    bad = "2026-11-30T08:00:00Z,auth,login,exploded,admin,server-01,203.0.113.10,1,10.0.0.10,1,TCP,EG,,,1,1,x"
    page = upload(client, csv_text(bad)).get_data(as_text=True)

    assert "No valid rows were found" in page
    assert "Imported all" not in page and "Imported 0" not in page
    assert stat(page, "accepted") == 0 and stat(page, "stored") == 0
    assert events(app) == 0
    assert "unknown value" in page


def test_binary_file_with_csv_extension_fails_cleanly(app, client):
    page = upload(client, b"\xff\xfe\x00\x81binary\x00\x00").get_data(as_text=True)
    assert "not valid UTF-8" in page
    assert events(app) == 0


def test_rejected_row_text_is_escaped_in_the_page(client):
    row = ("2026-11-30T08:00:00Z,auth,login,failed,<script>alert(1)</script>,h,"
           "999.1.1.1,1,10.0.0.10,1,TCP,EG,,,1,1,x")
    page = upload(client, csv_text(row)).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_only_the_first_errors_are_listed_but_the_true_count_is_shown(app, client):
    bad = "bad,auth,login,failed,a,h,1.1.1.1,1,10.0.0.1,1,TCP,EG,,,1,1,x"
    page = upload(client, csv_text(GOOD_ROW, *[bad] * 60)).get_data(as_text=True)

    assert stat(page, "rejected") == 60
    assert "Showing the first 50 of 60 rejected rows." in page


# --------------------------------------------------------------------------- #
# Duplicate imports
# --------------------------------------------------------------------------- #

def test_importing_the_same_file_twice_is_blocked(app, client):
    upload(client, SAMPLE.read_bytes(), name="first.csv")
    stored = events(app)

    resp = upload(client, SAMPLE.read_bytes(), name="renamed-copy.csv")
    page = resp.get_data(as_text=True)

    assert resp.status_code == 200
    assert "already imported as batch 1" in page
    assert "Nothing was imported again" in page
    assert "Import summary · batch 1" in page          # shows the original batch
    assert events(app) == stored                       # no new events
    assert batches(app) == 1                           # no new batch


def test_different_content_is_not_treated_as_duplicate(app, client):
    upload(client, csv_text(GOOD_ROW))
    other = GOOD_ROW.replace("08:00:00", "09:00:00")
    upload(client, csv_text(other))
    assert batches(app) == 2 and events(app) == 2


# --------------------------------------------------------------------------- #
# Errors during ingestion
# --------------------------------------------------------------------------- #

def test_ingestion_service_error_is_shown_and_never_reported_as_success(app, client, monkeypatch):
    def boom(*args, **kwargs):
        raise IngestionError("Import failed and was rolled back: disk I/O error")

    monkeypatch.setattr(uploads, "ingest_file", boom)
    resp = upload(client, csv_text(GOOD_ROW))
    page = resp.get_data(as_text=True)

    assert resp.status_code == 500
    assert "rolled back: disk I/O error" in page
    assert "Imported all" not in page and "Import summary" not in page
    assert events(app) == 0


def test_real_database_failure_rolls_back_everything(app, client):
    """A real SQLite error mid-import: no events stay, a failed batch is recorded."""
    with app.app_context():
        db = get_db()
        db.execute("""CREATE TRIGGER fail_insert BEFORE INSERT ON security_events
                      BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        db.commit()

    resp = upload(client, csv_text(GOOD_ROW))
    page = resp.get_data(as_text=True)

    assert resp.status_code == 500
    assert "rolled back" in page and "simulated failure" in page
    assert "Imported all" not in page
    assert events(app) == 0
    assert db_scalar(app, "SELECT status FROM ingestion_batches") == "failed"


def test_success_is_not_claimed_when_the_database_disagrees(app, client, monkeypatch):
    fake = IngestionResult(
        batch_id=1, source_name="events.csv", file_sha256="0" * 64, status="completed",
        rows_total=5, rows_accepted=5, rows_rejected=0,
    )
    monkeypatch.setattr(uploads, "ingest_file", lambda *a, **k: fake)

    resp = upload(client, csv_text(GOOD_ROW))
    page = resp.get_data(as_text=True)

    assert resp.status_code == 500
    assert "could not be confirmed in the database" in page
    assert "Imported all" not in page


# --------------------------------------------------------------------------- #
# Batch view
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("value", ["abc", "-1", "99999", "1;DROP", "9" * 30])
def test_unknown_or_invalid_batch_ids_are_a_404(client, value):
    resp = client.get("/ingestion", query_string={"batch": value})
    assert resp.status_code == 404
    assert "Import summary" not in resp.get_data(as_text=True)


def test_recent_imports_list_comes_from_the_database(app, client):
    upload(client, csv_text(GOOD_ROW), name="one.csv")
    upload(client, csv_text(GOOD_ROW.replace("08:00", "08:30")), name="two.csv")

    page = client.get("/ingestion").get_data(as_text=True)
    assert page.index("two.csv") < page.index("one.csv")          # newest first
    assert "2 events in database" in page


def test_success_is_not_claimed_when_the_events_are_missing(app, client, monkeypatch):
    """The batch row looks right but the events are gone: still not a success."""
    real = uploads.ingest_file

    def lose_events(db, *args, **kwargs):
        result = real(db, *args, **kwargs)
        db.execute("DELETE FROM security_events WHERE batch_id = ?", (result.batch_id,))
        db.commit()
        return result

    monkeypatch.setattr(uploads, "ingest_file", lose_events)
    resp = upload(client, csv_text(GOOD_ROW))
    page = resp.get_data(as_text=True)

    assert resp.status_code == 500
    assert "could not be confirmed in the database" in page
    assert "Imported all" not in page