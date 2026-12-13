"""Initialised vs uninitialised database: safe behaviour, init-db and seed-db (run: python -m pytest)."""

import os
import sqlite3

import pytest

from app import create_app
from app.database.db import CORE_TABLES, database_is_initialized, get_db, init_db

PAGES = ["/", "/alerts", "/events", "/events/1", "/events/export.csv", "/incidents", "/incidents/1",
         "/incidents/new", "/rules", "/rules/SNT-1001", "/threat-intel", "/threat-intel/1",
         "/threat-intel/new", "/ingestion", "/reports", "/reports/alert-summary",
         "/reports/alert-summary.csv", "/reports/executive-summary"]
POSTS = ["/run-detection", "/ingestion/upload", "/incidents", "/rules/SNT-1001/enabled",
         "/threat-intel/1/active", "/incidents/1/notes"]


def make(tmp_path, name="t.sqlite"):
    return create_app(test_config={"DATABASE": str(tmp_path / name), "TESTING": True, "SECRET_KEY": "k"})


def sql(app, query, params=()):
    with app.app_context():
        db = get_db()
        cur = db.execute(query, params)
        db.commit()
        return [tuple(r) for r in cur.fetchall()] if cur.description else None


def tables(path):
    con = sqlite3.connect(path)
    try:
        return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    finally:
        con.close()


def assert_setup_page(resp):
    page = resp.get_data(as_text=True)
    assert resp.status_code == 500                       # same status the pages always used for an unreadable database
    assert "Database not initialized" in page and "could not be loaded" in page
    assert "python -m flask --app app init-db" in page and "python -m flask --app app seed-db" in page
    assert "Traceback" not in page and "OperationalError" not in page and "no such table" not in page
    assert resp.headers["Cache-Control"] == "no-store"


# --------------------------------------------------------------------------- uninitialised states

def test_missing_database_file_shows_the_setup_page_and_creates_nothing(tmp_path):
    app = make(tmp_path)
    path = tmp_path / "t.sqlite"
    client = app.test_client()
    for url in PAGES:
        assert_setup_page(client.get(url))
    assert not path.exists()                              # not even an empty file was created


def test_every_post_is_also_refused_cleanly_and_writes_nothing(tmp_path):
    app = make(tmp_path)
    client = app.test_client()
    for url in POSTS:
        assert_setup_page(client.post(url, data={"title": "x"}))
    assert not (tmp_path / "t.sqlite").exists()


def test_empty_database_file_is_left_untouched(tmp_path):
    path = tmp_path / "t.sqlite"
    path.write_bytes(b"")
    client = make(tmp_path).test_client()
    for url in ("/", "/events", "/reports"):
        assert_setup_page(client.get(url))
    assert path.stat().st_size == 0


def test_database_with_only_foreign_tables_is_treated_as_uninitialised_and_not_modified(tmp_path):
    path = tmp_path / "t.sqlite"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    con.execute("INSERT INTO notes (body) VALUES ('keep me')")
    con.commit(); con.close()
    assert_setup_page(make(tmp_path).test_client().get("/"))
    assert tables(path) == {"notes"}
    con = sqlite3.connect(path)
    assert con.execute("SELECT body FROM notes").fetchall() == [("keep me",)]
    con.close()


def test_health_static_and_unknown_routes_still_work_without_a_database(tmp_path):
    client = make(tmp_path).test_client()
    assert client.get("/health").get_json() == {"app": "SENTINEL", "status": "ok"}
    assert client.get("/static/css/style.css").status_code == 200
    assert client.get("/no-such-page").status_code == 404
    assert not (tmp_path / "t.sqlite").exists()


def test_setup_page_has_no_dead_ends(tmp_path):
    page = make(tmp_path).test_client().get("/events").get_data(as_text=True)
    assert 'href="/"' in page and "/static/css/style.css" in page
    assert "SENTINEL_DATABASE" in page


def test_database_is_initialized_helper(tmp_path):
    app = make(tmp_path)
    with app.app_context():
        assert database_is_initialized() is False
        assert not (tmp_path / "t.sqlite").exists()
        init_db()
        assert database_is_initialized() is True
    assert set(CORE_TABLES) <= tables(tmp_path / "t.sqlite")


def test_unreadable_database_file_keeps_the_pages_own_safe_error(tmp_path):
    (tmp_path / "t.sqlite").write_bytes(b"this is not a sqlite database" * 20)
    resp = make(tmp_path).test_client().get("/events")
    page = resp.get_data(as_text=True)
    assert resp.status_code == 500 and "Traceback" not in page and "Database not initialized" not in page


def test_partly_created_database_is_not_reported_as_uninitialised(tmp_path):
    app = make(tmp_path)
    with app.app_context():
        init_db()
    sql(app, "DROP TABLE incident_notes")
    resp = app.test_client().get("/events")
    assert resp.status_code == 200 and "Database not initialized" not in resp.get_data(as_text=True)


# --------------------------------------------------------------------------- initialised states

def test_initialised_but_unseeded_database_works_and_stays_unseeded(tmp_path):
    app = make(tmp_path)
    with app.app_context():
        init_db()
    client = app.test_client()
    for url in ("/", "/alerts", "/events", "/incidents", "/rules", "/threat-intel", "/ingestion", "/reports",
                "/reports/executive-summary", "/events/export.csv"):
        resp = client.get(url)
        assert resp.status_code == 200 and "Database not initialized" not in resp.get_data(as_text=True), url
    assert sql(app, "SELECT COUNT(*) FROM detection_rules") == [(0,)]
    assert sql(app, "SELECT COUNT(*) FROM threat_indicators") == [(0,)]


def test_initialised_and_seeded_database_works(tmp_path):
    app = make(tmp_path)
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    assert runner.invoke(args=["seed-db"]).exit_code == 0
    client = app.test_client()
    assert client.get("/rules").status_code == 200 and "SNT-1004" in client.get("/rules").get_data(as_text=True)
    assert client.get("/").status_code == 200


# --------------------------------------------------------------------------- init-db / seed-db commands

def test_init_db_command_creates_tables_but_seeds_nothing(tmp_path):
    app = make(tmp_path)
    result = app.test_cli_runner().invoke(args=["init-db"])
    assert result.exit_code == 0
    assert "SENTINEL database initialized successfully." in result.output
    assert "already existed" not in result.output
    assert set(CORE_TABLES) <= tables(tmp_path / "t.sqlite")
    assert sql(app, "SELECT COUNT(*) FROM detection_rules") == [(0,)]
    assert sql(app, "SELECT COUNT(*) FROM threat_indicators") == [(0,)]
    assert app.test_client().get("/").status_code == 200       # the app now works, no restart needed


def test_init_db_never_overwrites_or_resets_an_existing_database(tmp_path):
    app = make(tmp_path)
    runner = app.test_cli_runner()
    runner.invoke(args=["init-db"]); runner.invoke(args=["seed-db"])
    sql(app, "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'SNT-1002'")
    sql(app, "INSERT INTO threat_indicators (indicator_type, value, threat_category, confidence, description, source) "
             "VALUES ('ip', '203.0.113.77', 'scanner', 'high', 'analyst added', 'analyst')")
    before = {t: sql(app, f"SELECT * FROM {t} ORDER BY 1") for t in ("detection_rules", "threat_indicators")}
    result = runner.invoke(args=["init-db"])
    assert result.exit_code == 0
    assert "initialized successfully" in result.output and "data was kept" in result.output
    assert {t: sql(app, f"SELECT * FROM {t} ORDER BY 1") for t in before} == before
    assert sql(app, "SELECT enabled FROM detection_rules WHERE rule_id = 'SNT-1002'") == [(0,)]   # tuning survived
    assert sql(app, "PRAGMA user_version") == [(1,)]


def test_seed_db_is_repeatable(tmp_path):
    app = make(tmp_path)
    runner = app.test_cli_runner()
    runner.invoke(args=["init-db"])
    for _ in range(2):
        assert runner.invoke(args=["seed-db"]).exit_code == 0
    assert sql(app, "SELECT COUNT(*) FROM detection_rules") == [(4,)]
    assert sql(app, "SELECT COUNT(*) FROM threat_indicators") == [(2,)]


def test_only_init_db_creates_a_database_file(tmp_path):
    app = make(tmp_path)
    app.test_client().get("/")
    assert not (tmp_path / "t.sqlite").exists()
    app.test_cli_runner().invoke(args=["init-db"])
    assert (tmp_path / "t.sqlite").exists()
    assert os.path.getsize(tmp_path / "t.sqlite") > 0