"""The Alerts status chips only offer statuses the application can really produce."""

import re
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

DEMO = Path(__file__).resolve().parents[1] / "app" / "database" / "demo_security_events.csv"


@pytest.fixture
def app(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "a.sqlite"), "TESTING": True, "SECRET_KEY": "k"})
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    assert runner.invoke(args=["seed-db"]).exit_code == 0
    return app


def _chips(html):
    return re.findall(r'data-status-filter="([a-z_]+)"', html)


def test_unsupported_status_chips_are_never_offered_on_an_empty_database(app):
    html = app.test_client().get("/alerts").get_data(as_text=True)
    assert "suppressed" not in _chips(html) and "false_positive" not in _chips(html)
    assert "Suppressed" not in html and "False positive" not in html


def test_chips_are_new_and_triaged_after_detection_and_counts_add_up(app):
    with app.app_context():
        db = get_db()
        ingest_file(db, DEMO)
        run_detection(db)
        db.commit()
    html = app.test_client().get("/alerts").get_data(as_text=True)
    assert _chips(html) == ["all", "new", "triaged"]
    counts = re.findall(r'data-status-filter="(?:new|triaged)"[^>]*>[^<]*<span class="seg-count mono">(\d+)</span>', html)
    assert sum(map(int, counts)) == 11


def test_a_status_present_in_the_data_still_gets_its_chip(app):
    # Not something SENTINEL itself does; guards against hiding alerts another tool wrote.
    with app.app_context():
        db = get_db()
        ingest_file(db, DEMO)
        run_detection(db)
        db.execute("UPDATE alerts SET status = 'suppressed', acknowledged_at = '2026-12-11T00:00:00Z' WHERE id = (SELECT MIN(id) FROM alerts)")
        db.commit()
    html = app.test_client().get("/alerts").get_data(as_text=True)
    assert _chips(html) == ["all", "new", "triaged", "suppressed"]
    assert "Suppressed" in html
