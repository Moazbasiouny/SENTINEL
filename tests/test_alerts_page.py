"""Route tests for the Overview and Alerts pages (run: python -m pytest)."""

import re
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db, init_db
from app.database.seed import seed_database
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

SAMPLE = Path(__file__).resolve().parent.parent / "app" / "database" / "sample_security_events.csv"


def make_app(tmp_path, with_alerts):
    app = create_app(test_config={"DATABASE": str(tmp_path / "t.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test"})
    with app.app_context():
        init_db()
        seed_database()
        if with_alerts:
            db = get_db()
            ingest_file(db, SAMPLE)
            run_detection(db)
            db.commit()
    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path, with_alerts=True)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def empty_client(tmp_path):
    return make_app(tmp_path, with_alerts=False).test_client()


def insert_alert(app, n, summary="s", username=None, factors='[{"factor":"base_score","points":10,"detail":"d"}]'):
    with app.app_context():
        db = get_db()
        db.execute(
            """INSERT INTO alerts (rule_id, dedup_key, severity, risk_score, risk_factors, summary,
                                   username, first_event_time, last_event_time)
               VALUES ('SNT-1001', ?, 'low', 10, ?, ?, ?, '2026-12-01T00:00:00Z', ?)""",
            (f"k{n}", factors, summary, username, f"2026-12-01T00:{n % 60:02d}:00Z"),
        )
        db.commit()


def badge(html):
    """Badge inside the sidebar Alerts link (the Incidents badge is separate)."""
    link = re.search(r'<a class="nav-link" href="/alerts".*?</a>', html, re.S).group(0)
    match = re.search(r'class="nav-badge">(\d+)<', link)
    return int(match.group(1)) if match else None


def test_alerts_page_shows_real_alerts(client):
    html = client.get("/alerts").get_data(as_text=True)
    assert html.count('<tbody class="alert"') == 4
    for name in ("Repeated Failed Logins", "Threat Intelligence Match",
                 "Unusual Outbound Data Transfer"):
        assert name in html
    assert "m.haddad" not in html and "S. Okafor" not in html     # no demo data
    assert 'data-status="new"' in html and 'data-sev-rank="' in html


def test_sidebar_link_and_active_state(client):
    html = client.get("/alerts").get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/alerts"([^>]*)>', html)
    assert link and 'aria-current="page"' in link.group(1)
    assert "data-planned" not in link.group(1)
    overview = client.get("/").get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/alerts"([^>]*)>', overview)
    assert link and "aria-current" not in link.group(1)


def test_badge_is_the_real_count_on_both_pages(app, client):
    assert badge(client.get("/alerts").get_data(as_text=True)) == 4
    assert badge(client.get("/").get_data(as_text=True)) == 4
    for n in range(20):
        insert_alert(app, n)
    assert badge(client.get("/").get_data(as_text=True)) == 24      # not capped at the 12 shown


def test_overview_still_limited_to_12_alerts_page_shows_all(app, client):
    for n in range(20):
        insert_alert(app, n)
    overview = client.get("/").get_data(as_text=True)
    alerts = client.get("/alerts").get_data(as_text=True)
    assert overview.count('<tbody class="alert"') == 12
    assert alerts.count('<tbody class="alert"') == 24
    assert "24 alerts in database" in alerts


def test_zero_alerts_states(empty_client):
    alerts = empty_client.get("/alerts")
    html = alerts.get_data(as_text=True)
    assert alerts.status_code == 200
    assert "No alerts yet" in html and 'id="alert-table"' not in html
    assert badge(html) is None
    assert re.search(r'name="next" value="alerts"', html)
    overview = empty_client.get("/")
    assert overview.status_code == 200 and badge(overview.get_data(as_text=True)) is None


def test_hostile_values_are_escaped(app, client):
    insert_alert(app, 1, summary="<script>alert(1)</script>", username='x"><img src=x onerror=alert(2)>')
    html = client.get("/alerts").get_data(as_text=True)
    assert "<script>alert(1)</script>" not in html
    assert "<img src=x" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_negative_and_positive_factor_points_are_signed(app, client):
    insert_alert(app, 1, factors='[{"factor":"a","points":-5,"detail":""},{"factor":"b","points":15,"detail":""}]')
    html = client.get("/alerts").get_data(as_text=True)
    assert "-5<" in html and "+15<" in html and "+-5" not in html


@pytest.mark.parametrize("value, expected", [
    ("alerts", "/alerts"),
    ("overview", "/"),
    (None, "/"),
    ("", "/"),
    ("ALERTS", "/"),
    ("/alerts", "/"),
    ("https://evil.example", "/"),
    ("//evil.example", "/"),
    ("/\\evil.example", "/"),
    ("alerts/../..", "/"),
])
def test_run_detection_redirect_is_whitelisted(client, value, expected):
    data = {} if value is None else {"next": value}
    response = client.post("/run-detection", data=data)
    assert response.status_code == 302
    assert response.headers["Location"] == expected


def test_run_detection_from_alerts_returns_with_message(client):
    response = client.post("/run-detection", data={"next": "alerts"}, follow_redirects=True)
    html = response.get_data(as_text=True)
    assert response.request.path == "/alerts"
    assert "Analysis completed" in html and 'class="flash is-success"' in html
    assert html.count('<tbody class="alert"') == 4          # idempotent: no duplicate alerts


def test_overview_keeps_form_and_links(client):
    html = client.get("/").get_data(as_text=True)
    assert 'name="next" value="overview"' in html
    assert re.search(r'<a class="panel-link" href="/alerts">Open alert queue', html)
    assert html.count('<tbody class="alert"') == 4
    for hook in ('id="alert-table"', 'data-severity-filter="all"', 'id="alert-search"',
                 'data-sort="time"', 'data-sort="risk"', 'id="volume-data"'):
        assert hook in html