"""Overview header: genuine "Last refreshed" stamp vs the historical event data window."""

import re
import time
from datetime import datetime, timedelta, timezone

import pytest

import app.services.dashboard as dashboard_module
from app.database.db import get_db
from app.services.dashboard import build_dashboard
try:                                    # `python -m pytest` (project root on sys.path)
    from tests.test_dashboard_stats import app, empty_app, html, run_sql, stats  # noqa: F401  (fixtures)
except ImportError:                     # bare `pytest` (tests/ directory on sys.path)
    from test_dashboard_stats import app, empty_app, html, run_sql, stats  # noqa: F401

STAMP = re.compile(r'<time id="last-refreshed" datetime="([^"]+)">([^<]+)</time>')


def refreshed(page):
    m = STAMP.search(page)
    assert m, "Last refreshed stamp missing"
    return datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc), m.group(2)


def test_last_refreshed_is_the_real_current_utc_time(app):
    before = datetime.now(timezone.utc).replace(microsecond=0)
    page = html(app)
    after = datetime.now(timezone.utc)
    stamp, shown = refreshed(page)
    assert before <= stamp <= after
    assert shown == stamp.strftime("%Y-%m-%d %H:%M:%S") + " UTC"
    assert "Last refreshed" in page


def test_last_refreshed_is_not_the_newest_event_time(app):
    stamp, _ = refreshed(html(app))
    assert stamp.year >= 2026 and stamp != datetime(2026, 11, 30, 10, 5, tzinfo=timezone.utc)
    assert abs((datetime.now(timezone.utc) - stamp).total_seconds()) < 60


def test_last_refreshed_updates_on_each_request(app):
    client = app.test_client()
    first, _ = refreshed(client.get("/").get_data(as_text=True))
    time.sleep(1.1)
    second, _ = refreshed(client.get("/").get_data(as_text=True))
    assert second > first


def test_route_uses_the_current_clock_not_the_data(app, monkeypatch):
    fake = datetime(2031, 5, 6, 7, 8, 9, tzinfo=timezone.utc)

    class FakeDatetime(datetime):
        @classmethod
        def now(cls, tz=None):
            return fake

    monkeypatch.setattr(dashboard_module, "datetime", FakeDatetime)
    page = html(app)
    assert '<time id="last-refreshed" datetime="2031-05-06T07:08:09Z">2031-05-06 07:08:09 UTC</time>' in page
    assert "Last refreshed: <time datetime=\"2031-05-06T07:08:09Z\">2031-05-06 07:08:09 UTC</time>" in page
    # the event window is unaffected by the clock
    assert "Event data window: 2026-11-29 11:00 → 2026-11-30 10:05 UTC" in page


def test_service_stamp_uses_injected_now_converted_to_utc(app):
    cairo = timezone(timedelta(hours=2))
    s = stats(app, now=datetime(2026, 12, 12, 10, 12, 30, tzinfo=cairo))
    assert s["feed"]["refreshed_at"] == "2026-12-12T08:12:30Z"


def test_event_data_window_still_uses_real_event_times(app):
    page = html(app)
    assert "Event data window: 2026-11-29 11:00 → 2026-11-30 10:05 UTC" in page
    assert "data as of" not in page and "Synthetic feed" not in page and "Window: " not in page.replace("Event data window: ", "")
    run_sql(app, "UPDATE security_events SET event_time = '2026-12-02T09:30:00Z' WHERE id = (SELECT MAX(id) FROM security_events)")
    page = html(app)
    assert "→ 2026-12-02 09:30 UTC" in page
    with app.app_context():
        newest = get_db().execute("SELECT MAX(event_time) FROM security_events").fetchone()[0]
    assert newest == "2026-12-02T09:30:00Z"


def test_event_timestamps_are_not_modified_by_viewing(app):
    def snapshot():
        with app.app_context():
            db = get_db()
            return [tuple(r) for r in db.execute("SELECT id, event_time FROM security_events ORDER BY id")], \
                   [tuple(r) for r in db.execute("SELECT id, first_event_time, created_at FROM alerts ORDER BY id")]
    before = snapshot()
    html(app); html(app)
    assert snapshot() == before


def test_empty_database_still_shows_refresh_and_honest_empty_window(empty_app):
    page = html(empty_app)
    stamp, _ = refreshed(page)
    assert abs((datetime.now(timezone.utc) - stamp).total_seconds()) < 60
    assert "No events ingested yet" in page and "No data window yet" in page
    assert "Event data window" not in page


def test_kpis_and_chart_are_unchanged_by_the_refresh_stamp(app):
    a = stats(app, now=datetime(2026, 12, 1, 4, 12, 30, tzinfo=timezone.utc))
    b = stats(app, now=datetime(2030, 1, 1, 0, 0, 0, tzinfo=timezone.utc))
    for key in ("chart_data", "open_by_severity", "open_incident_total", "priority", "incidents", "activity"):
        assert a[key] == b[key], key
    assert a["feed"]["as_of"] == b["feed"]["as_of"] == "2026-11-30T10:05:00Z"
    assert a["feed"]["window_start"] == b["feed"]["window_start"]
    assert a["feed"]["refreshed_at"] != b["feed"]["refreshed_at"]
    assert a["kpis"]["alerts_24h"] == 4
    # only the "oldest waiting" age depends on now, exactly as before
    for k in a["kpis"]:
        if k not in ("oldest_waiting",) and not k.startswith("oldest"):
            assert a["kpis"][k] == b["kpis"][k], k


def test_overview_page_still_has_chart_and_alert_table(app):
    page = html(app)
    assert 'id="volume-data"' in page and 'id="alert-table"' in page