"""Tests for the Threat intelligence page (run: python -m pytest)."""

import html
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db, init_db
from app.database.seed import THREAT_INDICATORS, seed_database
from app.services import intel as svc
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

SAMPLE = Path(__file__).resolve().parent.parent / "app" / "database" / "sample_security_events.csv"
IP_ID, DOMAIN_ID = 1, 2          # seed order


def iso(delta_days):
    return (datetime.now(timezone.utc) + timedelta(days=delta_days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_app(tmp_path, events=True, detect=True, seed=True):
    app = create_app(test_config={"DATABASE": str(tmp_path / "t.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test"})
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
    return make_app(tmp_path)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def fresh_app(tmp_path):
    """Events stored, detection not run yet."""
    return make_app(tmp_path, detect=False)


@pytest.fixture
def blank_app(tmp_path):
    """Schema only: no rules, no indicators."""
    return make_app(tmp_path, events=False, seed=False)


def sql(app, query, *params):
    with app.app_context():
        db = get_db()
        rows = db.execute(query, params).fetchall()
        db.commit()
        return rows


def scalar(app, query, *params):
    return sql(app, query, *params)[0][0]


def text(resp):
    return html.unescape(resp.get_data(as_text=True))


def listed(resp):
    return [int(i) for i in re.findall(r'data-indicator="(\d+)"', resp.get_data(as_text=True))]


def row_html(resp, indicator_id):
    return re.search(rf'data-indicator="{indicator_id}".*?</tr>', resp.get_data(as_text=True), re.S).group(0)


def add_row(app, itype, value, category="unknown", confidence="low", source="test", description="",
            is_active=1, expires_at=None):
    with app.app_context():
        db = get_db()
        cur = db.execute(
            "INSERT INTO threat_indicators (indicator_type, value, threat_category, confidence, source,"
            " description, is_active, expires_at) VALUES (?,?,?,?,?,?,?,?)",
            (itype, value, category, confidence, source, description, is_active, expires_at))
        db.commit()
        return cur.lastrowid


def form(**override):
    data = {"indicator_type": "ip", "value": "203.0.113.77", "threat_category": "scanner",
            "confidence": "high", "source": "analyst", "description": "seen in lab", "expires": ""}
    data.update(override)
    return data


def post_new(client, **override):
    return client.post("/threat-intel/new", data=form(**override))


def toggle(client, indicator_id, active, **extra):
    return client.post(f"/threat-intel/{indicator_id}/active", data={"active": active, **extra})


def is_active(app, indicator_id):
    return scalar(app, "SELECT is_active FROM threat_indicators WHERE id = ?", indicator_id)


def count(app):
    return scalar(app, "SELECT COUNT(*) FROM threat_indicators")


def real_value(app, column, exclude):
    """A value present in the stored events that is not already an indicator."""
    rows = sql(app, f"SELECT DISTINCT {column} FROM security_events WHERE {column} IS NOT NULL ORDER BY 1")
    for (value,) in rows:
        if value not in exclude and value == value.lower():
            return value
    pytest.skip(f"sample data has no usable {column}")


SEEDED = {i["value"] for i in THREAT_INDICATORS}


# ----------------------------------------------------------------------------- page & navigation

def test_page_lists_every_indicator_from_the_database(app, client):
    resp = client.get("/threat-intel")
    body = text(resp)
    ids = [r[0] for r in sql(app, "SELECT id FROM threat_indicators ORDER BY id DESC")]

    assert resp.status_code == 200
    assert listed(resp) == ids and len(ids) == len(THREAT_INDICATORS)
    for item in THREAT_INDICATORS:
        assert item["value"] in body and item["description"] in body
    for header in ("Indicator", "Type", "Category", "Confidence", "Source", "Expires (UTC)", "Events", "Alerts", "Status"):
        assert f">{header}</th>" in body


def test_row_shows_stored_fields(client):
    row = text_row = row_html(client.get("/threat-intel"), IP_ID)
    row = html.unescape(row)
    assert "198.51.100.25" in row and "TI-0001" in row and "IP address" in row
    assert "Scanner" in row and "High" in row and "synthetic" in row
    assert "Active" in row and "—" in row                       # no expiry stored


def test_values_follow_the_database_not_the_seed(app, client):
    sql(app, "UPDATE threat_indicators SET threat_category = 'botnet', source = 'feed-x', "
             "confidence = 'low' WHERE id = ?", IP_ID)
    row = html.unescape(row_html(client.get("/threat-intel"), IP_ID))
    assert "Botnet" in row and "feed-x" in row and "Low" in row and "Scanner" not in row


def test_counts_are_real(app, client):
    resp = client.get("/threat-intel")
    for iid, alerts in sql(app, "SELECT t.id, COUNT(a.id) FROM threat_indicators t "
                                "LEFT JOIN alerts a ON a.indicator_id = t.id GROUP BY t.id"):
        row = row_html(resp, iid)
        cells = re.findall(r'<td class="mono">(\d+)', row)
        assert str(alerts) in cells, (iid, alerts)
    assert f"{scalar(app, 'SELECT COUNT(*) FROM alerts WHERE indicator_id IS NOT NULL')} alert" in text(resp)


def test_event_count_uses_the_engines_equality_rules(app, client):
    resp = client.get("/threat-intel")
    ip_events = scalar(app, "SELECT COUNT(*) FROM security_events WHERE src_ip = ? OR dst_ip = ?",
                       "198.51.100.25", "198.51.100.25")
    dom_events = scalar(app, "SELECT COUNT(*) FROM security_events WHERE domain = 'suspicious-example.test'")
    assert ip_events > 0 and dom_events > 0
    assert re.findall(r'<td class="mono">(\d+)</td>', row_html(resp, IP_ID))[0] == str(ip_events)
    assert re.findall(r'<td class="mono">(\d+)</td>', row_html(resp, DOMAIN_ID))[0] == str(dom_events)


def test_sidebar_link_is_real_and_active(client):
    body = client.get("/threat-intel").get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/threat-intel"[^>]*>', body).group(0)
    assert 'aria-current="page"' in link and "data-planned" not in link
    for url in ("/", "/alerts", "/events", "/incidents", "/ingestion", "/rules"):
        assert 'href="/threat-intel"' in client.get(url).get_data(as_text=True)


def test_other_pages_still_render(client):
    for url in ("/", "/alerts", "/events", "/incidents", "/ingestion", "/rules", "/threat-intel/new"):
        assert client.get(url).status_code == 200, url


def test_summary_counts_status_groups(app, client):
    add_row(app, "ip", "192.0.2.1", expires_at=iso(-2))
    add_row(app, "ip", "192.0.2.2", is_active=0)
    assert "1 active · 1 expired · 1 disabled" not in text(client.get("/threat-intel"))   # 2 seeded active
    assert "2 active · 1 expired · 1 disabled" in text(client.get("/threat-intel"))


def test_detection_explanation_names_the_only_rule_and_its_real_state(app, client):
    body = text(client.get("/threat-intel"))
    assert "Only one rule reads this watchlist" in body and "Threat Intelligence Match" in body
    assert "SNT-1004" in body and "Enabled" in body and "currently disabled" not in body
    sql(app, "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'SNT-1004'")
    body = text(client.get("/threat-intel"))
    assert "SNT-1004 is currently disabled" in body


def test_page_works_if_the_rule_row_is_missing(app, client):
    sql(app, "UPDATE alerts SET indicator_id = NULL")
    sql(app, "DELETE FROM alerts WHERE rule_id = 'SNT-1004'")
    sql(app, "DELETE FROM detection_rules WHERE rule_id = 'SNT-1004'")
    resp = client.get("/threat-intel")
    assert resp.status_code == 200 and "not found in the rule table" in text(resp)
    assert client.get(f"/threat-intel/{IP_ID}").status_code == 200


# ----------------------------------------------------------------------------- empty states & errors

def test_empty_watchlist_shows_empty_state(blank_app):
    resp = blank_app.test_client().get("/threat-intel")
    body = text(resp)
    assert resp.status_code == 200
    assert "The watchlist is empty" in body and "seed-db" in body and "Add indicator" in body
    assert "intel-table" not in body and "Apply filters" not in body


def test_database_error_is_reported_safely(client, monkeypatch):
    def boom(db, filters):
        raise sqlite3.OperationalError("disk I/O error /secret/db.sqlite")

    monkeypatch.setattr(svc, "list_indicators", boom)
    resp = client.get("/threat-intel")
    assert resp.status_code == 500
    assert "could not be loaded" in resp.get_data(as_text=True)
    assert "/secret" not in resp.get_data(as_text=True)


def test_detail_database_error_is_reported_safely(client, monkeypatch):
    monkeypatch.setattr(svc, "get_indicator", lambda *a, **k: (_ for _ in ()).throw(sqlite3.DatabaseError("x")))
    resp = client.get(f"/threat-intel/{IP_ID}")
    assert resp.status_code == 500 and "could not be loaded" in resp.get_data(as_text=True)


def test_missing_tables_do_not_leak_errors(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "x.sqlite"), "TESTING": True, "SECRET_KEY": "k"})
    client = app.test_client()
    for url in ("/threat-intel", "/threat-intel/1"):
        resp = client.get(url)
        assert resp.status_code == 500 and "Traceback" not in resp.get_data(as_text=True)


def test_get_pages_are_read_only(app, client):
    before = [tuple(r) for r in sql(app, "SELECT * FROM threat_indicators ORDER BY id")]
    alerts = scalar(app, "SELECT COUNT(*) FROM alerts")
    for url in ("/threat-intel", f"/threat-intel/{IP_ID}", "/threat-intel/new", "/threat-intel?status=expired"):
        client.get(url)
    assert [tuple(r) for r in sql(app, "SELECT * FROM threat_indicators ORDER BY id")] == before
    assert scalar(app, "SELECT COUNT(*) FROM alerts") == alerts


# ----------------------------------------------------------------------------- search & filters

def test_search_matches_value_category_description_source_and_id(app, client):
    add_row(app, "domain", "feed.example.test", category="phishing", source="partner-feed",
            description="Lookalike login page")
    assert listed(client.get("/threat-intel?q=198.51.100")) == [IP_ID]
    assert listed(client.get("/threat-intel?q=SUSPICIOUS-EXAMPLE")) == [DOMAIN_ID]     # case-insensitive
    assert listed(client.get("/threat-intel?q=c2")) == [DOMAIN_ID]                      # category
    assert listed(client.get("/threat-intel?q=lookalike")) == [3]                       # description
    assert listed(client.get("/threat-intel?q=partner-feed")) == [3]                    # source
    assert listed(client.get("/threat-intel?q=TI-0002")) == [DOMAIN_ID]                 # display id
    assert listed(client.get("/threat-intel?q=ti0001")) == [IP_ID]


def test_search_wildcards_are_literal(client):
    assert listed(client.get("/threat-intel?q=%25")) == []
    assert listed(client.get("/threat-intel?q=198_51")) == []


def test_search_is_safe_against_sql_injection(app, client):
    resp = client.get("/threat-intel", query_string={"q": "'; DROP TABLE threat_indicators; --"})
    assert resp.status_code == 200 and listed(resp) == []
    assert count(app) == len(THREAT_INDICATORS)


def test_status_filter_separates_active_expired_disabled(app, client):
    expired = add_row(app, "ip", "192.0.2.10", expires_at=iso(-1))
    future = add_row(app, "ip", "192.0.2.11", expires_at=iso(30))
    disabled = add_row(app, "ip", "192.0.2.12", is_active=0)
    disabled_expired = add_row(app, "ip", "192.0.2.13", is_active=0, expires_at=iso(-5))

    assert sorted(listed(client.get("/threat-intel?status=active"))) == [IP_ID, DOMAIN_ID, future]
    assert listed(client.get("/threat-intel?status=expired")) == [expired]
    assert sorted(listed(client.get("/threat-intel?status=disabled"))) == [disabled, disabled_expired]  # disabled wins

    resp = client.get("/threat-intel")
    assert "Expired" in row_html(resp, expired) and "Disabled" in row_html(resp, disabled)
    assert "Disabled" in row_html(resp, disabled_expired)
    assert 'class="status-chip intel-state is-active"' in row_html(resp, future)


def test_type_confidence_category_source_filters(app, client):
    ua = add_row(app, "user_agent", "evil-bot/1.0", category="scanner", confidence="low", source="partner")
    assert listed(client.get("/threat-intel?type=user_agent")) == [ua]
    assert listed(client.get("/threat-intel?type=domain")) == [DOMAIN_ID]
    assert listed(client.get("/threat-intel?confidence=high")) == [IP_ID]
    assert listed(client.get("/threat-intel?confidence=low")) == [ua]
    assert sorted(listed(client.get("/threat-intel?category=scanner"))) == [IP_ID, ua]
    assert listed(client.get("/threat-intel?source=partner")) == [ua]


def test_alert_presence_filter(app, client):
    quiet = add_row(app, "ip", "192.0.2.50")
    with_alerts = sorted(r[0] for r in sql(app, "SELECT DISTINCT indicator_id FROM alerts WHERE indicator_id IS NOT NULL"))
    assert with_alerts and quiet not in with_alerts
    assert sorted(listed(client.get("/threat-intel?alerts=yes"))) == with_alerts
    assert quiet in listed(client.get("/threat-intel?alerts=no"))
    assert not set(with_alerts) & set(listed(client.get("/threat-intel?alerts=no")))


def test_filters_combine_and_empty_result_state(app, client):
    assert listed(client.get("/threat-intel?type=ip&confidence=high&status=active&q=198")) == [IP_ID]
    resp = client.get("/threat-intel?type=domain&confidence=high")
    body = text(resp)
    assert listed(resp) == [] and "No matching indicators" in body and "Reset" in body


def test_sorting(app, client):
    add_row(app, "ip", "10.0.0.1", confidence="low", expires_at=iso(10))
    add_row(app, "ip", "10.0.0.2", confidence="medium", expires_at=iso(2))
    assert listed(client.get("/threat-intel"))[0] == 4                                  # newest first
    values = [scalar(app, "SELECT lower(value) FROM threat_indicators WHERE id = ?", i)
              for i in listed(client.get("/threat-intel?sort=value"))]
    assert values == sorted(values)
    assert listed(client.get("/threat-intel?sort=confidence"))[0] == IP_ID               # high first
    assert listed(client.get("/threat-intel?sort=expires"))[:2] == [4, 3]                 # soonest expiry, NULLs last
    counts = [scalar(app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", i)
              for i in listed(client.get("/threat-intel?sort=alerts"))]
    assert counts == sorted(counts, reverse=True)


def test_pagination(app, client):
    for n in range(45):
        add_row(app, "ip", f"192.0.2.{100 + n}")
    total = count(app)
    page1 = listed(client.get("/threat-intel"))
    page2 = listed(client.get("/threat-intel?page=2"))
    page3 = listed(client.get("/threat-intel?page=3"))
    assert len(page1) == len(page2) == svc.PER_PAGE and len(page3) == total - 2 * svc.PER_PAGE
    assert not set(page1) & set(page2)
    assert "Page 2 of 3" in text(client.get("/threat-intel?page=2"))
    assert listed(client.get("/threat-intel?page=99")) == page3                           # clamped to the last page
    body = client.get("/threat-intel?page=2&status=active").get_data(as_text=True)
    assert "page=3" in body and "status=active" in body                                   # filters ride along


def test_filter_form_keeps_values(client):
    body = client.get("/threat-intel?q=login&type=ip&status=active&confidence=high&sort=value").get_data(as_text=True)
    assert 'value="login"' in body
    for option in ('value="ip" selected', 'value="active" selected', 'value="high" selected', 'value="value" selected'):
        assert option in body


@pytest.mark.parametrize("params,notice", [
    ({"type": "hash"}, "unknown type"), ({"confidence": "certain"}, "unknown confidence"),
    ({"status": "maybe"}, "unknown status"), ({"category": "x;DROP"}, "invalid category"),
    ({"source": "a\x00b"}, "invalid source"), ({"alerts": "perhaps"}, "unknown alerts filter"),
    ({"sort": "random"}, "unknown sort"), ({"page": "abc"}, "invalid page"), ({"page": "0"}, "invalid page"),
])
def test_invalid_filters_are_ignored_with_a_notice(client, params, notice):
    resp = client.get("/threat-intel", query_string=params)
    assert resp.status_code == 200 and notice in text(resp)
    assert len(listed(resp)) == len(THREAT_INDICATORS)


def test_long_search_is_shortened_and_escaped(client):
    assert "shortened to 100 characters" in text(client.get("/threat-intel", query_string={"q": "a" * 500}))
    raw = client.get("/threat-intel", query_string={"q": '"><script>alert(1)</script>'}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in raw


# ----------------------------------------------------------------------------- details

def test_detail_shows_stored_fields_and_statistics(app, client):
    resp = client.get(f"/threat-intel/{IP_ID}")
    body = text(resp)
    alerts = scalar(app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", IP_ID)
    events = scalar(app, "SELECT COUNT(*) FROM security_events WHERE src_ip = '198.51.100.25' OR dst_ip = '198.51.100.25'")

    assert resp.status_code == 200
    assert "198.51.100.25" in body and "TI-0001" in body and "IP address" in body
    assert "Scanner" in body and "High" in body and "synthetic" in body
    assert "Synthetic IP used in the network scanning scenario." in body
    assert f'data-stat="alerts">{alerts}<' in body and f'data-stat="events">{events}<' in body
    assert 'id="intel-status">Active<' in body and "Disable indicator" in body
    assert "not a severity" in body                                                     # no invented severity field


def test_detail_lists_only_alerts_linked_to_this_indicator(app, client):
    body = text(client.get(f"/threat-intel/{IP_ID}"))
    own = [f"ALT-{r[0]:05d}" for r in sql(app, "SELECT id FROM alerts WHERE indicator_id = ?", IP_ID)]
    other = [f"ALT-{r[0]:05d}" for r in sql(app, "SELECT id FROM alerts WHERE indicator_id IS NOT ?", IP_ID)]
    assert own and all(a in body for a in own)
    assert not any(a in body for a in other)
    assert "SNT-1004" in body


def test_detail_lists_matching_events_with_links(app, client):
    body = text(client.get(f"/threat-intel/{IP_ID}"))
    ids = [r[0] for r in sql(app, "SELECT id FROM security_events WHERE src_ip = '198.51.100.25' "
                                  "OR dst_ip = '198.51.100.25' ORDER BY event_time DESC, id DESC LIMIT 10")]
    assert ids and all(f'href="/events/{i}"' in body for i in ids)
    unrelated = scalar(app, "SELECT id FROM security_events WHERE src_ip IS NOT '198.51.100.25' "
                            "AND dst_ip IS NOT '198.51.100.25' LIMIT 1")
    assert f'href="/events/{unrelated}"' not in body
    assert "Raised" in body                                                              # the event produced an alert
    assert "q=198.51.100.25" in body                                                     # link to the full Events search


def test_detail_domain_indicator_matches_on_domain_only(app, client):
    body = text(client.get(f"/threat-intel/{DOMAIN_ID}"))
    ids = [r[0] for r in sql(app, "SELECT id FROM security_events WHERE domain = 'suspicious-example.test'")]
    assert ids and all(f'href="/events/{i}"' in body for i in ids)


def test_detail_limits_long_lists_to_ten(app, client):
    with app.app_context():
        db = get_db()
        batch = db.execute("SELECT id FROM ingestion_batches LIMIT 1").fetchone()[0]
        for n in range(15):
            db.execute(
                "INSERT INTO security_events (batch_id, source_line, event_time, log_source, event_type,"
                " outcome, src_ip, raw_line) VALUES (?, ?, ?, 'test', 'x', 'unknown', '198.51.100.25', 'raw')",
                (batch, 9000 + n, f"2026-01-01T00:00:{n:02d}Z"))
        db.commit()
    body = text(client.get(f"/threat-intel/{IP_ID}"))
    total = scalar(app, "SELECT COUNT(*) FROM security_events WHERE src_ip = '198.51.100.25' OR dst_ip = '198.51.100.25'")
    assert f"Latest 10 of {total}" in body


def test_detail_alert_rows_link_to_incidents(app, client):
    alert_id = scalar(app, "SELECT id FROM alerts WHERE indicator_id = ? LIMIT 1", IP_ID)
    client.post("/incidents", data={"alert_id": alert_id, "title": "T", "severity": "low", "analyst": "Sara"})
    assert re.search(r'href="/incidents/\d+"', client.get(f"/threat-intel/{IP_ID}").get_data(as_text=True))


def test_detail_for_indicator_without_matches(app, client):
    new_id = add_row(app, "domain", "no-events.example.test")
    body = text(client.get(f"/threat-intel/{new_id}"))
    assert "No alert has been raised from this indicator yet." in body
    assert "No stored event contains this value." in body


def test_detail_describes_status_in_terms_of_the_engine(app, client):
    expired = add_row(app, "ip", "192.0.2.20", expires_at=iso(-1))
    off = add_row(app, "ip", "192.0.2.21", is_active=0)
    assert "the engine skips it" in text(client.get(f"/threat-intel/{expired}"))
    assert "Activate indicator" in text(client.get(f"/threat-intel/{off}"))
    assert "does not load it" in text(client.get(f"/threat-intel/{off}"))
    assert "compares it with stored events" in text(client.get(f"/threat-intel/{IP_ID}"))


@pytest.mark.parametrize("path", ["/threat-intel/999", "/threat-intel/0", "/threat-intel/abc", "/threat-intel/-1"])
def test_unknown_ids_are_404(client, path):
    assert client.get(path).status_code == 404


def test_unknown_id_shows_the_not_found_state(client):
    resp = client.get("/threat-intel/999")
    assert "Indicator not found" in resp.get_data(as_text=True)


def test_list_links_to_detail_and_carries_filters(client):
    body = client.get("/threat-intel?type=ip").get_data(as_text=True)
    link = re.search(rf'href="(/threat-intel/{IP_ID}\?[^"]*)"', body).group(1)
    assert "type=ip" in link
    assert 'href="/threat-intel?type=ip"' in client.get(link).get_data(as_text=True)


def test_description_is_escaped(app, client):
    new_id = add_row(app, "ip", "192.0.2.30", description="<script>alert('x')</script>")
    for url in ("/threat-intel", f"/threat-intel/{new_id}"):
        raw = client.get(url).get_data(as_text=True)
        assert "<script>alert('x')</script>" not in raw and "&lt;script&gt;" in raw


# ----------------------------------------------------------------------------- add indicator

def test_add_form_renders(client):
    body = text(client.get("/threat-intel/new"))
    assert "Add indicator" in body and 'name="value"' in body and 'name="indicator_type"' in body
    assert 'value="manual"' in body                                                      # default source


def test_add_indicator_success(app, client):
    resp = post_new(client)
    new_id = scalar(app, "SELECT id FROM threat_indicators WHERE value = '203.0.113.77'")
    assert resp.status_code == 303 and resp.headers["Location"].endswith(f"/threat-intel/{new_id}")

    row = sql(app, "SELECT * FROM threat_indicators WHERE id = ?", new_id)[0]
    assert (row["indicator_type"], row["threat_category"], row["confidence"], row["source"]) == \
           ("ip", "scanner", "high", "analyst")
    assert row["description"] == "seen in lab" and row["is_active"] == 1 and row["expires_at"] is None
    assert "Indicator added" in text(client.get(resp.headers["Location"]))
    assert new_id in listed(client.get("/threat-intel"))


def test_add_applies_defaults(app, client):
    post_new(client, threat_category="", source="", description="")
    row = sql(app, "SELECT * FROM threat_indicators WHERE value = '203.0.113.77'")[0]
    assert row["threat_category"] == "unknown" and row["source"] == "manual" and row["description"] == ""


def test_add_normalises_values(app, client):
    post_new(client, indicator_type="domain", value="  Bad.EXAMPLE.Test ")
    post_new(client, indicator_type="ip", value="2001:DB8:0:0:0:0:0:1")
    post_new(client, indicator_type="user_agent", value="Evil-Bot/2.0 (X11)", threat_category="  C2 ")
    values = {r[0]: r[1] for r in sql(app, "SELECT indicator_type, value FROM threat_indicators WHERE id > 2")}
    assert values == {"domain": "bad.example.test", "ip": "2001:db8::1", "user_agent": "evil-bot/2.0 (x11)"}
    assert scalar(app, "SELECT threat_category FROM threat_indicators WHERE indicator_type = 'user_agent'") == "c2"


def test_add_with_expiry_is_end_of_day_utc(app, client):
    day = (datetime.now(timezone.utc) + timedelta(days=10)).strftime("%Y-%m-%d")
    post_new(client, expires=day)
    assert scalar(app, "SELECT expires_at FROM threat_indicators WHERE value = '203.0.113.77'") == f"{day}T23:59:59Z"


def test_expiry_today_is_allowed_and_yesterday_is_not(app, client):
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    assert post_new(client, expires=today).status_code == 303
    yesterday = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d")
    resp = post_new(client, value="203.0.113.78", expires=yesterday)
    assert resp.status_code == 400 and "today or later" in text(resp)


@pytest.mark.parametrize("override,message,field", [
    ({"indicator_type": ""}, "Choose an indicator type", "indicator_type"),
    ({"indicator_type": "hash"}, "Choose an indicator type", "indicator_type"),
    ({"value": "   "}, "Enter the indicator value", "value"),
    ({"value": "999.1.1.1"}, "not a valid IPv4 or IPv6", "value"),
    ({"value": "1.2.3"}, "not a valid IPv4 or IPv6", "value"),
    ({"indicator_type": "domain", "value": "http://bad.test/x"}, "Enter a domain", "value"),
    ({"indicator_type": "domain", "value": "nodots"}, "Enter a domain", "value"),
    ({"indicator_type": "domain", "value": "bad.test."}, "Enter a domain", "value"),
    ({"indicator_type": "domain", "value": "bad..test"}, "Enter a domain", "value"),
    ({"indicator_type": "domain", "value": "-bad.test"}, "Enter a domain", "value"),
    ({"indicator_type": "domain", "value": "bad.test:8080"}, "Enter a domain", "value"),
    ({"indicator_type": "domain", "value": ("a" * 64) + ".test"}, "Enter a domain", "value"),
    ({"indicator_type": "user_agent", "value": "ab"}, "3 to 512", "value"),
    ({"indicator_type": "user_agent", "value": "x" * 513}, "3 to 512", "value"),
    ({"value": "1.2.3.4\x00"}, "control characters", "value"),
    ({"threat_category": "bad category!"}, "Category:", "threat_category"),
    ({"threat_category": "x" * 65}, "Category:", "threat_category"),
    ({"confidence": ""}, "Choose a confidence", "confidence"),
    ({"confidence": "certain"}, "Choose a confidence", "confidence"),
    ({"source": "s" * 101}, "Source must be", "source"),
    ({"source": "bad\nsource"}, "Source must be", "source"),
    ({"description": "d" * 1001}, "limited to 1000", "description"),
    ({"description": "bad\x00text"}, "control characters", "description"),
    ({"expires": "tomorrow"}, "YYYY-MM-DD", "expires"),
    ({"expires": "2030-02-30"}, "YYYY-MM-DD", "expires"),
    ({"expires": "2999-01-01"}, "YYYY-MM-DD", "expires"),
    ({"expires": "2030-1-1"}, "YYYY-MM-DD", "expires"),
])
def test_validation_rejects_bad_input_and_writes_nothing(app, client, override, message, field):
    before = count(app)
    resp = post_new(client, **override)
    body = text(resp)
    assert resp.status_code == 400 and message in body
    assert count(app) == before
    assert re.search(rf'name="{field}"[^>]*aria-invalid="true"', body)


def test_error_keeps_the_submitted_values(client):
    body = text(post_new(client, value="not-an-ip", threat_category="scanner", description="keep me"))
    assert 'value="not-an-ip"' in body and 'value="scanner"' in body and "keep me" in body
    assert 'value="ip" selected' in body and 'value="high" selected' in body


def test_submitted_values_are_escaped_on_error(client):
    raw = post_new(client, indicator_type="domain", value='"><script>alert(1)</script>').get_data(as_text=True)
    assert "<script>alert(1)</script>" not in raw


def test_add_ip_does_not_accept_a_cidr_or_port(client):
    assert post_new(client, value="10.0.0.0/8").status_code == 400
    assert post_new(client, value="10.0.0.1:443").status_code == 400


def test_duplicate_is_refused_with_a_link_to_the_existing_one(app, client):
    before = count(app)
    resp = post_new(client, value="198.51.100.25")
    body = resp.get_data(as_text=True)
    assert resp.status_code == 409 and "already on the watchlist" in body
    assert f'href="/threat-intel/{IP_ID}"' in body and "Open the existing indicator" in body
    assert count(app) == before


def test_duplicate_detection_ignores_case_and_formatting(app, client):
    assert post_new(client, indicator_type="domain", value="  SUSPICIOUS-Example.TEST ").status_code == 409
    assert post_new(client, value="198.051.100.025").status_code == 400                   # not a valid canonical IPv4
    sql(app, "INSERT INTO threat_indicators (indicator_type, value, confidence) VALUES ('ip', '2001:db8::1', 'low')")
    assert post_new(client, value="2001:0DB8:0:0:0:0:0:1").status_code == 409


def test_same_value_with_a_different_type_is_allowed(app, client):
    assert post_new(client, indicator_type="user_agent", value="198.51.100.25").status_code == 303


def test_second_identical_submission_creates_one_row(app, client):
    assert post_new(client).status_code == 303
    assert post_new(client).status_code == 409
    assert scalar(app, "SELECT COUNT(*) FROM threat_indicators WHERE value = '203.0.113.77'") == 1


def test_add_failure_is_reported_and_changes_nothing(app, client):
    sql(app, "CREATE TRIGGER block_insert BEFORE INSERT ON threat_indicators "
             "BEGIN SELECT RAISE(ABORT, 'simulated'); END")
    before = count(app)
    resp = post_new(client)
    body = resp.get_data(as_text=True)
    assert resp.status_code == 500 and "Nothing was changed" in body and "simulated" not in body
    assert count(app) == before


def test_add_does_not_create_alerts_or_run_detection(app, client):
    alerts = scalar(app, "SELECT COUNT(*) FROM alerts")
    post_new(client, value="198.51.100.99")
    assert scalar(app, "SELECT COUNT(*) FROM alerts") == alerts


def test_there_are_no_edit_or_delete_controls(client):
    for url in ("/threat-intel", f"/threat-intel/{IP_ID}"):
        body = client.get(url).get_data(as_text=True).lower()
        assert "delete" not in body and "edit indicator" not in body
    assert client.post(f"/threat-intel/{IP_ID}/delete").status_code in (404, 405)
    assert client.post(f"/threat-intel/{IP_ID}", data={"value": "x"}).status_code == 405


# ----------------------------------------------------------------------------- activate / disable

def test_disable_and_activate_an_indicator(app, client):
    resp = toggle(client, DOMAIN_ID, "0")
    assert resp.status_code == 303 and resp.headers["Location"].endswith("/threat-intel")
    assert is_active(app, DOMAIN_ID) == 0
    body = text(client.get("/threat-intel"))
    assert "suspicious-example.test is disabled." in body and "existing alerts are kept" in body
    assert "Disabled" in row_html(client.get("/threat-intel"), DOMAIN_ID)

    toggle(client, DOMAIN_ID, "1")
    assert is_active(app, DOMAIN_ID) == 1
    assert "is active again" in text(client.get("/threat-intel"))


def test_button_shows_the_opposite_action(client):
    assert 'aria-label="Disable 198.51.100.25"' in client.get("/threat-intel").get_data(as_text=True)
    toggle(client, IP_ID, "0")
    assert 'aria-label="Activate 198.51.100.25"' in client.get("/threat-intel").get_data(as_text=True)


def test_toggle_from_the_detail_page_returns_there(client):
    resp = toggle(client, IP_ID, "0", next="detail", type="ip")
    assert resp.headers["Location"].endswith(f"/threat-intel/{IP_ID}?type=ip")
    body = text(client.get(resp.headers["Location"]))
    assert 'id="intel-status">Disabled<' in body and "Activate indicator" in body


def test_toggle_keeps_the_list_filters(client):
    resp = toggle(client, IP_ID, "0", q="198", status="active", next="list")
    assert "q=198" in resp.headers["Location"] and "status=active" in resp.headers["Location"]


def test_return_target_is_whitelisted(client):
    for value in ("https://evil.example/", "//evil.example", "/alerts"):
        resp = toggle(client, IP_ID, "1", next=value)
        assert resp.status_code == 303 and resp.headers["Location"].startswith("/threat-intel")
        assert "evil.example" not in resp.headers["Location"]


def test_setting_the_current_state_is_not_an_error(app, client):
    toggle(client, IP_ID, "1")
    assert is_active(app, IP_ID) == 1
    assert "was already active. Nothing changed." in text(client.get("/threat-intel"))


@pytest.mark.parametrize("value", ["", "2", "yes", "-1", "true"])
def test_invalid_active_values_are_rejected(app, client, value):
    resp = toggle(client, IP_ID, value)
    assert resp.status_code == 303
    assert "Choose whether the indicator should be active or disabled." in text(client.get("/threat-intel"))
    assert is_active(app, IP_ID) == 1


def test_toggle_unknown_indicator_is_404_and_changes_nothing(app, client):
    assert toggle(client, 999, "0").status_code == 404
    assert toggle(client, "abc", "0").status_code == 404
    assert scalar(app, "SELECT SUM(is_active) FROM threat_indicators") == len(THREAT_INDICATORS)


def test_toggle_failure_is_reported_and_changes_nothing(app, client):
    sql(app, "CREATE TRIGGER block_update BEFORE UPDATE ON threat_indicators "
             "BEGIN SELECT RAISE(ABORT, 'simulated'); END")
    resp = toggle(client, IP_ID, "0")
    assert resp.status_code == 303
    body = text(client.get("/threat-intel"))
    assert "Nothing was changed" in body and "simulated" not in body
    assert is_active(app, IP_ID) == 1


def test_toggle_only_changes_the_active_flag(app, client):
    cols = "id, indicator_type, value, threat_category, confidence, description, source, expires_at, first_seen, last_seen"
    before = [tuple(r) for r in sql(app, f"SELECT {cols} FROM threat_indicators ORDER BY id")]
    toggle(client, IP_ID, "0")
    toggle(client, IP_ID, "1")
    assert [tuple(r) for r in sql(app, f"SELECT {cols} FROM threat_indicators ORDER BY id")] == before


def test_toggle_does_not_touch_existing_alerts(app, client):
    before = [tuple(r) for r in sql(app, "SELECT * FROM alerts ORDER BY id")]
    toggle(client, IP_ID, "0")
    assert [tuple(r) for r in sql(app, "SELECT * FROM alerts ORDER BY id")] == before


# ----------------------------------------------------------------------------- effect on the detection engine

def run(app):
    with app.app_context():
        db = get_db()
        run_detection(db)
        db.commit()


def test_added_indicator_raises_alerts_on_the_next_run(fresh_app):
    client = fresh_app.test_client()
    value = real_value(fresh_app, "src_ip", SEEDED)
    assert post_new(client, value=value).status_code == 303
    new_id = scalar(fresh_app, "SELECT id FROM threat_indicators WHERE value = ?", value)
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", new_id) == 0
    run(fresh_app)
    alerts = scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", new_id)
    assert alerts > 0
    body = text(client.get(f"/threat-intel/{new_id}"))
    assert f'data-stat="alerts">{alerts}<' in body and "SNT-1004" in body


def add_event(app, line, **cols):
    with app.app_context():
        db = get_db()
        batch = db.execute("SELECT id FROM ingestion_batches LIMIT 1").fetchone()[0]
        fields = {"batch_id": batch, "source_line": line, "event_time": "2026-01-02T03:04:05Z",
                  "log_source": "test", "event_type": "x", "outcome": "unknown", "raw_line": "raw", **cols}
        db.execute(f"INSERT INTO security_events ({', '.join(fields)}) VALUES ({', '.join('?' * len(fields))})",
                   list(fields.values()))
        db.commit()


@pytest.mark.parametrize("itype,column,value", [
    ("domain", "domain", "lab-c2.example.test"),
    ("user_agent", "user_agent", "labbot/1.0"),
    ("ip", "dst_ip", "192.0.2.222"),                      # destination side of an IP match
])
def test_each_indicator_type_matches_its_event_field(fresh_app, itype, column, value):
    add_event(fresh_app, 7001, **{column: value})
    client = fresh_app.test_client()
    assert post_new(client, indicator_type=itype, value=value).status_code == 303
    new_id = scalar(fresh_app, "SELECT id FROM threat_indicators WHERE value = ?", value)
    assert "data-stat=\"events\">1<" in client.get(f"/threat-intel/{new_id}").get_data(as_text=True)
    run(fresh_app)
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", new_id) == 1
    assert "Raised" in text(client.get(f"/threat-intel/{new_id}"))


def test_user_agent_matching_is_exact_so_case_differences_never_match(fresh_app):
    """Indicator values are stored lowercase and compared exactly; a mixed-case event value does not match."""
    add_event(fresh_app, 7002, user_agent="LabBot/1.0")
    client = fresh_app.test_client()
    post_new(client, indicator_type="user_agent", value="LabBot/1.0")
    run(fresh_app)
    new_id = scalar(fresh_app, "SELECT id FROM threat_indicators WHERE indicator_type = 'user_agent'")
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", new_id) == 0
    assert 'data-stat="events">0<' in client.get(f"/threat-intel/{new_id}").get_data(as_text=True)


def test_disabled_indicator_is_ignored_by_the_engine(fresh_app):
    client = fresh_app.test_client()
    toggle(client, IP_ID, "0")
    run(fresh_app)
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", IP_ID) == 0
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", DOMAIN_ID) > 0


def test_reactivated_indicator_matches_again(fresh_app):
    client = fresh_app.test_client()
    toggle(client, IP_ID, "0")
    toggle(client, IP_ID, "1")
    run(fresh_app)
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", IP_ID) > 0


def test_expired_indicator_is_ignored_by_the_engine_and_shown_as_expired(fresh_app):
    client = fresh_app.test_client()
    sql(fresh_app, "UPDATE threat_indicators SET expires_at = ? WHERE id = ?", iso(-1), IP_ID)
    run(fresh_app)
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", IP_ID) == 0
    assert "Expired" in row_html(client.get("/threat-intel"), IP_ID)


def test_unexpired_indicator_with_future_date_still_matches(fresh_app):
    sql(fresh_app, "UPDATE threat_indicators SET expires_at = ? WHERE id = ?", iso(30), IP_ID)
    run(fresh_app)
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", IP_ID) > 0


def test_page_status_agrees_with_the_engine_for_every_indicator(fresh_app):
    """What the page calls active is exactly what the engine turns into alerts."""
    client = fresh_app.test_client()
    sql(fresh_app, "UPDATE threat_indicators SET expires_at = ? WHERE id = ?", iso(-1), DOMAIN_ID)
    extra = add_row(fresh_app, "ip", real_value(fresh_app, "src_ip", SEEDED), is_active=0)
    run(fresh_app)
    resp = client.get("/threat-intel")
    for iid in (IP_ID, DOMAIN_ID, extra):
        alerted = scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id = ?", iid) > 0
        assert ('is-active"' in row_html(resp, iid)) == alerted, iid


def test_disabled_rule_means_no_alerts_even_for_active_indicators(fresh_app):
    sql(fresh_app, "UPDATE detection_rules SET enabled = 0 WHERE rule_id = 'SNT-1004'")
    run(fresh_app)
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE indicator_id IS NOT NULL") == 0
    assert "SNT-1004 is currently disabled" in text(fresh_app.test_client().get("/threat-intel"))


def test_other_rules_do_not_link_alerts_to_indicators(app):
    assert scalar(app, "SELECT COUNT(*) FROM alerts WHERE indicator_id IS NOT NULL AND rule_id <> 'SNT-1004'") == 0


def test_reseeding_does_not_remove_added_indicators(app, client):
    post_new(client)
    with app.app_context():
        seed_database()
    assert scalar(app, "SELECT COUNT(*) FROM threat_indicators WHERE value = '203.0.113.77'") == 1


# ----------------------------------------------------------------------------- service layer

def test_parse_filters_defaults_and_args():
    f = svc.parse_filters({})
    assert f.as_args() == {} and f.active_count == 0 and f.notices == [] and f.page == 1
    f = svc.parse_filters({"q": " abc ", "type": "IP", "status": "Expired", "sort": "value", "page": "3"})
    assert f.as_args() == {"q": "abc", "type": "ip", "status": "expired", "sort": "value", "page": 3}
    assert f.active_count == 3
    assert f.as_args(page="") == {"q": "abc", "type": "ip", "status": "expired", "sort": "value"}


def test_display_id_matches_the_overview_format():
    assert svc.display_id(7) == "TI-0007" and svc.display_id(12345) == "TI-12345"


def test_validate_new_returns_clean_values():
    clean = svc.validate_new({"indicator_type": "domain", "value": "Bad.Test", "confidence": "Low"})
    assert clean == {"indicator_type": "domain", "value": "bad.test", "threat_category": "unknown",
                     "confidence": "low", "source": "manual", "description": "", "expires_at": None}


def test_validate_new_is_deterministic_with_a_given_clock():
    now = "2026-06-01T12:00:00Z"
    ok = svc.validate_new({"indicator_type": "ip", "value": "1.2.3.4", "confidence": "low",
                           "expires": "2026-06-01"}, now)
    assert ok["expires_at"] == "2026-06-01T23:59:59Z"
    with pytest.raises(svc.IndicatorError):
        svc.validate_new({"indicator_type": "ip", "value": "1.2.3.4", "confidence": "low",
                          "expires": "2026-05-31"}, now)


def test_status_boundary_uses_the_same_comparison_as_the_engine(app):
    """expires_at == now is still active; one second earlier is expired (engine: expires_at < now)."""
    now = "2026-06-01T12:00:00Z"
    add_row(app, "ip", "192.0.2.201", expires_at=now)
    add_row(app, "ip", "192.0.2.202", expires_at="2026-06-01T11:59:59Z")
    with app.app_context():
        db = get_db()
        rows = {r["value"]: r["status"] for r in
                svc.list_indicators(db, svc.parse_filters({"q": "192.0.2.20"}), now)["indicators"]}
    assert rows == {"192.0.2.201": "active", "192.0.2.202": "expired"}


def test_service_add_and_set_active_without_flask(tmp_path):
    app = make_app(tmp_path)
    with app.app_context():
        db = get_db()
        new_id = svc.add_indicator(db, {"indicator_type": "ip", "value": "192.0.2.77", "confidence": "low"})
        with pytest.raises(svc.DuplicateIndicator) as dup:
            svc.add_indicator(db, {"indicator_type": "ip", "value": "192.0.2.77", "confidence": "high"})
        assert dup.value.existing_id == new_id
        assert svc.set_active(db, new_id, "0") == (True, "192.0.2.77")
        assert svc.set_active(db, new_id, False) == (False, "192.0.2.77")
        assert svc.set_active(db, new_id, True)[0] is True
        with pytest.raises(svc.IndicatorNotFound):
            svc.set_active(db, 9999, "1")
        with pytest.raises(svc.IndicatorError):
            svc.set_active(db, new_id, "maybe")
        assert svc.get_indicator(db, 9999) is None
        assert not db.in_transaction


def test_unique_index_is_the_last_line_of_defence(tmp_path, monkeypatch):
    """If the pre-check misses a concurrent insert, the DB constraint is reported as a duplicate."""
    app = make_app(tmp_path)
    with app.app_context():
        db = get_db()
        first = svc.add_indicator(db, {"indicator_type": "ip", "value": "192.0.2.90", "confidence": "low"})

        class Blind:
            """Connection wrapper whose existence pre-check always finds nothing."""
            def __init__(self, inner):
                self.inner = inner
                self.hidden = True

            def __getattr__(self, name):
                return getattr(self.inner, name)

            def execute(self, query, *args):
                if self.hidden and query.lstrip().startswith("SELECT id FROM threat_indicators"):
                    self.hidden = False
                    return self.inner.execute("SELECT id FROM threat_indicators WHERE 0")
                return self.inner.execute(query, *args)

        with pytest.raises(svc.DuplicateIndicator) as dup:
            svc.add_indicator(Blind(db), {"indicator_type": "ip", "value": "192.0.2.90", "confidence": "low"})
        assert dup.value.existing_id == first
        assert scalar(app, "SELECT COUNT(*) FROM threat_indicators WHERE value = '192.0.2.90'") == 1


def test_status_filters_use_the_engines_boundary(app):
    """expires_at == now is still active, one second earlier is expired (engine: expires_at < now)."""
    now = "2026-06-01T12:00:00Z"
    add_row(app, "ip", "192.0.2.211", expires_at=now)
    add_row(app, "ip", "192.0.2.212", expires_at="2026-06-01T11:59:59Z")
    with app.app_context():
        db = get_db()
        found = lambda status: {r["value"] for r in svc.list_indicators(
            db, svc.parse_filters({"q": "192.0.2.21", "status": status}), now)["indicators"]}
        assert found("active") == {"192.0.2.211"} and found("expired") == {"192.0.2.212"}
        stats = svc.summary(db, now)
        assert stats["expired"] == 1 and stats["active"] == stats["total"] - 1


def test_expiry_validation_boundary_is_the_end_of_that_day():
    base = {"indicator_type": "ip", "value": "1.2.3.4", "confidence": "low", "expires": "2026-06-01"}
    assert svc.validate_new(base, "2026-06-01T23:59:58Z")["expires_at"] == "2026-06-01T23:59:59Z"
    with pytest.raises(svc.IndicatorError):
        svc.validate_new(base, "2026-06-01T23:59:59Z")


def test_domain_values_are_lowercased_before_validation_and_storage():
    assert svc.validate_new({"indicator_type": "domain", "value": "Mixed.Case.TEST",
                             "confidence": "low"})["value"] == "mixed.case.test"