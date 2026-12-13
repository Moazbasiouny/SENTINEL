"""Tests for the Detection rules page (run: python -m pytest)."""

import html
import json
import re
import sqlite3
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db, init_db
from app.database.seed import DETECTION_RULES, seed_database
from app.services import rules as svc
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

SAMPLE = Path(__file__).resolve().parent.parent / "app" / "database" / "sample_security_events.csv"


def make_app(tmp_path, events=True, detect=True):
    app = create_app(test_config={"DATABASE": str(tmp_path / "t.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test"})
    with app.app_context():
        init_db()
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
    """Events stored but detection not run yet."""
    return make_app(tmp_path, detect=False)


@pytest.fixture
def blank_app(tmp_path):
    """Schema only: no rules at all."""
    app = create_app(test_config={"DATABASE": str(tmp_path / "blank.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test"})
    with app.app_context():
        init_db()
    return app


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
    return re.findall(r'data-rule="(SNT-\d{4})"', resp.get_data(as_text=True))


def toggle(client, rule_id, enabled, **extra):
    return client.post(f"/rules/{rule_id}/enabled", data={"enabled": enabled, **extra})


def enabled(app, rule_id):
    return scalar(app, "SELECT enabled FROM detection_rules WHERE rule_id = ?", rule_id)


# ----------------------------------------------------------------------------- page & navigation

def test_page_lists_every_rule_from_the_database(app, client):
    resp = client.get("/rules")
    body = text(resp)
    expected = [r[0] for r in sql(app, "SELECT rule_id FROM detection_rules ORDER BY rule_id")]

    assert resp.status_code == 200
    assert listed(resp) == expected and len(expected) == len(DETECTION_RULES)
    for rule in DETECTION_RULES:
        assert rule["name"] in body and rule["description"] in body and rule["rule_id"] in body
        assert rule["technique_id"] in body
    for header in ("Rule", "Technique", "Severity", "Base score", "Threshold", "Window", "Alerts", "Status"):
        assert f">{header}</th>" in body


def test_page_shows_threshold_window_and_base_score_from_parameters(client):
    body = text(client.get("/rules"))
    row = re.search(r'data-rule="SNT-1001".*?</tr>', body, re.S).group(0)
    assert re.search(r'<td class="mono">5</td>', row)              # threshold
    assert "10 min" in row                                          # window_minutes
    assert re.search(r'<td class="mono">65</td>', row)              # base score

    row = re.search(r'data-rule="SNT-1003".*?</tr>', body, re.S).group(0)
    assert "1 GB" in row                                            # threshold_bytes, formatted
    row = re.search(r'data-rule="SNT-1004".*?</tr>', body, re.S).group(0)
    assert row.count("—") >= 2                                      # no threshold / window stored


def test_values_follow_the_database_not_the_seed(app, client):
    sql(app, "UPDATE detection_rules SET parameters = ?, base_score = 33, name = 'Renamed rule' "
             "WHERE rule_id = 'SNT-1001'", json.dumps({"threshold": 9, "window_minutes": 3}))
    body = text(client.get("/rules"))
    row = re.search(r'data-rule="SNT-1001".*?</tr>', body, re.S).group(0)
    assert "Renamed rule" in row and "3 min" in row and re.search(r'<td class="mono">9</td>', row)
    assert re.search(r'<td class="mono">33</td>', row)
    assert "Repeated Failed Logins" not in body


def test_alert_counts_are_real(app, client):
    body = text(client.get("/rules"))
    for rule_id, count in sql(app, "SELECT r.rule_id, COUNT(a.id) FROM detection_rules r "
                                   "LEFT JOIN alerts a ON a.rule_id = r.rule_id GROUP BY r.rule_id"):
        row = re.search(rf'data-rule="{rule_id}".*?</tr>', body, re.S).group(0)
        assert re.search(rf'<td class="mono">{count}(<span|</td>)', row), (rule_id, count)
    assert f"{scalar(app, 'SELECT COUNT(*) FROM alerts')} alerts generated" in body


def test_last_alert_time_and_new_alert_count(app, client):
    body = text(client.get("/rules"))
    rule_id, last = sql(app, "SELECT rule_id, MAX(last_event_time) FROM alerts GROUP BY rule_id LIMIT 1")[0]
    row = re.search(rf'data-rule="{rule_id}".*?</tr>', body, re.S).group(0)
    assert f"{last[:10]} {last[11:16]}" in row and "new" in row


def test_sidebar_link_is_real_and_active(client):
    body = client.get("/rules").get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/rules"[^>]*>', body).group(0)
    assert 'aria-current="page"' in link and "data-planned" not in link
    for url in ("/", "/alerts", "/events", "/incidents", "/ingestion"):
        assert 'href="/rules"' in client.get(url).get_data(as_text=True)


def test_other_pages_still_render(client):
    for url in ("/", "/alerts", "/events", "/incidents", "/ingestion"):
        assert client.get(url).status_code == 200, url


def test_summary_line_counts_enabled_rules(app, client):
    assert "4 of 4 enabled" in text(client.get("/rules"))
    toggle(client, "SNT-1002", "0")
    assert "3 of 4 enabled" in text(client.get("/rules"))


# ----------------------------------------------------------------------------- empty states & errors

def test_no_rules_shows_empty_state(blank_app):
    resp = blank_app.test_client().get("/rules")
    body = text(resp)
    assert resp.status_code == 200
    assert "No detection rules found" in body and "seed-db" in body
    assert "rule-table" not in body and "Apply filters" not in body


def test_no_alerts_yet_shows_zero_counts(tmp_path):
    app = make_app(tmp_path, events=False)
    client = app.test_client()
    body = text(client.get("/rules"))
    assert "0 alerts generated" in body
    detail = text(client.get("/rules/SNT-1001"))
    assert "has not generated any alerts yet" in detail


def test_database_error_is_reported_safely(client, monkeypatch):
    def boom(db, filters):
        raise sqlite3.OperationalError("disk I/O error /secret/db.sqlite")

    monkeypatch.setattr(svc, "list_rules", boom)
    resp = client.get("/rules")
    assert resp.status_code == 500
    assert "could not be loaded" in resp.get_data(as_text=True)
    assert "/secret" not in resp.get_data(as_text=True)


def test_detail_database_error_is_reported_safely(client, monkeypatch):
    monkeypatch.setattr(svc, "get_rule", lambda db, rid: (_ for _ in ()).throw(sqlite3.DatabaseError("x")))
    resp = client.get("/rules/SNT-1001")
    assert resp.status_code == 500 and "could not be loaded" in resp.get_data(as_text=True)


def test_missing_tables_do_not_leak_errors(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "x.sqlite"), "TESTING": True, "SECRET_KEY": "k"})
    client = app.test_client()
    for url in ("/rules", "/rules/SNT-1001"):
        resp = client.get(url)
        assert resp.status_code == 500 and "Traceback" not in resp.get_data(as_text=True)


# ----------------------------------------------------------------------------- search & filters

def test_search_matches_name_id_description_and_technique(client):
    assert listed(client.get("/rules?q=scanning")) == ["SNT-1002"]
    assert listed(client.get("/rules?q=snt-1003")) == ["SNT-1003"]
    assert listed(client.get("/rules?q=authentication")) == ["SNT-1001"]
    assert listed(client.get("/rules?q=T1071")) == ["SNT-1004"]
    assert listed(client.get("/rules?q=exfiltration")) == ["SNT-1003"]          # tactic text


def test_search_wildcards_are_literal(client):
    assert listed(client.get("/rules?q=%25")) == []
    assert listed(client.get("/rules?q=Repeated_Failed")) == []


def test_search_is_safe_against_sql_injection(app, client):
    resp = client.get("/rules", query_string={"q": "'; DROP TABLE detection_rules; --"})
    assert resp.status_code == 200 and listed(resp) == []
    assert scalar(app, "SELECT COUNT(*) FROM detection_rules") == 4


def test_status_filter(app, client):
    toggle(client, "SNT-1002", "0")
    assert listed(client.get("/rules?status=disabled")) == ["SNT-1002"]
    assert listed(client.get("/rules?status=enabled")) == ["SNT-1001", "SNT-1003", "SNT-1004"]


def test_severity_and_tactic_filters(client):
    assert listed(client.get("/rules?severity=critical")) == ["SNT-1003"]
    assert listed(client.get("/rules?severity=high")) == ["SNT-1001", "SNT-1004"]
    assert listed(client.get("/rules?tactic=discovery")) == ["SNT-1002"]


def test_alert_presence_filter(app, client):
    with_alerts = [r[0] for r in sql(app, "SELECT DISTINCT rule_id FROM alerts ORDER BY rule_id")]
    assert listed(client.get("/rules?alerts=yes")) == with_alerts
    without = sorted(set(r["rule_id"] for r in DETECTION_RULES) - set(with_alerts))
    assert listed(client.get("/rules?alerts=no")) == without


def test_filters_combine_and_empty_result_state(client):
    assert listed(client.get("/rules?severity=high&status=enabled&q=login")) == ["SNT-1001"]
    resp = client.get("/rules?severity=critical&tactic=discovery")
    body = text(resp)
    assert listed(resp) == [] and "No matching rules" in body and "Reset" in body


def test_sorting(app, client):
    assert listed(client.get("/rules?sort=name")) == sorted(
        listed(client.get("/rules")), key=lambda rid: scalar(app, "SELECT lower(name) FROM detection_rules WHERE rule_id = ?", rid))
    assert listed(client.get("/rules?sort=score"))[0] == "SNT-1003"            # base score 80
    assert listed(client.get("/rules?sort=severity"))[0] == "SNT-1003"         # critical first
    counts = [scalar(app, "SELECT COUNT(*) FROM alerts WHERE rule_id = ?", r) for r in listed(client.get("/rules?sort=alerts"))]
    assert counts == sorted(counts, reverse=True)


def test_filter_form_keeps_values(client):
    body = client.get("/rules?q=login&status=enabled&severity=high&sort=score").get_data(as_text=True)
    assert 'value="login"' in body
    for option in ('value="enabled" selected', 'value="high" selected', 'value="score" selected'):
        assert option in body


@pytest.mark.parametrize("params,notice", [
    ({"status": "maybe"}, "unknown status"), ({"severity": "huge"}, "unknown severity"),
    ({"tactic": "x;DROP"}, "invalid tactic"), ({"alerts": "perhaps"}, "unknown alerts filter"),
    ({"sort": "random"}, "unknown sort"),
])
def test_invalid_filters_are_ignored_with_a_notice(client, params, notice):
    resp = client.get("/rules", query_string=params)
    assert resp.status_code == 200 and notice in text(resp)
    assert len(listed(resp)) == 4


def test_long_search_is_shortened_and_escaped(client):
    assert "shortened to 100 characters" in text(client.get("/rules", query_string={"q": "a" * 500}))
    raw = client.get("/rules", query_string={"q": '"><script>alert(1)</script>'}).get_data(as_text=True)
    assert "<script>alert(1)</script>" not in raw


# ----------------------------------------------------------------------------- details

def test_detail_shows_definition_parameters_and_statistics(app, client):
    resp = client.get("/rules/SNT-1001")
    body = text(resp)
    count = scalar(app, "SELECT COUNT(*) FROM alerts WHERE rule_id = 'SNT-1001'")

    assert resp.status_code == 200
    assert "Repeated Failed Logins" in body and "SNT-1001" in body
    assert "Detects repeated failed authentication attempts" in body
    assert "Credential access" in body and "T1110" in body
    assert re.search(r"<dt class=\"mono\">threshold</dt>\s*<dd class=\"mono\">5</dd>", body)
    assert re.search(r"<dt class=\"mono\">window_minutes</dt>\s*<dd class=\"mono\">10 min</dd>", body)
    assert f'data-stat="alerts">{count}<' in body
    assert "Recent alerts" in body and "not stored in the database" in body


def test_detail_lists_recent_alerts_of_that_rule_only(app, client):
    body = text(client.get("/rules/SNT-1001"))
    own = [f"ALT-{r[0]:05d}" for r in sql(app, "SELECT id FROM alerts WHERE rule_id = 'SNT-1001'")]
    other = [f"ALT-{r[0]:05d}" for r in sql(app, "SELECT id FROM alerts WHERE rule_id <> 'SNT-1001'")]
    assert own and all(a in body for a in own)
    assert not any(a in body for a in other)


def test_detail_alert_rows_link_to_incidents(app, client):
    alert_id = sql(app, "SELECT id FROM alerts WHERE rule_id = 'SNT-1001' LIMIT 1")[0][0]
    client.post("/incidents", data={"alert_id": alert_id, "title": "T", "severity": "low", "analyst": "Sara"})
    body = client.get("/rules/SNT-1001").get_data(as_text=True)
    assert re.search(r'href="/incidents/\d+"', body)


def test_detail_severity_breakdown_matches_database(app, client):
    body = text(client.get("/rules/SNT-1001"))
    for severity, count in sql(app, "SELECT severity, COUNT(*) FROM alerts WHERE rule_id = 'SNT-1001' GROUP BY severity"):
        assert re.search(rf"<dt>{severity.capitalize()}</dt><dd class=\"mono\">{count}</dd>", body)


def test_detail_for_rule_without_parameters(client):
    body = text(client.get("/rules/SNT-1004"))
    assert "no stored parameters" in body


@pytest.mark.parametrize("path", ["/rules/SNT-9999", "/rules/abc", "/rules/snt-1001", "/rules/SNT-1001x", "/rules/SNT-12"])
def test_unknown_rule_ids_are_404(client, path):
    resp = client.get(path)
    assert resp.status_code == 404 and "Rule not found" in resp.get_data(as_text=True)


def test_list_links_to_detail_and_carries_filters(client):
    body = client.get("/rules?severity=high").get_data(as_text=True)
    link = re.search(r'href="(/rules/SNT-1001\?[^"]*)"', body).group(1)
    assert "severity=high" in link
    detail = client.get(link).get_data(as_text=True)
    assert 'href="/rules?severity=high"' in detail                 # back link keeps the view


# ----------------------------------------------------------------------------- enable / disable

def test_disable_and_enable_a_rule(app, client):
    assert enabled(app, "SNT-1002") == 1
    resp = toggle(client, "SNT-1002", "0")
    assert resp.status_code == 303 and resp.headers["Location"].endswith("/rules")
    assert enabled(app, "SNT-1002") == 0
    body = text(client.get("/rules"))
    assert "Suspicious Network Scanning is disabled." in body and "existing alerts are kept" in body
    assert re.search(r'data-rule="SNT-1002".*?Disabled', body, re.S)

    toggle(client, "SNT-1002", "1")
    assert enabled(app, "SNT-1002") == 1
    assert "is enabled. It will run the next time detection runs." in text(client.get("/rules"))


def test_button_shows_the_opposite_action(client):
    body = client.get("/rules").get_data(as_text=True)
    assert 'aria-label="Disable Repeated Failed Logins"' in body
    toggle(client, "SNT-1001", "0")
    assert 'aria-label="Enable Repeated Failed Logins"' in client.get("/rules").get_data(as_text=True)


def test_toggle_from_the_detail_page_returns_there(app, client):
    resp = toggle(client, "SNT-1001", "0", next="detail", severity="high")
    assert resp.headers["Location"].endswith("/rules/SNT-1001?severity=high")
    body = text(client.get(resp.headers["Location"]))
    assert 'id="rule-status">Disabled<' in body and "Enable rule" in body


def test_toggle_keeps_the_list_filters(client):
    resp = toggle(client, "SNT-1001", "0", q="login", status="enabled", next="list")
    assert "q=login" in resp.headers["Location"] and "status=enabled" in resp.headers["Location"]


def test_return_target_is_whitelisted(client):
    for value in ("https://evil.example/", "//evil.example", "/alerts"):
        resp = toggle(client, "SNT-1001", "1", next=value)
        assert resp.status_code == 303 and resp.headers["Location"].startswith("/rules")
        assert "evil.example" not in resp.headers["Location"]


def test_setting_the_current_state_is_not_an_error(app, client):
    toggle(client, "SNT-1001", "1")
    assert enabled(app, "SNT-1001") == 1
    assert "was already enabled. Nothing changed." in text(client.get("/rules"))


@pytest.mark.parametrize("value", ["", "2", "yes", "-1", "true"])
def test_invalid_enabled_values_are_rejected(app, client, value):
    resp = toggle(client, "SNT-1001", value)
    assert resp.status_code == 303
    assert "Choose whether the rule should be enabled or disabled." in text(client.get("/rules"))
    assert enabled(app, "SNT-1001") == 1


def test_toggle_unknown_rule_is_404_and_changes_nothing(app, client):
    assert toggle(client, "SNT-9999", "0").status_code == 404
    assert toggle(client, "../etc", "0").status_code == 404
    assert scalar(app, "SELECT SUM(enabled) FROM detection_rules") == 4


def test_toggle_failure_is_reported_and_changes_nothing(app, client):
    sql(app, """CREATE TRIGGER block_update BEFORE UPDATE ON detection_rules
                BEGIN SELECT RAISE(ABORT, 'simulated'); END""")
    resp = toggle(client, "SNT-1001", "0")
    assert resp.status_code == 303
    body = text(client.get("/rules"))
    assert "Nothing was changed" in body and "simulated" not in body
    assert enabled(app, "SNT-1001") == 1


def test_toggle_only_changes_the_enabled_flag(app, client):
    before = [tuple(r) for r in sql(app, "SELECT rule_id, name, description, tactic, technique_id, severity, "
                                         "base_score, parameters FROM detection_rules ORDER BY rule_id")]
    toggle(client, "SNT-1001", "0")
    toggle(client, "SNT-1001", "1")
    after = [tuple(r) for r in sql(app, "SELECT rule_id, name, description, tactic, technique_id, severity, "
                                        "base_score, parameters FROM detection_rules ORDER BY rule_id")]
    assert before == after


def test_toggle_does_not_touch_existing_alerts(app, client):
    before = [tuple(r) for r in sql(app, "SELECT * FROM alerts ORDER BY id")]
    toggle(client, "SNT-1001", "0")
    assert [tuple(r) for r in sql(app, "SELECT * FROM alerts ORDER BY id")] == before


# ----------------------------------------------------------------------------- effect on the detection engine

def test_disabled_rule_is_skipped_by_the_engine(fresh_app):
    client = fresh_app.test_client()
    toggle(client, "SNT-1001", "0")
    with fresh_app.app_context():
        db = get_db()
        run_detection(db)
        db.commit()
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE rule_id = 'SNT-1001'") == 0
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts") > 0                 # other rules still fire


def test_reenabled_rule_runs_again(fresh_app):
    client = fresh_app.test_client()
    toggle(client, "SNT-1001", "0")
    toggle(client, "SNT-1001", "1")
    with fresh_app.app_context():
        db = get_db()
        run_detection(db)
        db.commit()
    assert scalar(fresh_app, "SELECT COUNT(*) FROM alerts WHERE rule_id = 'SNT-1001'") > 0


def test_reseeding_keeps_a_rule_disabled(app, client):
    toggle(client, "SNT-1001", "0")
    with app.app_context():
        seed_database()
    assert enabled(app, "SNT-1001") == 0


def test_stats_page_counts_follow_alerts_created_after_a_run(fresh_app):
    client = fresh_app.test_client()
    assert "0 alerts generated" in text(client.get("/rules"))
    with fresh_app.app_context():
        db = get_db()
        run_detection(db)
        db.commit()
    assert "0 alerts generated" not in text(client.get("/rules"))


# ----------------------------------------------------------------------------- service layer

def test_parse_filters_defaults_and_args():
    f = svc.parse_filters({})
    assert f.as_args() == {} and f.active_count == 0 and f.notices == []
    f = svc.parse_filters({"q": " scan ", "status": "ENABLED", "sort": "alerts"})
    assert f.as_args() == {"q": "scan", "status": "enabled", "sort": "alerts"} and f.active_count == 2


def test_format_bytes():
    assert svc.format_bytes(999) == "999 B"
    assert svc.format_bytes(1_000_000_000) == "1 GB"
    assert svc.format_bytes(2_500_000) == "2.5 MB"


def test_set_enabled_service_without_flask(tmp_path):
    app = make_app(tmp_path)
    with app.app_context():
        db = get_db()
        assert svc.set_enabled(db, "SNT-1001", "0") == (True, "Repeated Failed Logins")
        assert svc.set_enabled(db, "SNT-1001", False) == (False, "Repeated Failed Logins")
        assert svc.set_enabled(db, "SNT-1001", True)[0] is True
        with pytest.raises(svc.RuleNotFound):
            svc.set_enabled(db, "SNT-4242", "1")
        with pytest.raises(svc.RuleError):
            svc.set_enabled(db, "SNT-1001", "maybe")
        assert svc.get_rule(db, "bogus") is None