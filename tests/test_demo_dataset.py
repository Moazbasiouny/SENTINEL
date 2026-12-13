"""The demonstration dataset must import cleanly and trigger all four rules (run: python -m pytest)."""

import csv
import ipaddress
from collections import Counter
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

ROOT = Path(__file__).resolve().parent.parent
DEMO = ROOT / "app" / "database" / "demo_security_events.csv"
SAMPLE = ROOT / "app" / "database" / "sample_security_events.csv"
UA = "sqlmap/1.7.2#stable (https://sqlmap.org)"
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "10.0.0.0/8")]


@pytest.fixture
def app(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "demo.sqlite"), "TESTING": True, "SECRET_KEY": "k"})
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    assert runner.invoke(args=["seed-db"]).exit_code == 0
    return app


@pytest.fixture
def loaded(app):
    with app.app_context():
        db = get_db()
        result = ingest_file(db, DEMO)
        detection = run_detection(db)
        db.commit()
    return app, result, detection


def rows():
    with DEMO.open(newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def q(app, sql, params=()):
    with app.app_context():
        return [tuple(r) for r in get_db().execute(sql, params).fetchall()]


# --------------------------------------------------------------------------- the file itself

def test_header_matches_the_existing_csv_schema():
    with DEMO.open(newline="", encoding="utf-8") as a, SAMPLE.open(newline="", encoding="utf-8") as b:
        assert next(csv.reader(a)) == next(csv.reader(b))


def test_file_is_utf8_crlf_and_chronological():
    raw = DEMO.read_bytes()
    raw.decode("utf-8")
    assert raw.count(b"\r\n") == raw.count(b"\n")
    times = [r["event_time"] for r in rows()]
    assert times == sorted(times) and len(times) >= 400


def test_data_is_synthetic_only():
    for r in rows():
        for column in ("src_ip", "dst_ip"):
            assert any(ipaddress.ip_address(r[column]) in net for net in DOC_NETS), (column, r[column])
        assert r["ground_truth_label"] in {"normal", "suspicious"}
    assert not any("@" in r["username"] for r in rows())


def test_dataset_has_variety():
    data = rows()
    assert len({r["host"] for r in data}) >= 12
    assert len({r["username"] for r in data if r["username"]}) >= 10
    assert len({r["src_ip"] for r in data}) >= 50
    assert {r["log_source"] for r in data} >= {"auth", "network", "dns", "firewall"}
    assert {r["outcome"] for r in data} == {"allowed", "blocked", "failed", "success"}
    assert len({r["geo_country"] for r in data}) >= 6
    labels = Counter(r["ground_truth_label"] for r in data)
    assert labels["normal"] > 250 and labels["suspicious"] > 60


def test_events_cover_every_hour_of_a_24_hour_window():
    hours = Counter(r["event_time"][:13] for r in rows())
    assert len(hours) == 24 and min(hours.values()) >= 3 and max(hours.values()) >= 30


# --------------------------------------------------------------------------- ingestion

def test_imports_without_a_single_rejected_row(loaded):
    app, result, _ = loaded
    assert result.status == "completed"
    assert result.rows_total == result.rows_accepted == len(rows()) and result.rows_rejected == 0
    assert q(app, "SELECT COUNT(*) FROM ingestion_errors") == [(0,)]


def test_importing_the_same_file_twice_is_refused(loaded):
    from app.services.ingestion import DuplicateImportError
    app, _, _ = loaded
    with app.app_context(), pytest.raises(DuplicateImportError):
        ingest_file(get_db(), DEMO)


def test_demo_and_sample_files_can_both_be_imported(loaded):
    app, _, _ = loaded
    with app.app_context():
        assert ingest_file(get_db(), SAMPLE).status == "completed"
    assert q(app, "SELECT COUNT(*) FROM ingestion_batches") == [(2,)]


# --------------------------------------------------------------------------- detection

def test_all_four_rules_fire_with_the_expected_alerts(loaded):
    app, _, detection = loaded
    assert detection["alerts_created_or_updated"] == 11 and detection["findings_detected"] == 11
    assert Counter(r[0] for r in q(app, "SELECT rule_id FROM alerts")) == {
        "SNT-1001": 2, "SNT-1002": 2, "SNT-1003": 2, "SNT-1004": 5}


def test_severities_are_high_and_critical(loaded):
    app, _, _ = loaded
    assert Counter(r[0] for r in q(app, "SELECT severity FROM alerts")) == {"high": 7, "critical": 4}


def test_each_scenario_alert_names_the_right_entity(loaded):
    app, _, _ = loaded
    texts = " | ".join(r[0] for r in q(app, "SELECT summary FROM alerts"))
    assert "9 failed login attempts detected for admin." in texts
    assert "6 failed login attempts detected for svc-backup." in texts
    assert "scan from 203.0.113.45: 28 destination ports" in texts
    assert "scan from 10.20.5.107: 24 destination ports" in texts
    assert "1850000000 bytes" in texts and "1240000000 bytes" in texts
    assert texts.count("198.51.100.25 (scanner)") == 2 and texts.count("suspicious-example.test (c2)") == 3


def test_near_misses_and_normal_traffic_raise_no_alert(loaded):
    app, _, _ = loaded
    alerts = q(app, "SELECT username, src_ip, summary FROM alerts")
    assert not any(u == "sara.nabil" for u, _, _ in alerts)                      # 3 typos, below threshold
    assert not any(ip == "198.51.100.77" for _, ip, _ in alerts)                 # 12-port scan, below 20
    assert not any("820000000" in s or "640000000" in s for _, _, s in alerts)  # big but under 1 GB
    assert not any(ip == "203.0.113.99" for _, ip, _ in alerts)                  # user-agent scenario waits for the indicator


def test_detection_is_repeatable_without_duplicates(loaded):
    app, _, _ = loaded
    with app.app_context():
        db = get_db()
        assert run_detection(db)["alerts_created_or_updated"] == 11
        db.commit()
    assert q(app, "SELECT COUNT(*) FROM alerts") == [(11,)]


def test_ground_truth_label_is_not_used_by_detection(app):
    """Flip every label: the alerts must not change."""
    with app.app_context():
        db = get_db()
        ingest_file(db, DEMO)
        db.execute("UPDATE security_events SET ground_truth_label = 'normal'")
        run_detection(db)
        db.commit()
    assert q(app, "SELECT COUNT(*) FROM alerts") == [(11,)]


# --------------------------------------------------------------------------- the live indicator step of the demo

def test_adding_a_user_agent_indicator_creates_four_more_critical_alerts(loaded):
    app, _, _ = loaded
    client = app.test_client()
    resp = client.post("/threat-intel/new", data={
        "indicator_type": "user_agent", "confidence": "high", "value": UA,
        "threat_category": "scanner", "source": "analyst", "description": "SQL injection tool"})
    assert resp.status_code in (302, 303), resp.get_data(as_text=True)[:300]
    resp = client.post("/run-detection", data={"next": "alerts"})
    assert resp.status_code == 302
    assert q(app, "SELECT COUNT(*) FROM alerts") == [(15,)]
    new = q(app, "SELECT severity, risk_score, src_ip FROM alerts WHERE summary LIKE '%sqlmap%' ORDER BY id")
    assert new == [("critical", 80, "203.0.113.99")] * 4


# --------------------------------------------------------------------------- the pages that the demo walks through

def test_demo_pages_show_the_loaded_data(loaded):
    app, _, _ = loaded
    client = app.test_client()
    overview = client.get("/").get_data(as_text=True)
    assert "Event data window: 2026-12-10 08:00" in overview and "2026-12-11 07:58 UTC" in overview
    assert "11 alerts" in client.get("/alerts").get_data(as_text=True)
    assert "408 events" in client.get("/events").get_data(as_text=True)
    for slug in ("alert-summary", "executive-summary", "ingestion-quality", "rule-performance", "threat-intelligence"):
        assert client.get(f"/reports/{slug}").status_code == 200
