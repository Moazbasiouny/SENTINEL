
"""Detection engine for SENTINEL security events."""

import json
import sqlite3
from collections import defaultdict
from datetime import datetime, timedelta, timezone


def _parse_time(value):
    """Parse a UTC event timestamp."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def _utc_string(value):
    """Return a normalized UTC timestamp."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _severity(score):
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def _score(base_score, adjustments):
    factors = [{"factor": "base_score", "points": base_score,
                "detail": "Detection rule base score"}]

    total = base_score

    for name, points, detail in adjustments:
        total += points
        factors.append({
            "factor": name,
            "points": points,
            "detail": detail,
        })

    return max(0, min(100, total)), factors


def _load_rules(db):
    rows = db.execute(
        """
        SELECT rule_id, name, severity, base_score, parameters
        FROM detection_rules
        WHERE enabled = 1
        ORDER BY rule_id
        """
    ).fetchall()

    return {
        row["rule_id"]: {
            "name": row["name"],
            "severity": row["severity"],
            "base_score": row["base_score"],
            "parameters": json.loads(row["parameters"]),
        }
        for row in rows
    }


def _create_finding(rule, events, summary, entity, adjustments=None,
                    indicator_id=None):
    """Build a normalized detection finding."""
    adjustments = adjustments or []

    score, factors = _score(rule["base_score"], adjustments)

    times = [_parse_time(event["event_time"]) for event in events]

    evidence = {
        "event_ids": [event["id"] for event in events],
        "event_count": len(events),
        "rule_name": rule["name"],
        "observed": entity,
    }

    return {
        "rule_id": entity.get("rule_id"),
        "dedup_key": entity["dedup_key"],
        "severity": _severity(score),
        "risk_score": score,
        "risk_factors": factors,
        "summary": summary,
        "evidence": evidence,
        "src_ip": entity.get("src_ip"),
        "username": entity.get("username"),
        "host": entity.get("host"),
        "indicator_id": indicator_id,
        "event_ids": [event["id"] for event in events],
        "first_event_time": _utc_string(min(times)),
        "last_event_time": _utc_string(max(times)),
    }


def _make_finding(rule_id, rule, events, dedup_key, summary,
                  observed, indicator_id=None, adjustments=None):
    entity = {
        "rule_id": rule_id,
        "dedup_key": dedup_key,
        **observed,
    }

    return _create_finding(
        rule,
        events,
        summary,
        entity,
        adjustments,
        indicator_id,
    )


def _failed_login_findings(events, rule):
    groups = defaultdict(list)

    for event in events:
        if event["outcome"] == "failure" and event["username"]:
            groups[event["username"]].append(event)

    findings = []
    threshold = int(rule["parameters"].get("threshold", 5))
    window = int(rule["parameters"].get("window_minutes", 10))

    for username, records in groups.items():
        records.sort(key=lambda item: item["event_time"])

        for index, first in enumerate(records):
            start = _parse_time(first["event_time"])
            matching = [
                event for event in records[index:]
                if _parse_time(event["event_time"]) - start
                <= timedelta(minutes=window)
            ]

            if len(matching) < threshold:
                continue

            matching = matching[:]

            findings.append(_make_finding(
                "SNT-1001",
                rule,
                matching,
                f"failed-logins:{username}:{first['event_time'][:15]}",
                f"{len(matching)} failed login attempts detected for {username}.",
                {
                    "username": username,
                    "src_ip": first["src_ip"],
                    "host": first["host"],
                },
                adjustments=[
                    ("threshold_exceeded", 10,
                     f"{len(matching)} failures within {window} minutes")
                ],
            ))
            break

    return findings


def _port_scan_findings(events, rule):
    groups = defaultdict(list)

    for event in events:
        if event["src_ip"] and event["dst_port"] is not None:
            groups[event["src_ip"]].append(event)

    findings = []
    threshold = int(rule["parameters"].get("threshold", 20))
    window = int(rule["parameters"].get("window_minutes", 5))

    for src_ip, records in groups.items():
        records.sort(key=lambda item: item["event_time"])

        for index, first in enumerate(records):
            start = _parse_time(first["event_time"])
            matching = [
                event for event in records[index:]
                if _parse_time(event["event_time"]) - start
                <= timedelta(minutes=window)
            ]

            ports = {event["dst_port"] for event in matching}

            if len(ports) < threshold:
                continue

            findings.append(_make_finding(
                "SNT-1002",
                rule,
                matching,
                f"port-scan:{src_ip}:{first['event_time'][:15]}",
                f"Possible network scan from {src_ip}: {len(ports)} destination ports contacted.",
                {"src_ip": src_ip, "host": first["host"]},
                adjustments=[
                    ("unique_destination_ports", 15,
                     f"{len(ports)} unique destination ports")
                ],
            ))
            break

    return findings


def _exfiltration_findings(events, rule):
    findings = []
    threshold = int(rule["parameters"].get("threshold_bytes", 1_000_000_000))

    for event in events:
        amount = event["bytes_out"] or 0

        if amount < threshold:
            continue

        findings.append(_make_finding(
            "SNT-1003",
            rule,
            [event],
            f"data-transfer:{event['id']}",
            f"Unusually large outbound transfer detected: {amount} bytes.",
            {
                "src_ip": event["src_ip"],
                "username": event["username"],
                "host": event["host"],
            },
            adjustments=[
                ("large_outbound_transfer", 10,
                 f"Outbound transfer of {amount} bytes")
            ],
        ))

    return findings


def _threat_intel_findings(events, rule, indicators):
    findings = []

    for event in events:
        matches = []

        values = {
            "ip": {event["src_ip"], event["dst_ip"]},
            "domain": {event["domain"]},
            "user_agent": {event["user_agent"]},
        }

        for indicator in indicators:
            if not indicator["is_active"]:
                continue

            if indicator["expires_at"]:
                if indicator["expires_at"] < _utc_string(datetime.now(timezone.utc)):
                    continue

            if indicator["value"] in values.get(indicator["indicator_type"], set()):
                matches.append(indicator)

        for indicator in matches:
            confidence_points = {
                "low": 0,
                "medium": 5,
                "high": 10,
            }.get(indicator["confidence"], 0)

            findings.append(_make_finding(
                "SNT-1004",
                rule,
                [event],
                f"threat-intel:{indicator['id']}:{event['id']}",
                f"Event matched threat indicator {indicator['value']} ({indicator['threat_category']}).",
                {
                    "src_ip": event["src_ip"],
                    "username": event["username"],
                    "host": event["host"],
                    "indicator": indicator["value"],
                    "indicator_type": indicator["indicator_type"],
                },
                indicator_id=indicator["id"],
                adjustments=[
                    ("indicator_confidence", confidence_points,
                     f"Indicator confidence: {indicator['confidence']}")
                ],
            ))

    return findings


def _save_finding(db, finding):
    """Insert or update an alert and link its supporting events."""
    db.execute(
        """
        INSERT INTO alerts (
            rule_id, dedup_key, severity, risk_score,
            risk_factors, summary, evidence, src_ip,
            username, host, indicator_id, event_count,
            first_event_time, last_event_time
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(rule_id, dedup_key) DO UPDATE SET
            severity = excluded.severity,
            risk_score = excluded.risk_score,
            risk_factors = excluded.risk_factors,
            summary = excluded.summary,
            evidence = excluded.evidence,
            event_count = MAX(alerts.event_count, excluded.event_count),
            first_event_time = MIN(alerts.first_event_time, excluded.first_event_time),
            last_event_time = MAX(alerts.last_event_time, excluded.last_event_time),
            updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
        """,
        (
            finding["rule_id"],
            finding["dedup_key"],
            finding["severity"],
            finding["risk_score"],
            json.dumps(finding["risk_factors"]),
            finding["summary"],
            json.dumps(finding["evidence"]),
            finding["src_ip"],
            finding["username"],
            finding["host"],
            finding["indicator_id"],
            len(finding["event_ids"]),
            finding["first_event_time"],
            finding["last_event_time"],
        ),
    )

    alert = db.execute(
        """
        SELECT id FROM alerts
        WHERE rule_id = ? AND dedup_key = ?
        """,
        (finding["rule_id"], finding["dedup_key"]),
    ).fetchone()

    alert_id = alert["id"]

    db.executemany(
        """
        INSERT OR IGNORE INTO alert_events (alert_id, event_id)
        VALUES (?, ?)
        """,
        [(alert_id, event_id) for event_id in finding["event_ids"]],
    )

    actual_count = db.execute(
        "SELECT COUNT(*) FROM alert_events WHERE alert_id = ?",
        (alert_id,),
    ).fetchone()[0]

    db.execute(
        "UPDATE alerts SET event_count = ? WHERE id = ?",
        (actual_count, alert_id),
    )

    return alert_id


def run_detection(db):
    """
    Analyze stored events and create alerts.

    Accepts a sqlite3 connection. Does not commit; the caller controls
    the transaction.
    """
    if not isinstance(db, sqlite3.Connection):
        raise TypeError("db must be a sqlite3.Connection")

    rules = _load_rules(db)

    events = [
        dict(row) for row in db.execute(
            "SELECT * FROM security_events ORDER BY event_time, id"
        ).fetchall()
    ]

    indicators = [
        dict(row) for row in db.execute(
            "SELECT * FROM threat_indicators WHERE is_active = 1"
        ).fetchall()
    ]

    findings = []

    if "SNT-1001" in rules:
        findings.extend(_failed_login_findings(events, rules["SNT-1001"]))

    if "SNT-1002" in rules:
        findings.extend(_port_scan_findings(events, rules["SNT-1002"]))

    if "SNT-1003" in rules:
        findings.extend(_exfiltration_findings(events, rules["SNT-1003"]))

    if "SNT-1004" in rules:
        findings.extend(
            _threat_intel_findings(events, rules["SNT-1004"], indicators)
        )

    alert_ids = []

    try:
        for finding in findings:
            alert_ids.append(_save_finding(db, finding))
    except Exception:
        db.rollback()
        raise

    return {
        "events_analyzed": len(events),
        "findings_detected": len(findings),
        "alerts_created_or_updated": len(set(alert_ids)),
        "alert_ids": sorted(set(alert_ids)),
    }
