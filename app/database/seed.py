
"""Seed initial detection rules and threat indicators for SENTINEL."""

import json

import click
from flask import current_app

from app.database.db import get_db


DETECTION_RULES = [
    {
        "rule_id": "SNT-1001",
        "name": "Repeated Failed Logins",
        "description": "Detects repeated failed authentication attempts against one account.",
        "tactic": "credential_access",
        "technique_id": "T1110",
        "severity": "high",
        "base_score": 65,
        "parameters": {"threshold": 5, "window_minutes": 10},
    },
    {
        "rule_id": "SNT-1002",
        "name": "Suspicious Network Scanning",
        "description": "Detects one source contacting an unusually large number of destination ports.",
        "tactic": "discovery",
        "technique_id": "T1046",
        "severity": "medium",
        "base_score": 45,
        "parameters": {"threshold": 20, "window_minutes": 5},
    },
    {
        "rule_id": "SNT-1003",
        "name": "Unusual Outbound Data Transfer",
        "description": "Detects unusually large outbound data transfers from an internal host.",
        "tactic": "exfiltration",
        "technique_id": "T1041",
        "severity": "critical",
        "base_score": 80,
        "parameters": {"threshold_bytes": 1000000000},
    },
    {
        "rule_id": "SNT-1004",
        "name": "Threat Intelligence Match",
        "description": "Detects an event involving an active synthetic threat indicator.",
        "tactic": "command_and_control",
        "technique_id": "T1071",
        "severity": "high",
        "base_score": 70,
        "parameters": {},
    },
]


THREAT_INDICATORS = [
    {
        "indicator_type": "ip",
        "value": "198.51.100.25",
        "threat_category": "scanner",
        "confidence": "high",
        "description": "Synthetic IP used in the network scanning scenario.",
    },
    {
        "indicator_type": "domain",
        "value": "suspicious-example.test",
        "threat_category": "c2",
        "confidence": "medium",
        "description": "Synthetic domain used in the command and control scenario.",
    },
]


def seed_rules(db):
    """Insert or update the initial detection rules."""

    for rule in DETECTION_RULES:
        db.execute(
            """
            INSERT INTO detection_rules (
                rule_id, name, description, tactic, technique_id,
                severity, base_score, parameters
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(rule_id) DO UPDATE SET
                name = excluded.name,
                description = excluded.description,
                tactic = excluded.tactic,
                technique_id = excluded.technique_id,
                severity = excluded.severity,
                base_score = excluded.base_score,
                parameters = excluded.parameters
            """,
            (
                rule["rule_id"],
                rule["name"],
                rule["description"],
                rule["tactic"],
                rule["technique_id"],
                rule["severity"],
                rule["base_score"],
                json.dumps(rule["parameters"]),
            ),
        )


def seed_indicators(db):
    """Insert or update the initial synthetic threat indicators."""

    for indicator in THREAT_INDICATORS:
        db.execute(
            """
            INSERT INTO threat_indicators (
                indicator_type, value, threat_category,
                confidence, description, source
            )
            VALUES (?, ?, ?, ?, ?, 'synthetic')
            ON CONFLICT(indicator_type, value) DO UPDATE SET
                threat_category = excluded.threat_category,
                confidence = excluded.confidence,
                description = excluded.description,
                source = excluded.source,
                is_active = 1
            """,
            (
                indicator["indicator_type"],
                indicator["value"],
                indicator["threat_category"],
                indicator["confidence"],
                indicator["description"],
            ),
        )


def seed_database():
    """Seed all initial reference data."""

    db = get_db()

    try:
        seed_rules(db)
        seed_indicators(db)
        db.commit()
    except Exception:
        db.rollback()
        raise


def init_app(app):
    """Register the seed-db Flask CLI command."""

    @app.cli.command("seed-db")
    def seed_db_command():
        """Insert initial SENTINEL reference data."""

        seed_database()
        click.echo("SENTINEL seed data inserted successfully.")
