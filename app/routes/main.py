
"""Main routes for the SENTINEL web application."""

import json
import logging

from flask import (
    Blueprint, current_app, flash, redirect, render_template, request, url_for,
)

from app.config import MTTA_TARGET_MINUTES
from app.database.db import get_db
from app.services.dashboard import build_dashboard, incident_display_id
from app.services.detection import run_detection

bp = Blueprint("main", __name__)
logger = logging.getLogger(__name__)

# Upper bound for the Alerts page, so a very large table cannot be rendered at once.
ALERTS_PAGE_LIMIT = 500

# Pages the Run Detection button may return to. The form sends a key from this
# table, never a URL, so the redirect target can only be one of these endpoints.
RETURN_ENDPOINTS = {
    "overview": "main.dashboard",
    "alerts": "main.alerts_page",
}


def _format_alert(row):
    """Convert a database alert into the structure used by dashboard.html."""

    factors_data = json.loads(row["risk_factors"] or "[]")
    factors = []

    for item in factors_data:
        if isinstance(item, dict):
            factors.append((
                item.get("factor", "Risk factor"),
                item.get("points", 0)
            ))
        elif isinstance(item, (list, tuple)) and len(item) >= 2:
            factors.append((item[0], item[1]))

    event_src = row["event_src_ip"]
    event_dst = row["dst_ip"]
    host = row["event_host"]
    username = row["event_username"]
    domain = row["domain"]
    dst_port = row["dst_port"]

    source = row["src_ip"] or event_src or username or host or "—"
    target = event_dst or host or domain or "—"

    source_note = username or host or "Observed source"
    target_note = f"Port {dst_port}" if dst_port is not None else (
        domain or "Observed target"
    )

    timestamp = row["last_event_time"]

    try:
        evidence = json.loads(row["evidence"] or "{}")
    except (TypeError, ValueError):
        evidence = {}

    return {
        "id": f"ALT-{row['id']:05d}",
        "time": timestamp[11:19] if timestamp else "—",
        "iso": timestamp,
        "sev": row["severity"],
        "rule": row["rule_id"],
        "name": row["rule_name"],
        "tech": row["technique_id"] or "—",
        "src": source,
        "src_note": source_note,
        "dst": target,
        "dst_note": target_note,
        "risk": row["risk_score"],
        "status": row["status"].replace("_", " ").title(),
        "status_key": row["status"],
        "event_count": row["event_count"],
        "first_iso": row["first_event_time"],
        "evidence": json.dumps(evidence, indent=2, sort_keys=True),
        "incident": (
            incident_display_id(row["incident_id"], row["incident_created_at"])
            if row["incident_id"] else None
        ),
        "incident_id": row["incident_id"],
        "alert_id": row["id"],
        "logic": row["summary"],
        "raw": row["raw_line"] or row["summary"],
        "factors": factors,
    }


def _get_dashboard_alerts(db, limit=12):
    """Load the latest alerts (newest first) and their related event evidence."""

    rows = db.execute("""
        SELECT
            a.*,
            r.name AS rule_name,
            r.technique_id,
            e.event_time,
            e.src_ip AS event_src_ip,
            e.dst_ip,
            e.dst_port,
            e.host AS event_host,
            e.username AS event_username,
            e.domain,
            e.raw_line,
            (SELECT ia.incident_id FROM incident_alerts AS ia
              WHERE ia.alert_id = a.id) AS incident_id,
            (SELECT i.created_at FROM incident_alerts AS ia
               JOIN incidents AS i ON i.id = ia.incident_id
              WHERE ia.alert_id = a.id) AS incident_created_at
        FROM alerts AS a
        LEFT JOIN detection_rules AS r
            ON r.rule_id = a.rule_id
        LEFT JOIN security_events AS e
            ON e.id = (
                SELECT ae.event_id
                FROM alert_events AS ae
                JOIN security_events AS linked_event
                    ON linked_event.id = ae.event_id
                WHERE ae.alert_id = a.id
                ORDER BY linked_event.event_time DESC
                LIMIT 1
            )
        ORDER BY a.last_event_time DESC, a.id DESC
        LIMIT ?
    """, (limit,)).fetchall()

    return [_format_alert(row) for row in rows]


def _count_alerts(db):
    """Return the real number of alerts stored in the database."""

    return db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]


@bp.get("/")
def dashboard():
    db = get_db()
    alerts = _get_dashboard_alerts(db)

    stats = build_dashboard(
        db,
        mtta_target_minutes=current_app.config.get(
            "MTTA_TARGET_MINUTES", MTTA_TARGET_MINUTES
        ),
    )

    return render_template(
        "dashboard.html",
        database_alerts=alerts,
        alert_total=_count_alerts(db),
        **stats,
    )


@bp.post("/run-detection")
def run_detection_route():
    db = get_db()

    try:
        result = run_detection(db)
        db.commit()

        flash(
            f"Analysis completed: {result['events_analyzed']} events analyzed, "
            f"{result['findings_detected']} findings detected, "
            f"{result['alerts_created_or_updated']} alerts created or updated.",
            "success"
        )

    except Exception:
        # The details go to the server log; the page only says what happened to the data.
        db.rollback()
        logger.exception("Detection run failed and was rolled back")
        flash(
            "Detection could not be completed, so nothing was changed. "
            "The details were written to the server log.",
            "error",
        )

    # Unknown or missing values fall back to the Overview.
    endpoint = RETURN_ENDPOINTS.get(request.form.get("next"), "main.dashboard")

    return redirect(url_for(endpoint))


@bp.get("/alerts")
def alerts_page():
    db = get_db()
    alerts = _get_dashboard_alerts(db, limit=ALERTS_PAGE_LIMIT)
    total = _count_alerts(db)

    return render_template(
        "alerts.html",
        alerts=alerts,
        alert_total=total,
        active_page="alerts",
        nav_counts={"alerts": total},
        search_hint="Filter alerts: IP, user, host, rule ID",
    )
