"""Read-only statistics for the Overview dashboard.

Every number on the Overview comes from here, calculated from the SQLite
database with parameterized SQL. Nothing is estimated: when the database has
no data for a value, the function returns ``None`` or an empty list and the
template shows an honest empty state.

The module does not use Flask. ``build_dashboard(db)`` takes a connection.

Time model
----------
* The chart window is anchored to the data, not the system clock: it ends at
  the hour containing the newest ``security_events.event_time`` and covers 24
  hourly UTC buckets (the last one is partial). Synthetic files are often
  older than 24 hours, so a wall-clock window would show only zeros.
* "Alerts, last 24 h" is the sum of the chart's alert buckets, so the KPI and
  the chart always agree. An alert is counted in the hour of its
  ``last_event_time``. The "previous 24 h" is the 24 hours right before the
  window starts.
* "Oldest waiting" is wall-clock time since the alert was created.
"""

from __future__ import annotations

import statistics
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence

_ISO = "%Y-%m-%dT%H:%M:%SZ"
_HOUR_START = "%Y-%m-%dT%H:00:00Z"
_WINDOW_HOURS = 24
_SEVERITIES = ("critical", "high", "medium", "low")
_ACTIVITY_LIMIT = 9
_SOURCE_LABEL_MAX = 20            # the sidebar footer is narrow
_OTHER_INCIDENTS_LIMIT = 4
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
           "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# MITRE ATT&CK order, matching detection_rules.tactic in schema.sql.
_TACTIC_ORDER = (
    "reconnaissance", "resource_development", "initial_access", "execution",
    "persistence", "privilege_escalation", "defense_evasion", "credential_access",
    "discovery", "lateral_movement", "collection", "command_and_control",
    "exfiltration", "impact",
)


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def _parse(value: str) -> datetime:
    """Parse the schema's ``YYYY-MM-DDTHH:MM:SSZ`` text as an aware UTC datetime."""
    return datetime.strptime(value, _ISO).replace(tzinfo=timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.strftime(_ISO)


def format_age(delta: timedelta) -> str:
    """Compact duration such as ``4 h 12 min``, ``2 d 3 h`` or ``under 1 min``."""
    minutes = max(0, int(delta.total_seconds() // 60))
    days, rest = divmod(minutes, 1440)
    hours, mins = divmod(rest, 60)
    if days:
        return f"{days} d {hours} h"
    if hours:
        return f"{hours} h {mins} min"
    return f"{mins} min" if mins else "under 1 min"


def format_stamp(iso: str, reference_day: Optional[str]) -> str:
    """``HH:MM`` for the reference day, ``Mon DD HH:MM`` for any other day."""
    if reference_day and iso[:10] != reference_day:
        return f"{_MONTHS[int(iso[5:7]) - 1]} {int(iso[8:10]):02d} {iso[11:16]}"
    return iso[11:16]


def incident_display_id(incident_id: int, created_at: str) -> str:
    """``INC-2026-0042``: derived, never stored (see schema.sql)."""
    return f"INC-{created_at[:4]}-{incident_id:04d}"


def _scalar(db, sql: str, params: Sequence[Any] = ()) -> Any:
    row = db.execute(sql, params).fetchone()
    return None if row is None else row[0]


# --------------------------------------------------------------------------- #
# Window, chart and KPIs
# --------------------------------------------------------------------------- #

def _window(db) -> Optional[Dict[str, Any]]:
    """Return the 24-hour window anchored on the newest event, or ``None``."""
    as_of = _scalar(db, "SELECT MAX(event_time) FROM security_events")
    if as_of is None:
        return None
    last_hour = _parse(as_of).replace(minute=0, second=0)
    start = last_hour - timedelta(hours=_WINDOW_HOURS - 1)
    return {
        "as_of": as_of,
        "start": _iso(start),
        "end": _iso(last_hour + timedelta(hours=1)),          # exclusive
        "previous_start": _iso(start - timedelta(hours=_WINDOW_HOURS)),
        "start_dt": start,
    }


def _chart_rows(db, window: Dict[str, Any]) -> List[Dict[str, Any]]:
    """24 hourly buckets, oldest first, zero-filled."""
    events = dict(db.execute(
        """SELECT substr(event_time, 1, 13), COUNT(*) FROM security_events
            WHERE event_time >= ? AND event_time < ? GROUP BY 1""",
        (window["start"], window["end"]),
    ).fetchall())
    alert_counts: Dict[tuple, int] = {
        (hour, severity): count for hour, severity, count in db.execute(
            """SELECT substr(last_event_time, 1, 13), severity, COUNT(*) FROM alerts
                WHERE last_event_time >= ? AND last_event_time < ? GROUP BY 1, 2""",
            (window["start"], window["end"]),
        ).fetchall()
    }

    rows = []
    for offset in range(_WINDOW_HOURS):
        bucket = window["start_dt"] + timedelta(hours=offset)
        key = bucket.strftime("%Y-%m-%dT%H")
        rows.append({
            "start": bucket.strftime(_HOUR_START),
            "events": events.get(key, 0),
            **{sev: alert_counts.get((key, sev), 0) for sev in _SEVERITIES},
        })
    return rows


def _alerts_between(db, start: str, end: str) -> int:
    return _scalar(
        db,
        "SELECT COUNT(*) FROM alerts WHERE last_event_time >= ? AND last_event_time < ?",
        (start, end),
    )


def _median_minutes_to_acknowledge(db) -> Optional[int]:
    """Median of acknowledged_at - created_at in whole minutes, or ``None``."""
    seconds = [
        max(0.0, (_parse(acked) - _parse(created)).total_seconds())
        for acked, created in db.execute(
            "SELECT acknowledged_at, created_at FROM alerts WHERE acknowledged_at IS NOT NULL"
        ).fetchall()
    ]
    return round(statistics.median(seconds) / 60) if seconds else None


def _kpis(db, window, rows, now: datetime, mtta_target: int) -> Dict[str, Any]:
    kpis: Dict[str, Any] = {
        "alerts_24h": None, "alerts_change_pct": None, "alerts_prev_24h": None,
        "events_24h": 0, "hosts": 0, "log_sources": 0,
        "mtta_minutes": _median_minutes_to_acknowledge(db),
        "mtta_target_minutes": mtta_target,
    }

    waiting, oldest = db.execute(
        "SELECT COUNT(*), MIN(created_at) FROM alerts WHERE status = 'new'"
    ).fetchone()
    kpis["awaiting_triage"] = waiting
    kpis["oldest_waiting"] = format_age(now - _parse(oldest)) if oldest else None

    if window is None:
        return kpis

    kpis["alerts_24h"] = sum(r[s] for r in rows for s in _SEVERITIES)
    kpis["events_24h"] = sum(r["events"] for r in rows)
    kpis["hosts"], kpis["log_sources"] = db.execute(
        """SELECT COUNT(DISTINCT host), COUNT(DISTINCT log_source) FROM security_events
            WHERE event_time >= ? AND event_time < ?""",
        (window["start"], window["end"]),
    ).fetchone()

    previous = _alerts_between(db, window["previous_start"], window["start"])
    kpis["alerts_prev_24h"] = previous
    if previous:                       # a percentage change needs a non-zero base
        kpis["alerts_change_pct"] = round(
            (kpis["alerts_24h"] - previous) / previous * 100
        )
    return kpis


# --------------------------------------------------------------------------- #
# Incidents
# --------------------------------------------------------------------------- #

_OPEN_INCIDENTS_SQL = """
    SELECT i.id, i.title, i.summary, i.severity, i.status, i.assigned_to,
           i.created_at, i.updated_at,
           (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.id) AS alert_count,
           (SELECT MAX(a.risk_score) FROM incident_alerts ia
              JOIN alerts a ON a.id = ia.alert_id WHERE ia.incident_id = i.id) AS risk
      FROM incidents AS i
     WHERE i.status <> 'closed'
     ORDER BY CASE i.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3
                              WHEN 'medium' THEN 2 ELSE 1 END DESC,
              i.updated_at DESC, i.id DESC
     LIMIT ?
"""


def _incident_entities(db, incident_id: int) -> str:
    """Distinct hosts, users and source IPs of the linked alerts."""
    values: List[str] = []
    for column in ("host", "username", "src_ip"):
        for (value,) in db.execute(
            f"""SELECT DISTINCT a.{column} FROM incident_alerts ia
                 JOIN alerts a ON a.id = ia.alert_id
                WHERE ia.incident_id = ? AND a.{column} IS NOT NULL
                ORDER BY 1 LIMIT 3""",                      # column names are constants
            (incident_id,),
        ).fetchall():
            values.append(value)
    return " · ".join(values[:4]) or "—"


def _tactic_stages(db, incident_id: int) -> List[Any]:
    """Tactics covered by the enabled rules; observed = a linked alert's rule has it."""
    catalogue = {t for (t,) in db.execute(
        "SELECT DISTINCT tactic FROM detection_rules WHERE enabled = 1 AND tactic IS NOT NULL"
    ).fetchall()}
    observed = {t for (t,) in db.execute(
        """SELECT DISTINCT r.tactic FROM incident_alerts ia
             JOIN alerts a ON a.id = ia.alert_id
             JOIN detection_rules r ON r.rule_id = a.rule_id
            WHERE ia.incident_id = ? AND r.tactic IS NOT NULL""",
        (incident_id,),
    ).fetchall()}
    return [
        [tactic.replace("_", " ").capitalize(), tactic in observed]
        for tactic in _TACTIC_ORDER if tactic in catalogue | observed
    ]


def _incidents(db, reference_day: Optional[str]) -> Dict[str, Any]:
    open_total = _scalar(db, "SELECT COUNT(*) FROM incidents WHERE status <> 'closed'")
    by_severity = dict(db.execute(
        "SELECT severity, COUNT(*) FROM incidents WHERE status <> 'closed' GROUP BY severity"
    ).fetchall())
    rows = db.execute(_OPEN_INCIDENTS_SQL, (_OTHER_INCIDENTS_LIMIT + 1,)).fetchall()

    def common(row) -> Dict[str, Any]:
        return {
            "id": incident_display_id(row["id"], row["created_at"]),
            "title": row["title"],
            "sev": row["severity"],
            "status": row["status"].replace("_", " ").capitalize(),
            "owner": row["assigned_to"] or "Unassigned",
            "alerts": row["alert_count"],
        }

    priority = None
    if rows:
        top = rows[0]
        priority = {
            **common(top),
            "summary": top["summary"] or "No summary recorded.",
            "risk": top["risk"],
            "opened": format_stamp(top["created_at"], reference_day),
            "affected": _incident_entities(db, top["id"]),
            "stages": _tactic_stages(db, top["id"]),
        }
    others = [
        {**common(row), "updated": format_stamp(row["updated_at"], reference_day)}
        for row in rows[1:]
    ]
    return {
        "open_total": open_total,
        "open_by_severity": {s: by_severity.get(s, 0) for s in _SEVERITIES},
        "priority": priority,
        "others": others,
    }


def _annotations(db, window) -> List[Dict[str, str]]:
    """Chart notes: one per incident whose first linked alert falls in the window."""
    if window is None:
        return []
    notes: Dict[str, Dict[str, str]] = {}
    for row in db.execute(
        """SELECT i.id, i.title, i.created_at, MIN(a.first_event_time) AS first_seen
             FROM incidents i
             JOIN incident_alerts ia ON ia.incident_id = i.id
             JOIN alerts a ON a.id = ia.alert_id
            GROUP BY i.id ORDER BY first_seen, i.id"""
    ).fetchall():
        if window["start"] <= row["first_seen"] < window["end"]:
            start = row["first_seen"][:13] + ":00:00Z"
            notes.setdefault(start, {
                "start": start,
                "id": incident_display_id(row["id"], row["created_at"]),
                "text": row["title"],
            })
    return list(notes.values())


# --------------------------------------------------------------------------- #
# Recent activity
# --------------------------------------------------------------------------- #

def _activity(db) -> List[Dict[str, Any]]:
    """Real activity only: raised alerts, finished imports and incident notes."""
    items: List[Dict[str, Any]] = []
    limit = (_ACTIVITY_LIMIT,)

    for row in db.execute(
        """SELECT a.created_at, a.severity, a.summary, a.indicator_id, r.rule_id
             FROM alerts a LEFT JOIN detection_rules r ON r.rule_id = a.rule_id
            ORDER BY a.created_at DESC, a.id DESC LIMIT ?""", limit
    ).fetchall():
        if row["indicator_id"] is not None:
            kind = "intel"
            text = f"{row['summary']} Watchlist entry TI-{row['indicator_id']:04d}."
        else:
            kind = "detection"
            text = f"{row['rule_id']} {row['summary']} ({row['severity'].capitalize()})"
        items.append({"iso": row["created_at"], "kind": kind, "sev": row["severity"], "text": text})

    for row in db.execute(
        """SELECT source_name, status, rows_accepted, rows_rejected, failure_reason, completed_at
             FROM ingestion_batches WHERE completed_at IS NOT NULL
            ORDER BY completed_at DESC, id DESC LIMIT ?""", limit
    ).fetchall():
        if row["status"] == "failed":
            text = f"Import of {row['source_name']} failed: {row['failure_reason']}"
        else:
            text = (f"Log file {row['source_name']} imported: {row['rows_accepted']:,} events, "
                    f"{row['rows_rejected']:,} rejected.")
        items.append({"iso": row["completed_at"], "kind": "automation", "sev": None, "text": text})

    for row in db.execute(
        """SELECT n.created_at, n.author, n.note_type, n.body, n.incident_id, i.created_at AS opened
             FROM incident_notes n JOIN incidents i ON i.id = n.incident_id
            ORDER BY n.created_at DESC, n.id DESC LIMIT ?""", limit
    ).fetchall():
        body = row["body"] if len(row["body"]) <= 160 else row["body"][:157] + "…"
        ref = incident_display_id(row["incident_id"], row["opened"])
        items.append({
            "iso": row["created_at"],
            "kind": "automation" if row["note_type"] == "system" else "analyst",
            "sev": None,
            "text": f"{row['author']} on {ref}: {body}",
        })

    items.sort(key=lambda item: item["iso"], reverse=True)
    items = items[:_ACTIVITY_LIMIT]

    reference_day = items[0]["iso"][:10] if items else None
    for item in items:
        item["label"] = format_stamp(item["iso"], reference_day)
    return items


# --------------------------------------------------------------------------- #
# Sidebar
# --------------------------------------------------------------------------- #

def _platform_status(db) -> List[Any]:
    """(label, value, is_mono) rows for the sidebar footer."""
    enabled, total = db.execute(
        "SELECT COALESCE(SUM(enabled), 0), COUNT(*) FROM detection_rules"
    ).fetchone()
    source = _scalar(
        db,
        """SELECT source_name FROM ingestion_batches
            WHERE status <> 'failed' ORDER BY completed_at DESC, id DESC LIMIT 1""",
    )
    if source is None:
        source_label = "No data imported yet"
    else:
        source_label = (source if len(source) <= _SOURCE_LABEL_MAX
                        else source[:_SOURCE_LABEL_MAX - 1] + "…")
    return [
        ("Data source", source_label, False),
        ("Rules enabled", f"{enabled} / {total}", True),
    ]


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #

def build_dashboard(
    db,
    now: Optional[datetime] = None,
    mtta_target_minutes: int = 15,
) -> Dict[str, Any]:
    """Return everything the Overview template needs (all values from the database).

    ``now`` is injectable for tests; it is used for "oldest waiting" and for the
    "Last refreshed" stamp. That stamp is the real current UTC time of this
    request. It is deliberately independent of ``feed.as_of`` (the newest event
    in the database), which only describes the historical event data coverage.
    """
    now = now or datetime.now(timezone.utc)
    window = _window(db)
    rows = _chart_rows(db, window) if window else []
    activity = _activity(db)
    reference_day = activity[0]["iso"][:10] if activity else None
    incidents = _incidents(db, reference_day)

    return {
        "feed": {
            "refreshed_at": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "as_of": window["as_of"] if window else None,
            "window_start": rows[0]["start"] if rows else None,
        },
        "kpis": _kpis(db, window, rows, now, mtta_target_minutes),
        "chart_data": (
            {"as_of": window["as_of"], "rows": rows, "annotations": _annotations(db, window)}
            if window else None
        ),
        "open_incident_total": incidents["open_total"],
        "open_by_severity": incidents["open_by_severity"],
        "priority": incidents["priority"],
        "incidents": incidents["others"],
        "activity": activity,
        "platform_status": _platform_status(db),
    }