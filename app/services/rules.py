"""Detection rule catalogue: read rules, their statistics, and enable/disable them.

Uses only the existing ``detection_rules`` table and the ``alerts`` that
reference it. The detection engine (``detection.py``) loads rules with
``WHERE enabled = 1``, so the ``enabled`` column is the one safe switch: turning
a rule off makes the next detection run skip it. Nothing else changes:
existing alerts are kept, and rule parameters are only displayed here.

What the database does NOT store, so this page does not show it: the matching
logic itself. That lives in ``detection.py``. The page shows the rule's stored
description and its stored ``parameters`` (thresholds, window sizes).

Everything is read-only SQL with bound parameters, except ``set_enabled``,
which updates one column inside one transaction.
"""

from __future__ import annotations

import json
import re
import sqlite3
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "RuleError",
    "RuleFilters",
    "RuleNotFound",
    "SEVERITIES",
    "SORT_CHOICES",
    "filter_options",
    "get_rule",
    "list_rules",
    "parse_filters",
    "set_enabled",
    "summary",
    "valid_rule_id",
]

SEVERITIES = ("critical", "high", "medium", "low")
SORT_CHOICES = {
    "id": "r.rule_id ASC",
    "name": "r.name COLLATE NOCASE ASC, r.rule_id ASC",
    "alerts": "alert_count DESC, r.rule_id ASC",
    "score": "r.base_score DESC, r.rule_id ASC",
    "severity": (
        "CASE r.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
        "WHEN 'medium' THEN 2 ELSE 1 END DESC, r.rule_id ASC"
    ),
}
MAX_SEARCH = 100
_RULE_ID = re.compile(r"^SNT-\d{4}$")
_RECENT_ALERTS = 10

# Parameter keys the engine uses, shown in their own columns when present.
_THRESHOLD_KEYS = ("threshold", "threshold_bytes")
_WINDOW_KEY = "window_minutes"


class RuleError(ValueError):
    """Input that cannot be applied (the message is safe to show)."""


class RuleNotFound(LookupError):
    """No rule with that ID."""


def valid_rule_id(value: str) -> bool:
    return bool(_RULE_ID.match(value or ""))


# --------------------------------------------------------------------------- #
# Display helpers
# --------------------------------------------------------------------------- #

def _label(value: Optional[str]) -> str:
    return value.replace("_", " ").capitalize() if value else ""


def format_bytes(amount: int) -> str:
    units = ("B", "KB", "MB", "GB", "TB")
    size, unit = float(amount), 0
    while size >= 1000 and unit < len(units) - 1:
        size /= 1000
        unit += 1
    text = f"{size:.1f}".rstrip("0").rstrip(".")
    return f"{text} {units[unit]}"


def _format_value(key: str, value: Any) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    if key.endswith("_bytes") and isinstance(value, int):
        return f"{value:,} bytes ({format_bytes(value)})"
    if key.endswith("_minutes") and isinstance(value, (int, float)):
        return f"{value:g} min"
    if isinstance(value, (list, dict)):
        return json.dumps(value, sort_keys=True, ensure_ascii=False)
    return str(value)


def _decorate(row: sqlite3.Row) -> Dict[str, Any]:
    rule = dict(row)
    try:
        params = json.loads(rule["parameters"] or "{}")
    except (TypeError, ValueError):
        params = {}
    if not isinstance(params, dict):
        params = {}

    rule["enabled"] = bool(rule["enabled"])
    rule["tactic_label"] = _label(rule["tactic"])
    rule["parameter_items"] = [(key, _format_value(key, params[key])) for key in sorted(params)]

    threshold_key = next((k for k in _THRESHOLD_KEYS if k in params), None)
    rule["threshold"] = _format_value(threshold_key, params[threshold_key]) if threshold_key else None
    rule["threshold_key"] = threshold_key
    rule["window"] = _format_value(_WINDOW_KEY, params[_WINDOW_KEY]) if _WINDOW_KEY in params else None
    return rule


# --------------------------------------------------------------------------- #
# Filters
# --------------------------------------------------------------------------- #

@dataclass
class RuleFilters:
    q: str = ""
    status: str = ""          # "" | "enabled" | "disabled"
    severity: str = ""
    tactic: str = ""
    alerts: str = ""          # "" | "yes" | "no"
    sort: str = "id"
    notices: List[str] = field(default_factory=list)

    def as_args(self, **override: Any) -> Dict[str, Any]:
        values: Dict[str, Any] = {
            "q": self.q, "status": self.status, "severity": self.severity,
            "tactic": self.tactic, "alerts": self.alerts,
            "sort": self.sort if self.sort != "id" else "",
        }
        values.update(override)
        return {k: v for k, v in values.items() if v not in ("", None)}

    @property
    def active_count(self) -> int:
        return sum(bool(v) for v in (self.q, self.status, self.severity, self.tactic, self.alerts))


def parse_filters(args) -> RuleFilters:
    """Validate a query string. Invalid values are dropped and reported."""
    f = RuleFilters()

    def get(name: str) -> str:
        return (args.get(name) or "").strip()

    q = get("q")
    if len(q) > MAX_SEARCH:
        q = q[:MAX_SEARCH]
        f.notices.append(f"The search text was shortened to {MAX_SEARCH} characters.")
    f.q = q

    status = get("status").lower()
    if status in ("enabled", "disabled"):
        f.status = status
    elif status:
        f.notices.append("Ignored an unknown status filter.")

    severity = get("severity").lower()
    if severity in SEVERITIES:
        f.severity = severity
    elif severity:
        f.notices.append("Ignored an unknown severity filter.")

    tactic = get("tactic").lower()
    if tactic and re.fullmatch(r"[a-z_]{1,40}", tactic):
        f.tactic = tactic
    elif tactic:
        f.notices.append("Ignored an invalid tactic filter.")

    alerts = get("alerts").lower()
    if alerts in ("yes", "no"):
        f.alerts = alerts
    elif alerts:
        f.notices.append("Ignored an unknown alerts filter.")

    sort = get("sort").lower()
    if sort in SORT_CHOICES:
        f.sort = sort
    elif sort:
        f.notices.append("Ignored an unknown sort order.")
    return f


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where(f: RuleFilters) -> Tuple[str, List[Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if f.q:
        pattern = f"%{_escape_like(f.q)}%"
        columns = ("r.rule_id", "r.name", "r.description", "r.technique_id", "r.tactic")
        clauses.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in columns) + ")")
        params.extend([pattern] * len(columns))
    if f.status:
        clauses.append("r.enabled = ?")
        params.append(1 if f.status == "enabled" else 0)
    if f.severity:
        clauses.append("r.severity = ?")
        params.append(f.severity)
    if f.tactic:
        clauses.append("r.tactic = ?")
        params.append(f.tactic)
    if f.alerts:
        exists = "EXISTS (SELECT 1 FROM alerts a WHERE a.rule_id = r.rule_id)"
        clauses.append(exists if f.alerts == "yes" else f"NOT {exists}")
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


# --------------------------------------------------------------------------- #
# Queries
# --------------------------------------------------------------------------- #

_LIST_SQL = """
    SELECT r.rule_id, r.name, r.description, r.tactic, r.technique_id, r.severity,
           r.base_score, r.parameters, r.enabled, r.created_at, r.updated_at,
           (SELECT COUNT(*) FROM alerts a WHERE a.rule_id = r.rule_id) AS alert_count,
           (SELECT COUNT(*) FROM alerts a WHERE a.rule_id = r.rule_id AND a.status = 'new') AS new_alert_count,
           (SELECT MAX(a.last_event_time) FROM alerts a WHERE a.rule_id = r.rule_id) AS last_alert_time
      FROM detection_rules AS r
"""


def list_rules(db: sqlite3.Connection, f: RuleFilters) -> Dict[str, Any]:
    where, params = _where(f)
    rows = db.execute(f"{_LIST_SQL}{where} ORDER BY {SORT_CHOICES[f.sort]}", params).fetchall()
    return {
        "rules": [_decorate(r) for r in rows],
        "total": len(rows),
        "total_all": db.execute("SELECT COUNT(*) FROM detection_rules").fetchone()[0],
    }


def summary(db: sqlite3.Connection) -> Dict[str, int]:
    row = db.execute(
        "SELECT COUNT(*), COALESCE(SUM(enabled), 0) FROM detection_rules"
    ).fetchone()
    return {
        "rules": row[0],
        "enabled": row[1],
        "disabled": row[0] - row[1],
        "alerts": db.execute("SELECT COUNT(*) FROM alerts").fetchone()[0],
    }


def filter_options(db: sqlite3.Connection) -> Dict[str, List[Dict[str, str]]]:
    tactics = [r[0] for r in db.execute(
        "SELECT DISTINCT tactic FROM detection_rules WHERE tactic IS NOT NULL ORDER BY tactic")]
    return {"tactics": [{"value": t, "label": _label(t)} for t in tactics]}


def get_rule(db: sqlite3.Connection, rule_id: str) -> Optional[Dict[str, Any]]:
    """One rule with its alert statistics and its most recent alerts."""
    if not valid_rule_id(rule_id):
        return None
    row = db.execute(_LIST_SQL + " WHERE r.rule_id = ?", (rule_id,)).fetchone()
    if row is None:
        return None
    rule = _decorate(row)

    rule["by_severity"] = {s: 0 for s in SEVERITIES}
    for severity, count in db.execute(
        "SELECT severity, COUNT(*) FROM alerts WHERE rule_id = ? GROUP BY severity", (rule_id,)
    ):
        rule["by_severity"][severity] = count

    rule["by_status"] = {
        status: count for status, count in db.execute(
            "SELECT status, COUNT(*) FROM alerts WHERE rule_id = ? GROUP BY status ORDER BY status",
            (rule_id,))
    }

    rule["recent_alerts"] = [dict(r) for r in db.execute(
        """
        SELECT a.id, a.severity, a.risk_score, a.status, a.summary, a.event_count,
               a.src_ip, a.username, a.host, a.last_event_time,
               (SELECT ia.incident_id FROM incident_alerts ia WHERE ia.alert_id = a.id) AS incident_id
          FROM alerts a
         WHERE a.rule_id = ?
         ORDER BY a.last_event_time DESC, a.id DESC
         LIMIT ?
        """,
        (rule_id, _RECENT_ALERTS),
    )]
    for alert in rule["recent_alerts"]:
        alert["display_id"] = f"ALT-{alert['id']:05d}"
    rule["recent_limit"] = _RECENT_ALERTS
    return rule


# --------------------------------------------------------------------------- #
# Enable / disable
# --------------------------------------------------------------------------- #

def set_enabled(db: sqlite3.Connection, rule_id: str, enabled: Any) -> Tuple[bool, str]:
    """Set a rule on or off. Returns ``(changed, rule_name)``.

    ``enabled`` must be ``"1"``/``"0"`` (or a bool/int). Asking for the state the
    rule already has is not an error: it returns ``changed=False``.
    """
    if isinstance(enabled, bool):
        wanted = int(enabled)
    elif str(enabled).strip() in ("0", "1"):
        wanted = int(str(enabled).strip())
    else:
        raise RuleError("Choose whether the rule should be enabled or disabled.")
    if not valid_rule_id(rule_id):
        raise RuleNotFound(f"Rule {rule_id!r} does not exist.")

    if db.in_transaction:
        raise RuntimeError("a transaction is already open on this connection")
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute(
            "SELECT name, enabled FROM detection_rules WHERE rule_id = ?", (rule_id,)
        ).fetchone()
        if row is None:
            raise RuleNotFound(f"Rule {rule_id} does not exist.")
        changed = row["enabled"] != wanted
        if changed:
            db.execute("UPDATE detection_rules SET enabled = ? WHERE rule_id = ?", (wanted, rule_id))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return changed, row["name"]