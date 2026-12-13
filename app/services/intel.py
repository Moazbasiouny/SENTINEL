"""Threat intelligence watchlist: browse, inspect, add and (de)activate indicators.

Uses only the existing tables: ``threat_indicators`` (the watchlist),
``alerts.indicator_id`` (alerts raised from an indicator) and
``security_events`` (the stored events that contain an indicator's value).

How the detection engine uses indicators (``detection.py``, read-only here):
only rule SNT-1004 does. It loads ``threat_indicators WHERE is_active = 1`` and
skips an indicator whose ``expires_at`` is in the past. An event matches when,
by exact equality, an ``ip`` indicator equals the event's ``src_ip`` or
``dst_ip``, a ``domain`` indicator equals its ``domain``, or a ``user_agent``
indicator equals its ``user_agent``. Each match becomes one alert linked to the
indicator through ``alerts.indicator_id``. That is the whole relationship: this
module never changes it, it only reports it, using the same equality rules.

Status shown to the analyst (derived, not stored):
  disabled  ``is_active = 0``            the engine ignores it
  expired   active, ``expires_at`` past  the engine skips it
  active    otherwise                    the engine matches it

The schema has no severity column for indicators (alert severity comes from the
rule), so none is shown. There is no edit or delete: the design has neither, and
removing a row would orphan history. ``set_active`` is the safe off switch.
"""

from __future__ import annotations

import ipaddress
import re
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

__all__ = [
    "CONFIDENCES", "INDICATOR_TYPES", "STATUSES", "SORT_CHOICES",
    "DuplicateIndicator", "IndicatorError", "IndicatorFilters", "IndicatorNotFound",
    "add_indicator", "display_id", "filter_options", "get_indicator", "intel_rule",
    "list_indicators", "parse_filters", "set_active", "summary", "validate_new",
]

INDICATOR_TYPES = ("ip", "domain", "user_agent")
CONFIDENCES = ("high", "medium", "low")
STATUSES = ("active", "expired", "disabled")
TYPE_LABELS = {"ip": "IP address", "domain": "Domain", "user_agent": "User agent"}
INTEL_RULE_ID = "SNT-1004"          # the only rule that reads threat_indicators

MAX_SEARCH = 100
PER_PAGE = 20
RECENT_LIMIT = 10
MAX_DESCRIPTION = 1000
DEFAULT_SOURCE = "manual"

_STATE_SQL = {
    "disabled": "t.is_active = 0",
    "expired": "t.is_active = 1 AND t.expires_at IS NOT NULL AND t.expires_at < :now",
    "active": "t.is_active = 1 AND (t.expires_at IS NULL OR t.expires_at >= :now)",
}
SORT_CHOICES = {
    "newest": "t.id DESC",
    "value": "t.value COLLATE NOCASE ASC, t.id ASC",
    "confidence": ("CASE t.confidence WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END DESC, "
                   "t.id DESC"),
    "alerts": "alert_count DESC, t.id DESC",
    "expires": "t.expires_at IS NULL, t.expires_at ASC, t.id DESC",
}

_CATEGORY = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,63}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
                     r"(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_DISPLAY_ID = re.compile(r"^ti-?0*(\d{1,9})$")


class IndicatorError(ValueError):
    """Input that cannot be applied (the message is safe to show)."""

    def __init__(self, message: str, field: str = ""):
        super().__init__(message)
        self.field = field


class IndicatorNotFound(LookupError):
    """No indicator with that ID."""


class DuplicateIndicator(IndicatorError):
    """The (type, value) pair is already on the watchlist."""

    def __init__(self, existing_id: int):
        super().__init__("That indicator is already on the watchlist.", "value")
        self.existing_id = existing_id


def display_id(indicator_id: int) -> str:
    """Same format the Overview activity feed already uses (``TI-0001``)."""
    return f"TI-{indicator_id:04d}"


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _label(value: Optional[str]) -> str:
    return value.replace("_", " ").capitalize() if value else ""


# --------------------------------------------------------------------------- #
# Row decoration
# --------------------------------------------------------------------------- #

def _status(row: Dict[str, Any], now: str) -> str:
    if not row["is_active"]:
        return "disabled"
    if row["expires_at"] and row["expires_at"] < now:
        return "expired"
    return "active"


def _decorate(row: sqlite3.Row, now: str) -> Dict[str, Any]:
    item = dict(row)
    item["display_id"] = display_id(item["id"])
    item["status"] = _status(item, now)
    item["status_label"] = item["status"].capitalize()
    item["type_label"] = TYPE_LABELS.get(item["indicator_type"], item["indicator_type"])
    item["category_label"] = _label(item["threat_category"])
    return item


# --------------------------------------------------------------------------- #
# Filters
# --------------------------------------------------------------------------- #

@dataclass
class IndicatorFilters:
    q: str = ""
    type: str = ""
    confidence: str = ""
    status: str = ""
    category: str = ""
    source: str = ""
    alerts: str = ""          # "" | "yes" | "no"
    sort: str = "newest"
    page: int = 1
    notices: List[str] = field(default_factory=list)

    def as_args(self, **override: Any) -> Dict[str, Any]:
        values: Dict[str, Any] = {
            "q": self.q, "type": self.type, "confidence": self.confidence,
            "status": self.status, "category": self.category, "source": self.source,
            "alerts": self.alerts,
            "sort": self.sort if self.sort != "newest" else "",
            "page": self.page if self.page > 1 else "",
        }
        values.update(override)
        return {k: v for k, v in values.items() if v not in ("", None)}

    @property
    def active_count(self) -> int:
        return sum(bool(v) for v in (self.q, self.type, self.confidence, self.status,
                                     self.category, self.source, self.alerts))


def parse_filters(args) -> IndicatorFilters:
    """Validate a query string. Invalid values are dropped and reported."""
    f = IndicatorFilters()

    def get(name: str) -> str:
        return (args.get(name) or "").strip()

    q = get("q")
    if len(q) > MAX_SEARCH:
        q = q[:MAX_SEARCH]
        f.notices.append(f"The search text was shortened to {MAX_SEARCH} characters.")
    f.q = q

    for name, allowed, label in (("type", INDICATOR_TYPES, "type"),
                                 ("confidence", CONFIDENCES, "confidence"),
                                 ("status", STATUSES, "status")):
        value = get(name).lower()
        if value in allowed:
            setattr(f, name, value)
        elif value:
            f.notices.append(f"Ignored an unknown {label} filter.")

    category = get("category").lower()
    if category and _CATEGORY.match(category):
        f.category = category
    elif category:
        f.notices.append("Ignored an invalid category filter.")

    source = get("source")
    if 0 < len(source) <= 100 and not _CONTROL.search(source):
        f.source = source
    elif source:
        f.notices.append("Ignored an invalid source filter.")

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

    page = get("page")
    if page:
        if page.isascii() and page.isdigit() and 1 <= int(page) <= 100000:
            f.page = int(page)
        else:
            f.notices.append("Ignored an invalid page number.")
    return f


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where(f: IndicatorFilters, now: str) -> Tuple[str, Dict[str, Any]]:
    clauses: List[str] = []
    params: Dict[str, Any] = {"now": now}
    if f.q:
        params["like"] = f"%{_escape_like(f.q)}%"
        parts = [f"{c} LIKE :like ESCAPE '\\'" for c in
                 ("t.value", "t.threat_category", "t.description", "t.source")]
        match = _DISPLAY_ID.match(f.q.lower())
        if match:
            parts.append("t.id = :ti_id")
            params["ti_id"] = int(match.group(1))
        clauses.append("(" + " OR ".join(parts) + ")")
    if f.type:
        clauses.append("t.indicator_type = :type")
        params["type"] = f.type
    if f.confidence:
        clauses.append("t.confidence = :confidence")
        params["confidence"] = f.confidence
    if f.status:
        clauses.append("(" + _STATE_SQL[f.status] + ")")
    if f.category:
        clauses.append("t.threat_category = :category")
        params["category"] = f.category
    if f.source:
        clauses.append("t.source = :source")
        params["source"] = f.source
    if f.alerts:
        exists = "EXISTS (SELECT 1 FROM alerts a WHERE a.indicator_id = t.id)"
        clauses.append(exists if f.alerts == "yes" else f"NOT {exists}")
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


# --------------------------------------------------------------------------- #
# Queries
# --------------------------------------------------------------------------- #

# Events that contain the value, using the engine's exact-equality rules.
_EVENT_COUNT_SQL = """
    CASE t.indicator_type
      WHEN 'ip'     THEN (SELECT COUNT(*) FROM security_events e
                           WHERE e.src_ip = t.value OR e.dst_ip = t.value)
      WHEN 'domain' THEN (SELECT COUNT(*) FROM security_events e WHERE e.domain = t.value)
      ELSE               (SELECT COUNT(*) FROM security_events e WHERE e.user_agent = t.value)
    END
"""

_LIST_SQL = f"""
    SELECT t.*,
           (SELECT COUNT(*) FROM alerts a WHERE a.indicator_id = t.id) AS alert_count,
           (SELECT COUNT(*) FROM alerts a WHERE a.indicator_id = t.id AND a.status = 'new') AS new_alert_count,
           {_EVENT_COUNT_SQL} AS event_count
      FROM threat_indicators AS t
"""

_EVENT_MATCH = {
    "ip": "(e.src_ip = :value OR e.dst_ip = :value)",
    "domain": "e.domain = :value",
    "user_agent": "e.user_agent = :value",
}


def list_indicators(db: sqlite3.Connection, f: IndicatorFilters, now: Optional[str] = None) -> Dict[str, Any]:
    now = now or utc_now()
    where, params = _where(f, now)
    total = db.execute(f"SELECT COUNT(*) FROM threat_indicators AS t{where}", params).fetchone()[0]
    pages = max(1, -(-total // PER_PAGE))
    if f.page > pages:
        f.page = pages                    # out-of-range page: show the last real one
    rows = db.execute(
        f"{_LIST_SQL}{where} ORDER BY {SORT_CHOICES[f.sort]} LIMIT :limit OFFSET :offset",
        {**params, "limit": PER_PAGE, "offset": (f.page - 1) * PER_PAGE},
    ).fetchall()
    return {
        "indicators": [_decorate(r, now) for r in rows],
        "total": total,
        "total_all": db.execute("SELECT COUNT(*) FROM threat_indicators").fetchone()[0],
        "pages": pages,
        "per_page": PER_PAGE,
    }


def summary(db: sqlite3.Connection, now: Optional[str] = None) -> Dict[str, int]:
    now = now or utc_now()
    row = db.execute(
        """
        SELECT COUNT(*),
               COALESCE(SUM(is_active = 0), 0),
               COALESCE(SUM(is_active = 1 AND expires_at IS NOT NULL AND expires_at < ?), 0)
          FROM threat_indicators
        """, (now,)).fetchone()
    total, disabled, expired = row
    return {
        "total": total, "disabled": disabled, "expired": expired,
        "active": total - disabled - expired,
        "alerts": db.execute(
            "SELECT COUNT(*) FROM alerts WHERE indicator_id IS NOT NULL").fetchone()[0],
    }


def filter_options(db: sqlite3.Connection) -> Dict[str, List[Dict[str, str]]]:
    cats = [r[0] for r in db.execute("SELECT DISTINCT threat_category FROM threat_indicators ORDER BY 1")]
    sources = [r[0] for r in db.execute("SELECT DISTINCT source FROM threat_indicators ORDER BY 1")]
    return {
        "categories": [{"value": c, "label": _label(c)} for c in cats],
        "sources": [{"value": s, "label": s} for s in sources],
    }


def intel_rule(db: sqlite3.Connection) -> Optional[Dict[str, Any]]:
    """The one rule that reads the watchlist, with its real enabled state."""
    row = db.execute(
        "SELECT rule_id, name, enabled, severity, base_score FROM detection_rules WHERE rule_id = ?",
        (INTEL_RULE_ID,)).fetchone()
    if row is None:
        return None
    rule = dict(row)
    rule["enabled"] = bool(rule["enabled"])
    return rule


def get_indicator(db: sqlite3.Connection, indicator_id: int, now: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """One indicator with its alerts and the stored events that contain its value."""
    now = now or utc_now()
    row = db.execute(_LIST_SQL + " WHERE t.id = ?", (indicator_id,)).fetchone()
    if row is None:
        return None
    item = _decorate(row, now)

    item["by_severity"] = {s: 0 for s in ("critical", "high", "medium", "low")}
    for severity, count in db.execute(
            "SELECT severity, COUNT(*) FROM alerts WHERE indicator_id = ? GROUP BY severity", (indicator_id,)):
        item["by_severity"][severity] = count

    item["recent_alerts"] = [dict(r) for r in db.execute(
        """
        SELECT a.id, a.rule_id, a.severity, a.risk_score, a.status, a.summary, a.event_count,
               a.last_event_time,
               (SELECT ia.incident_id FROM incident_alerts ia WHERE ia.alert_id = a.id) AS incident_id
          FROM alerts a
         WHERE a.indicator_id = ?
         ORDER BY a.last_event_time DESC, a.id DESC
         LIMIT ?
        """, (indicator_id, RECENT_LIMIT))]
    for alert in item["recent_alerts"]:
        alert["display_id"] = f"ALT-{alert['id']:05d}"

    match = _EVENT_MATCH[item["indicator_type"]]
    item["recent_events"] = [dict(r) for r in db.execute(
        f"""
        SELECT e.id, e.event_time, e.log_source, e.event_type, e.outcome, e.src_ip, e.dst_ip,
               e.domain, e.user_agent,
               EXISTS (SELECT 1 FROM alert_events ae JOIN alerts a ON a.id = ae.alert_id
                        WHERE ae.event_id = e.id AND a.indicator_id = :id) AS alerted
          FROM security_events e
         WHERE {match}
         ORDER BY e.event_time DESC, e.id DESC
         LIMIT :limit
        """, {"value": item["value"], "id": indicator_id, "limit": RECENT_LIMIT})]
    item["recent_limit"] = RECENT_LIMIT
    return item


# --------------------------------------------------------------------------- #
# Add
# --------------------------------------------------------------------------- #

def _text(values: Dict[str, Any], name: str) -> str:
    return str(values.get(name) or "").strip()


def validate_new(values: Dict[str, Any], now: Optional[str] = None) -> Dict[str, Any]:
    """Normalise and validate a submitted indicator. Raises ``IndicatorError``."""
    now = now or utc_now()

    itype = _text(values, "indicator_type").lower()
    if itype not in INDICATOR_TYPES:
        raise IndicatorError("Choose an indicator type: IP address, domain or user agent.", "indicator_type")

    value = _text(values, "value")
    if not value:
        raise IndicatorError("Enter the indicator value.", "value")
    if _CONTROL.search(value):
        raise IndicatorError("The value contains control characters.", "value")
    if itype == "ip":
        try:
            value = str(ipaddress.ip_address(value))
        except ValueError:
            raise IndicatorError("That is not a valid IPv4 or IPv6 address.", "value") from None
    elif itype == "domain":
        value = value.lower()
        if not _DOMAIN.match(value):
            raise IndicatorError(
                "Enter a domain such as bad.example.test: letters, digits, hyphens, dots; "
                "no scheme, path, port or trailing dot.", "value")
    else:
        value = value.lower()
        if not 3 <= len(value) <= 512:
            raise IndicatorError("A user agent must be 3 to 512 characters.", "value")

    category = _text(values, "threat_category").lower() or "unknown"
    if not _CATEGORY.match(category):
        raise IndicatorError(
            "Category: up to 64 letters, digits, '_', '-' or '.', starting with a letter or digit.",
            "threat_category")

    confidence = _text(values, "confidence").lower()
    if confidence not in CONFIDENCES:
        raise IndicatorError("Choose a confidence: high, medium or low.", "confidence")

    source = _text(values, "source") or DEFAULT_SOURCE
    if len(source) > 100 or _CONTROL.search(source):
        raise IndicatorError("Source must be 1 to 100 characters without control characters.", "source")

    description = _text(values, "description")
    if len(description) > MAX_DESCRIPTION:
        raise IndicatorError(f"Description is limited to {MAX_DESCRIPTION} characters.", "description")
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", description):
        raise IndicatorError("The description contains control characters.", "description")

    expires_at: Optional[str] = None
    expires = _text(values, "expires")
    if expires:
        try:
            day = datetime.strptime(expires, "%Y-%m-%d")
            if len(expires) != 10 or not 2000 <= day.year <= 2100:
                raise ValueError
        except ValueError:
            raise IndicatorError("Enter the expiry as a date (YYYY-MM-DD).", "expires") from None
        expires_at = day.strftime("%Y-%m-%dT23:59:59Z")        # end of that day, UTC
        if expires_at <= now:
            raise IndicatorError("The expiry date must be today or later.", "expires")

    return {
        "indicator_type": itype, "value": value, "threat_category": category,
        "confidence": confidence, "source": source, "description": description,
        "expires_at": expires_at,
    }


def add_indicator(db: sqlite3.Connection, values: Dict[str, Any], now: Optional[str] = None) -> int:
    """Validate and insert one indicator; return its id.

    Duplicates (same type and normalised value) raise ``DuplicateIndicator``
    carrying the existing id. The unique index is the final authority, so a
    concurrent insert is reported the same way instead of failing.
    """
    clean = validate_new(values, now)
    if db.in_transaction:
        raise RuntimeError("a transaction is already open on this connection")
    db.execute("BEGIN IMMEDIATE")
    try:
        existing = db.execute(
            "SELECT id FROM threat_indicators WHERE indicator_type = ? AND value = ?",
            (clean["indicator_type"], clean["value"])).fetchone()
        if existing:
            raise DuplicateIndicator(existing["id"])
        try:
            cursor = db.execute(
                """
                INSERT INTO threat_indicators
                    (indicator_type, value, threat_category, confidence, description, source, expires_at)
                VALUES (:indicator_type, :value, :threat_category, :confidence, :description,
                        :source, :expires_at)
                """, clean)
        except sqlite3.IntegrityError:
            row = db.execute(
                "SELECT id FROM threat_indicators WHERE indicator_type = ? AND value = ?",
                (clean["indicator_type"], clean["value"])).fetchone()
            if row:
                raise DuplicateIndicator(row["id"]) from None
            raise
        new_id = cursor.lastrowid
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return new_id


# --------------------------------------------------------------------------- #
# Activate / deactivate
# --------------------------------------------------------------------------- #

def set_active(db: sqlite3.Connection, indicator_id: int, active: Any) -> Tuple[bool, str]:
    """Switch an indicator on or off. Returns ``(changed, value)``.

    Only ``is_active`` changes; the engine ignores inactive rows on its next run
    and existing alerts are kept. Setting the state it already has is not an error.
    """
    if isinstance(active, bool):
        wanted = int(active)
    elif str(active).strip() in ("0", "1"):
        wanted = int(str(active).strip())
    else:
        raise IndicatorError("Choose whether the indicator should be active or disabled.")

    if db.in_transaction:
        raise RuntimeError("a transaction is already open on this connection")
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute("SELECT value, is_active FROM threat_indicators WHERE id = ?",
                         (indicator_id,)).fetchone()
        if row is None:
            raise IndicatorNotFound(f"Indicator {indicator_id} does not exist.")
        changed = row["is_active"] != wanted
        if changed:
            db.execute("UPDATE threat_indicators SET is_active = ? WHERE id = ?", (wanted, indicator_id))
        db.commit()
    except BaseException:
        db.rollback()
        raise
    return changed, row["value"]