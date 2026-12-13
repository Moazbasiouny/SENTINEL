"""Incident management: create from alerts, work them, record what happened.

Uses only the tables that already exist in ``schema.sql``:

* ``incidents``       title, summary, severity, status, assigned_to, resolution
* ``incident_alerts`` which alerts belong to which incident (an alert can be in
                      at most one incident: unique index on alert_id)
* ``incident_notes``  append-only notes. Status changes and assignments are
                      stored here as typed notes, which is the incident's
                      activity history.

Workflow shown to the analyst and the stored value it maps to:

    Open         -> status 'new'
    In progress  -> status 'investigating'
    Resolved     -> status 'closed' (the schema requires a resolution and a
                    closed_at time, and clears both again on reopen)

A legacy 'contained' value is displayed as "Contained" if it exists, but this
module never writes it.

Rules worth knowing:

* There is no user table and no login. ``assigned_to`` and note authors are
  names typed by the analyst; nothing is invented.
* Linking an alert to an incident acknowledges the alert (new -> triaged), as
  the schema comment for ``incident_alerts`` describes. Resolving an incident
  never changes its alerts.
* Every write runs in one ``BEGIN IMMEDIATE`` transaction: the change and its
  history note are saved together or not at all.

Read functions take any ``sqlite3.Connection``; nothing here needs Flask.
"""

from __future__ import annotations

import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, Iterator, List, Optional, Tuple

from app.services.dashboard import incident_display_id

__all__ = [
    "DEFAULT_PER_PAGE",
    "AlertNotFound",
    "DuplicateIncidentError",
    "IncidentError",
    "IncidentFilters",
    "IncidentNotFound",
    "PER_PAGE_CHOICES",
    "RESOLUTIONS",
    "SEVERITIES",
    "SORT_CHOICES",
    "STATUS_CHOICES",
    "add_note",
    "alert_defaults",
    "assign_incident",
    "change_status",
    "count_open",
    "create_incident",
    "filter_options",
    "get_incident",
    "link_alert",
    "linkable_alerts",
    "list_incidents",
    "parse_filters",
]

# --------------------------------------------------------------------------- #
# Vocabulary
# --------------------------------------------------------------------------- #

#: (url/form key, stored status, label). The order is the workflow order.
STATUS_CHOICES = (
    ("open", "new", "Open"),
    ("in_progress", "investigating", "In progress"),
    ("resolved", "closed", "Resolved"),
)
_KEY_TO_DB = {key: db for key, db, _ in STATUS_CHOICES}
_DB_TO_KEY = {db: key for key, db, _ in STATUS_CHOICES}
_DB_TO_LABEL = {db: label for _, db, label in STATUS_CHOICES}
_DB_TO_LABEL["contained"] = "Contained"          # exists in the schema; read-only here
_DB_TO_KEY["contained"] = "contained"
_FILTER_STATUS_KEYS = tuple(key for key, _, _ in STATUS_CHOICES) + ("contained",)

SEVERITIES = ("critical", "high", "medium", "low")
RESOLUTIONS = {
    "true_positive": "True positive",
    "false_positive": "False positive",
    "benign_activity": "Benign activity",
    "duplicate": "Duplicate",
}
SORT_CHOICES = {
    "updated": "i.updated_at DESC, i.id DESC",
    "created": "i.created_at DESC, i.id DESC",
    "severity": f"{{rank}} DESC, i.updated_at DESC, i.id DESC",
}
PER_PAGE_CHOICES = (10, 25, 50)
DEFAULT_PER_PAGE = 25
UNASSIGNED = "__unassigned__"

MAX_TITLE = 200
MAX_SUMMARY = 4000
MAX_NAME = 100
MAX_NOTE = 4000
MAX_COMMENT = 3000
MAX_SEARCH = 100
MAX_PAGE = 10_000_000
_EVENT_LIMIT = 50
_OPTION_LIMIT = 200

_SEVERITY_RANK = (
    "CASE {col} WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END"
)
_INCIDENT_SEVERITY_RANK = _SEVERITY_RANK.format(col="i.severity")
_ALERT_SEVERITY_RANK = _SEVERITY_RANK.format(col="a.severity")
_ID_SEARCH = re.compile(r"^(?:inc-?(?:\d{4}-?)?)?0*(\d{1,12})$", re.IGNORECASE)


def status_label(db_status: str) -> str:
    return _DB_TO_LABEL.get(db_status, db_status.replace("_", " ").capitalize())


def alert_display_id(alert_id: int) -> str:
    return f"ALT-{alert_id:05d}"


# --------------------------------------------------------------------------- #
# Errors
# --------------------------------------------------------------------------- #

class IncidentError(ValueError):
    """Input the analyst can fix. ``field`` names the form field, if any."""

    def __init__(self, message: str, field: Optional[str] = None) -> None:
        super().__init__(message)
        self.field = field


class IncidentNotFound(LookupError):
    """No incident (or alert) with that ID."""


class AlertNotFound(IncidentNotFound):
    """The alert chosen for a new incident or a link does not exist."""


class DuplicateIncidentError(IncidentError):
    """The alert already belongs to an incident."""

    def __init__(self, incident_id: int, alert_id: int) -> None:
        super().__init__(
            f"{alert_display_id(alert_id)} is already part of an incident.", "alert_id"
        )
        self.incident_id = incident_id


# --------------------------------------------------------------------------- #
# Transactions and validation
# --------------------------------------------------------------------------- #

@contextmanager
def _write(db: sqlite3.Connection) -> Iterator[None]:
    """One write transaction: commit on success, roll back on any error."""
    if db.in_transaction:
        raise RuntimeError("a transaction is already open on this connection")
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.commit()
    except BaseException:
        db.rollback()
        raise


def _text(value: Any, name: str, label: str, maximum: int, required: bool = True) -> str:
    text = (value or "").strip() if isinstance(value, str) or value is None else str(value).strip()
    if "\x00" in text:
        raise IncidentError(f"{label} contains an invalid character.", name)
    if required and not text:
        raise IncidentError(f"{label} is required.", name)
    if len(text) > maximum:
        raise IncidentError(f"{label} must be at most {maximum} characters (it has {len(text)}).", name)
    return text


def _analyst(value: Any) -> str:
    return _text(value, "analyst", "Your name", MAX_NAME)


def _insert_note(db: sqlite3.Connection, incident_id: int, author: str, note_type: str, body: str) -> None:
    db.execute(
        "INSERT INTO incident_notes (incident_id, author, note_type, body) VALUES (?, ?, ?, ?)",
        (incident_id, author, note_type, body[:MAX_NOTE]),
    )


def _incident_row(db: sqlite3.Connection, incident_id: int) -> sqlite3.Row:
    row = db.execute("SELECT * FROM incidents WHERE id = ?", (incident_id,)).fetchone()
    if row is None:
        raise IncidentNotFound(f"Incident {incident_id} does not exist.")
    return row


def _acknowledge(db: sqlite3.Connection, alert_id: int) -> None:
    """new -> triaged (with acknowledged_at). Alerts already worked on are untouched."""
    db.execute(
        "UPDATE alerts SET status = 'triaged', "
        "acknowledged_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') "
        "WHERE id = ? AND status = 'new'",
        (alert_id,),
    )


def _existing_link(db: sqlite3.Connection, alert_id: int) -> Optional[int]:
    row = db.execute(
        "SELECT incident_id FROM incident_alerts WHERE alert_id = ?", (alert_id,)
    ).fetchone()
    return row[0] if row else None


# --------------------------------------------------------------------------- #
# Create / link
# --------------------------------------------------------------------------- #

def alert_defaults(db: sqlite3.Connection, alert_id: int) -> Optional[Dict[str, Any]]:
    """Alert data used to pre-fill the new-incident form (None if no such alert)."""
    row = db.execute(
        """
        SELECT a.id, a.severity, a.summary, a.src_ip, a.username, a.host,
               a.risk_score, a.status, a.event_count, a.last_event_time,
               r.name AS rule_name
          FROM alerts a LEFT JOIN detection_rules r ON r.rule_id = a.rule_id
         WHERE a.id = ?
        """,
        (alert_id,),
    ).fetchone()
    if row is None:
        return None
    alert = dict(row)
    subject = alert["src_ip"] or alert["username"] or alert["host"]
    name = alert["rule_name"] or "Alert"
    alert["display_id"] = alert_display_id(alert["id"])
    alert["suggested_title"] = f"{name} — {subject}"[:MAX_TITLE] if subject else name[:MAX_TITLE]
    alert["incident_id"] = _existing_link(db, alert_id)
    return alert


def linkable_alerts(db: sqlite3.Connection) -> List[Dict[str, Any]]:
    """Alerts that are not in any incident yet, most severe and newest first."""
    rows = db.execute(
        f"""
        SELECT a.id, a.severity, a.summary, a.src_ip, a.username, a.host,
               a.last_event_time, r.name AS rule_name
          FROM alerts a LEFT JOIN detection_rules r ON r.rule_id = a.rule_id
         WHERE NOT EXISTS (SELECT 1 FROM incident_alerts ia WHERE ia.alert_id = a.id)
         ORDER BY {_ALERT_SEVERITY_RANK} DESC, a.last_event_time DESC, a.id DESC
         LIMIT ?
        """,
        (_OPTION_LIMIT,),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["display_id"] = alert_display_id(item["id"])
        result.append(item)
    return result


def create_incident(
    db: sqlite3.Connection,
    *,
    alert_id: Any,
    title: Any,
    summary: Any,
    severity: Any,
    assigned_to: Any,
    analyst: Any,
) -> int:
    """Create an incident from one alert and return its ID.

    Raises ``IncidentError`` for bad input, ``DuplicateIncidentError`` if the
    alert is already in an incident and ``IncidentNotFound`` for an unknown alert.
    """
    try:
        alert_number = int(str(alert_id).strip())
        if alert_number < 1 or len(str(alert_id).strip()) > 18:
            raise ValueError
    except ValueError:
        raise IncidentError("Choose the alert this incident is created from.", "alert_id") from None

    title = _text(title, "title", "Title", MAX_TITLE)
    summary = _text(summary, "summary", "Summary", MAX_SUMMARY, required=False)
    severity = (severity or "").strip().lower() if isinstance(severity, str) else ""
    if severity not in SEVERITIES:
        raise IncidentError("Choose a severity: critical, high, medium or low.", "severity")
    assignee = _text(assigned_to, "assigned_to", "Assignee", MAX_NAME, required=False) or None
    author = _analyst(analyst)

    try:
        with _write(db):
            alert = db.execute(
                "SELECT a.id, r.name AS rule_name FROM alerts a "
                "LEFT JOIN detection_rules r ON r.rule_id = a.rule_id WHERE a.id = ?",
                (alert_number,),
            ).fetchone()
            if alert is None:
                raise AlertNotFound(f"Alert {alert_display_id(alert_number)} does not exist.")
            existing = _existing_link(db, alert_number)
            if existing is not None:
                raise DuplicateIncidentError(existing, alert_number)

            incident_id = db.execute(
                "INSERT INTO incidents (title, summary, severity, status, assigned_to) "
                "VALUES (?, ?, ?, 'new', ?)",
                (title, summary, severity, assignee),
            ).lastrowid
            db.execute(
                "INSERT INTO incident_alerts (incident_id, alert_id, linked_by) VALUES (?, ?, ?)",
                (incident_id, alert_number, author),
            )
            _insert_note(
                db, incident_id, author, "system",
                f"Incident created from {alert_display_id(alert_number)}"
                + (f" ({alert['rule_name']})" if alert["rule_name"] else "") + ".",
            )
            if assignee:
                _insert_note(db, incident_id, author, "assignment", f"Assigned to {assignee}.")
            _acknowledge(db, alert_number)
    except sqlite3.IntegrityError:
        # Two analysts creating from the same alert at once: the unique index wins.
        existing = _existing_link(db, alert_number)
        if existing is not None:
            raise DuplicateIncidentError(existing, alert_number) from None
        raise
    return incident_id


def link_alert(db: sqlite3.Connection, incident_id: int, alert_id: Any, analyst: Any) -> None:
    """Add another alert to an existing (not resolved) incident."""
    author = _analyst(analyst)
    try:
        alert_number = int(str(alert_id).strip())
        if alert_number < 1 or len(str(alert_id).strip()) > 18:
            raise ValueError
    except ValueError:
        raise IncidentError("Choose an alert to link.", "alert_id") from None

    try:
        with _write(db):
            incident = _incident_row(db, incident_id)
            if incident["status"] == "closed":
                raise IncidentError("This incident is resolved. Reopen it before linking more alerts.", "alert_id")
            if db.execute("SELECT 1 FROM alerts WHERE id = ?", (alert_number,)).fetchone() is None:
                raise AlertNotFound(f"Alert {alert_display_id(alert_number)} does not exist.")
            existing = _existing_link(db, alert_number)
            if existing is not None:
                raise DuplicateIncidentError(existing, alert_number)
            db.execute(
                "INSERT INTO incident_alerts (incident_id, alert_id, linked_by) VALUES (?, ?, ?)",
                (incident_id, alert_number, author),
            )
            _insert_note(db, incident_id, author, "system",
                         f"Linked {alert_display_id(alert_number)} to the incident.")
            db.execute("UPDATE incidents SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
                       (incident_id,))
            _acknowledge(db, alert_number)
    except sqlite3.IntegrityError:
        existing = _existing_link(db, alert_number)
        if existing is not None:
            raise DuplicateIncidentError(existing, alert_number) from None
        raise


# --------------------------------------------------------------------------- #
# Workflow
# --------------------------------------------------------------------------- #

def change_status(
    db: sqlite3.Connection,
    incident_id: int,
    new_status: Any,
    analyst: Any,
    resolution: Any = "",
    comment: Any = "",
) -> None:
    """Move an incident to Open, In progress or Resolved and record it."""
    author = _analyst(analyst)
    key = (new_status or "").strip().lower() if isinstance(new_status, str) else ""
    if key not in _KEY_TO_DB:
        raise IncidentError("Choose a status: Open, In progress or Resolved.", "status")
    comment = _text(comment, "comment", "Comment", MAX_COMMENT, required=False)
    resolution = (resolution or "").strip().lower() if isinstance(resolution, str) else ""
    if key == "resolved" and resolution not in RESOLUTIONS:
        raise IncidentError("Choose how the incident was resolved.", "resolution")

    new_db = _KEY_TO_DB[key]
    with _write(db):
        incident = _incident_row(db, incident_id)
        old_db = incident["status"]
        if old_db == new_db:
            raise IncidentError(f"The incident is already {status_label(old_db)}.", "status")

        if new_db == "closed":
            db.execute(
                "UPDATE incidents SET status = 'closed', resolution = ?, "
                "closed_at = max(created_at, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')) WHERE id = ?",
                (resolution, incident_id),
            )
        else:
            db.execute(
                "UPDATE incidents SET status = ?, resolution = NULL, closed_at = NULL WHERE id = ?",
                (new_db, incident_id),
            )

        body = f"Status changed from {status_label(old_db)} to {status_label(new_db)}."
        if new_db == "closed":
            body += f" Resolution: {RESOLUTIONS[resolution]}."
        if comment:
            body += f"\n{comment}"
        _insert_note(db, incident_id, author, "status_change", body)


def assign_incident(db: sqlite3.Connection, incident_id: int, assignee: Any, analyst: Any) -> None:
    """Assign (or, with an empty name, unassign) an incident and record it."""
    author = _analyst(analyst)
    new_owner = _text(assignee, "assigned_to", "Assignee", MAX_NAME, required=False) or None

    with _write(db):
        incident = _incident_row(db, incident_id)
        old_owner = incident["assigned_to"]
        if old_owner == new_owner:
            raise IncidentError(
                "The incident is already assigned to that person." if new_owner
                else "The incident is already unassigned.",
                "assigned_to",
            )
        db.execute("UPDATE incidents SET assigned_to = ? WHERE id = ?", (new_owner, incident_id))
        if new_owner:
            body = f"Assigned to {new_owner}." if not old_owner else f"Reassigned from {old_owner} to {new_owner}."
        else:
            body = f"Unassigned (was {old_owner})."
        _insert_note(db, incident_id, author, "assignment", body)


def add_note(db: sqlite3.Connection, incident_id: int, analyst: Any, body: Any) -> None:
    """Add an investigation note. Notes cannot be edited afterwards."""
    author = _analyst(analyst)
    text = _text(body, "body", "Note", MAX_NOTE)
    with _write(db):
        _incident_row(db, incident_id)
        _insert_note(db, incident_id, author, "comment", text)
        db.execute("UPDATE incidents SET updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now') WHERE id = ?",
                   (incident_id,))


# --------------------------------------------------------------------------- #
# List: filters and queries
# --------------------------------------------------------------------------- #

@dataclass
class IncidentFilters:
    q: str = ""
    status: str = ""
    severity: str = ""
    assignee: str = ""
    sort: str = "updated"
    per_page: int = DEFAULT_PER_PAGE
    page: int = 1
    notices: List[str] = field(default_factory=list)

    def as_args(self, **override: Any) -> Dict[str, Any]:
        values: Dict[str, Any] = {
            "q": self.q, "status": self.status, "severity": self.severity,
            "assignee": self.assignee,
            "sort": self.sort if self.sort != "updated" else "",
            "per_page": self.per_page if self.per_page != DEFAULT_PER_PAGE else "",
            "page": self.page if self.page > 1 else "",
        }
        values.update(override)
        return {k: v for k, v in values.items() if v not in ("", None)}

    @property
    def active_count(self) -> int:
        return sum(bool(v) for v in (self.q, self.status, self.severity, self.assignee))


def parse_filters(args) -> IncidentFilters:
    f = IncidentFilters()

    def get(name: str) -> str:
        return (args.get(name) or "").strip()

    q = get("q")
    if len(q) > MAX_SEARCH:
        q = q[:MAX_SEARCH]
        f.notices.append(f"The search text was shortened to {MAX_SEARCH} characters.")
    f.q = q

    status = get("status").lower()
    if status in _FILTER_STATUS_KEYS:
        f.status = status
    elif status:
        f.notices.append("Ignored an unknown status filter.")

    severity = get("severity").lower()
    if severity in SEVERITIES:
        f.severity = severity
    elif severity:
        f.notices.append("Ignored an unknown severity filter.")

    assignee = get("assignee")
    if assignee == UNASSIGNED or 0 < len(assignee) <= MAX_NAME:
        f.assignee = assignee
    elif assignee:
        f.notices.append("Ignored an assignee filter that is too long.")

    sort = get("sort").lower()
    if sort in SORT_CHOICES:
        f.sort = sort
    elif sort:
        f.notices.append("Ignored an unknown sort order.")

    per_page = get("per_page")
    if per_page.isascii() and per_page.isdigit() and int(per_page) in PER_PAGE_CHOICES:
        f.per_page = int(per_page)
    elif per_page:
        f.notices.append("Ignored an unsupported page size.")

    page = get("page")
    if page.isascii() and page.isdigit() and len(page) <= 8:
        f.page = min(max(int(page), 1), MAX_PAGE)
    elif page:
        f.notices.append("Ignored an invalid page number.")
    return f


def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where(f: IncidentFilters) -> Tuple[str, List[Any]]:
    clauses: List[str] = []
    params: List[Any] = []

    if f.q:
        pattern = f"%{_escape_like(f.q)}%"
        parts = [
            "i.title LIKE ? ESCAPE '\\'",
            "i.summary LIKE ? ESCAPE '\\'",
            "i.assigned_to LIKE ? ESCAPE '\\'",
            "EXISTS (SELECT 1 FROM incident_alerts ia JOIN alerts a ON a.id = ia.alert_id "
            "WHERE ia.incident_id = i.id AND (a.src_ip LIKE ? ESCAPE '\\' "
            "OR a.host LIKE ? ESCAPE '\\' OR a.username LIKE ? ESCAPE '\\'))",
        ]
        params.extend([pattern] * 6)
        match = _ID_SEARCH.match(f.q)
        if match:
            parts.append("i.id = ?")
            params.append(int(match.group(1)))
        clauses.append("(" + " OR ".join(parts) + ")")
    if f.status:
        if f.status == "contained":
            clauses.append("i.status = 'contained'")
        else:
            clauses.append("i.status = ?")
            params.append(_KEY_TO_DB[f.status])
    if f.severity:
        clauses.append("i.severity = ?")
        params.append(f.severity)
    if f.assignee == UNASSIGNED:
        clauses.append("i.assigned_to IS NULL")
    elif f.assignee:
        clauses.append("i.assigned_to = ?")
        params.append(f.assignee)
    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


_LIST_SQL = """
    SELECT i.id, i.title, i.severity, i.status, i.assigned_to, i.resolution,
           i.created_at, i.updated_at,
           (SELECT COUNT(*) FROM incident_alerts ia WHERE ia.incident_id = i.id) AS alert_count,
           (SELECT MAX(a.risk_score) FROM incident_alerts ia
              JOIN alerts a ON a.id = ia.alert_id WHERE ia.incident_id = i.id) AS risk
      FROM incidents AS i
"""


def _decorate(row: sqlite3.Row) -> Dict[str, Any]:
    item = dict(row)
    item["display_id"] = incident_display_id(item["id"], item["created_at"])
    item["status_key"] = _DB_TO_KEY.get(item["status"], item["status"])
    item["status_label"] = status_label(item["status"])
    return item


def list_incidents(db: sqlite3.Connection, f: IncidentFilters) -> Dict[str, Any]:
    where, params = _where(f)
    total_all = db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    total = db.execute("SELECT COUNT(*) FROM incidents AS i" + where, params).fetchone()[0]

    pages = max(1, -(-total // f.per_page))
    f.page = min(f.page, pages)
    offset = (f.page - 1) * f.per_page

    order = SORT_CHOICES[f.sort].format(rank=_INCIDENT_SEVERITY_RANK)
    rows = db.execute(
        f"{_LIST_SQL}{where} ORDER BY {order} LIMIT ? OFFSET ?",
        [*params, f.per_page, offset],
    ).fetchall()
    return {
        "rows": [_decorate(r) for r in rows],
        "total": total,
        "total_all": total_all,
        "pages": pages,
        "first": offset + 1 if rows else 0,
        "last": offset + len(rows),
    }


def filter_options(db: sqlite3.Connection) -> Dict[str, List[str]]:
    assignees = [r[0] for r in db.execute(
        "SELECT DISTINCT assigned_to FROM incidents WHERE assigned_to IS NOT NULL "
        "ORDER BY assigned_to LIMIT ?", (_OPTION_LIMIT,))]
    return {"assignees": assignees}


def count_open(db: sqlite3.Connection) -> int:
    return db.execute("SELECT COUNT(*) FROM incidents WHERE status <> 'closed'").fetchone()[0]


# --------------------------------------------------------------------------- #
# Detail
# --------------------------------------------------------------------------- #

def get_incident(db: sqlite3.Connection, incident_id: int) -> Optional[Dict[str, Any]]:
    """The incident with its alerts, related events and notes, or None."""
    row = db.execute(
        _LIST_SQL + " WHERE i.id = ?", (incident_id,)
    ).fetchone()
    if row is None:
        return None
    incident = _decorate(row)
    full = db.execute(
        "SELECT summary, closed_at FROM incidents WHERE id = ?", (incident_id,)
    ).fetchone()
    incident["summary"] = full["summary"]
    incident["closed_at"] = full["closed_at"]
    incident["resolution_label"] = RESOLUTIONS.get(incident["resolution"])
    incident["is_resolved"] = incident["status"] == "closed"

    incident["alerts"] = [dict(r) | {"display_id": alert_display_id(r["id"])} for r in db.execute(
        f"""
        SELECT a.id, a.rule_id, a.severity, a.risk_score, a.status, a.summary,
               a.src_ip, a.username, a.host, a.event_count, a.first_event_time,
               a.last_event_time, ia.linked_at, ia.linked_by, r.name AS rule_name
          FROM incident_alerts ia
          JOIN alerts a ON a.id = ia.alert_id
          LEFT JOIN detection_rules r ON r.rule_id = a.rule_id
         WHERE ia.incident_id = ?
         ORDER BY {_ALERT_SEVERITY_RANK} DESC, a.last_event_time DESC, a.id
        """,
        (incident_id,),
    )]

    incident["event_total"] = db.execute(
        "SELECT COUNT(DISTINCT ae.event_id) FROM incident_alerts ia "
        "JOIN alert_events ae ON ae.alert_id = ia.alert_id WHERE ia.incident_id = ?",
        (incident_id,),
    ).fetchone()[0]
    incident["events"] = [dict(r) for r in db.execute(
        """
        SELECT DISTINCT e.id, e.event_time, e.event_type, e.log_source, e.outcome,
               e.src_ip, e.dst_ip, e.host, e.username
          FROM incident_alerts ia
          JOIN alert_events ae ON ae.alert_id = ia.alert_id
          JOIN security_events e ON e.id = ae.event_id
         WHERE ia.incident_id = ?
         ORDER BY e.event_time DESC, e.id DESC
         LIMIT ?
        """,
        (incident_id, _EVENT_LIMIT),
    )]
    incident["events_shown_limit"] = _EVENT_LIMIT

    incident["notes"] = [dict(r) for r in db.execute(
        "SELECT id, author, note_type, body, created_at FROM incident_notes "
        "WHERE incident_id = ? ORDER BY created_at DESC, id DESC",
        (incident_id,),
    )]
    return incident