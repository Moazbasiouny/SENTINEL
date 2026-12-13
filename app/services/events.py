"""Read access to stored security events for the Events page.

Everything here is read-only SQL against the existing ``security_events``
table (plus ``ingestion_batches`` and the ``alert_events`` / ``alerts`` link).
The route stays thin: it parses the query string with ``parse_filters``, asks
this module for a page of rows, and renders them.

The events table has no severity column. Severity belongs to alerts, so the
list shows the highest severity among the alerts an event triggered (if any).

All user input is bound as SQL parameters. Invalid filter values are never
passed to SQL: they are dropped and reported in ``EventFilters.notices``.
"""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional, Tuple

from app.services.reports import csv_safe     # the one formula-injection guard for every CSV

__all__ = [
    "DEFAULT_PER_PAGE",
    "EXPORT_COLUMNS",
    "EXPORT_FILENAME",
    "EXPORT_ROW_LIMIT",
    "EventFilters",
    "ExportTooLarge",
    "OUTCOMES",
    "PER_PAGE_CHOICES",
    "SORT_CHOICES",
    "export_events",
    "filter_options",
    "get_event",
    "list_events",
    "parse_filters",
]

OUTCOMES = ("success", "failure", "blocked", "unknown")   # schema CHECK values
PER_PAGE_CHOICES = (25, 50, 100)
DEFAULT_PER_PAGE = 50
SORT_CHOICES = {"newest": "DESC", "oldest": "ASC"}
MAX_SEARCH_LENGTH = 100
MAX_TEXT_LENGTH = 64                  # log_source / event_type column limit
MAX_PAGE = 10_000_000
_OPTION_LIMIT = 200

_SEVERITY_RANK_SQL = (
    "CASE a.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 "
    "WHEN 'medium' THEN 2 ELSE 1 END"
)
_SEARCH_COLUMNS = (
    "e.username", "e.host", "e.src_ip", "e.dst_ip", "e.domain",
    "e.event_type", "e.log_source",
)


@dataclass
class EventFilters:
    """Validated filters. Only valid values are ever stored here."""

    q: str = ""
    outcome: str = ""
    log_source: str = ""
    event_type: str = ""
    batch_id: Optional[int] = None
    date_from: str = ""
    date_to: str = ""
    alerted: str = ""                 # "" | "yes" | "no"
    sort: str = "newest"
    per_page: int = DEFAULT_PER_PAGE
    page: int = 1
    notices: List[str] = field(default_factory=list)

    def as_args(self, **override: Any) -> Dict[str, Any]:
        """Query-string arguments for links. Default values are left out."""
        values: Dict[str, Any] = {
            "q": self.q, "outcome": self.outcome, "log_source": self.log_source,
            "event_type": self.event_type, "batch": self.batch_id,
            "date_from": self.date_from, "date_to": self.date_to,
            "alerted": self.alerted,
            "sort": self.sort if self.sort != "newest" else "",
            "per_page": self.per_page if self.per_page != DEFAULT_PER_PAGE else "",
            "page": self.page if self.page > 1 else "",
        }
        values.update(override)
        return {key: value for key, value in values.items() if value not in ("", None)}

    @property
    def active_count(self) -> int:
        """Number of filters narrowing the list (sorting/paging excluded)."""
        return sum(bool(v) for v in (
            self.q, self.outcome, self.log_source, self.event_type,
            self.batch_id, self.date_from, self.date_to, self.alerted,
        ))


# --------------------------------------------------------------------------- #
# Query-string parsing
# --------------------------------------------------------------------------- #

def _valid_date(value: str) -> bool:
    try:
        datetime.strptime(value, "%Y-%m-%d")
    except ValueError:
        return False
    return len(value) == 10


def parse_filters(args) -> EventFilters:
    """Build ``EventFilters`` from a query string (``request.args``)."""
    f = EventFilters()

    def get(name: str) -> str:
        return (args.get(name) or "").strip()

    q = get("q")
    if len(q) > MAX_SEARCH_LENGTH:
        q = q[:MAX_SEARCH_LENGTH]
        f.notices.append(f"The search text was shortened to {MAX_SEARCH_LENGTH} characters.")
    f.q = q

    outcome = get("outcome").lower()
    if outcome in OUTCOMES:
        f.outcome = outcome
    elif outcome:
        f.notices.append("Ignored an unknown outcome filter.")

    for name in ("log_source", "event_type"):
        value = get(name)
        if 0 < len(value) <= MAX_TEXT_LENGTH:
            setattr(f, name, value)
        elif value:
            f.notices.append(f"Ignored a {name.replace('_', ' ')} filter that is too long.")

    batch = get("batch")
    if batch:
        if batch.isascii() and batch.isdigit() and len(batch) <= 12 and int(batch) >= 1:
            f.batch_id = int(batch)
        else:
            f.notices.append("Ignored an invalid import batch filter.")

    date_from, date_to = get("date_from"), get("date_to")
    if date_from and not _valid_date(date_from):
        f.notices.append("Ignored an invalid 'from' date (use YYYY-MM-DD).")
        date_from = ""
    if date_to and not _valid_date(date_to):
        f.notices.append("Ignored an invalid 'to' date (use YYYY-MM-DD).")
        date_to = ""
    if date_from and date_to and date_from > date_to:
        f.notices.append("Ignored the date range because 'from' is after 'to'.")
        date_from = date_to = ""
    f.date_from, f.date_to = date_from, date_to

    alerted = get("alerted").lower()
    if alerted in ("yes", "no"):
        f.alerted = alerted
    elif alerted:
        f.notices.append("Ignored an unknown alert filter.")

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


# --------------------------------------------------------------------------- #
# SQL
# --------------------------------------------------------------------------- #

def _escape_like(text: str) -> str:
    return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _where(f: EventFilters) -> Tuple[str, List[Any]]:
    clauses: List[str] = []
    params: List[Any] = []

    if f.q:
        pattern = f"%{_escape_like(f.q)}%"
        parts = [f"{column} LIKE ? ESCAPE '\\'" for column in _SEARCH_COLUMNS]
        params.extend([pattern] * len(_SEARCH_COLUMNS))
        if f.q.isascii() and f.q.isdigit() and len(f.q) <= 18:
            parts.append("e.id = ?")
            params.append(int(f.q))
        clauses.append("(" + " OR ".join(parts) + ")")
    if f.outcome:
        clauses.append("e.outcome = ?")
        params.append(f.outcome)
    if f.log_source:
        clauses.append("e.log_source = ?")
        params.append(f.log_source)
    if f.event_type:
        clauses.append("e.event_type = ?")
        params.append(f.event_type)
    if f.batch_id is not None:
        clauses.append("e.batch_id = ?")
        params.append(f.batch_id)
    if f.date_from:
        clauses.append("e.event_time >= ?")
        params.append(f"{f.date_from}T00:00:00Z")
    if f.date_to:
        clauses.append("e.event_time <= ?")
        params.append(f"{f.date_to}T23:59:59Z")
    if f.alerted:
        exists = "EXISTS (SELECT 1 FROM alert_events x WHERE x.event_id = e.id)"
        clauses.append(exists if f.alerted == "yes" else f"NOT {exists}")

    return (" WHERE " + " AND ".join(clauses)) if clauses else "", params


# Alert facts shared by the table and the CSV export (so both agree by construction).
_ALERT_COUNT_SQL = "(SELECT COUNT(*) FROM alert_events ae WHERE ae.event_id = e.id)"
_TOP_SEVERITY_SQL = f"""(SELECT a.severity FROM alert_events ae
              JOIN alerts a ON a.id = ae.alert_id
             WHERE ae.event_id = e.id
             ORDER BY {_SEVERITY_RANK_SQL} DESC LIMIT 1)"""

_LIST_SQL = f"""
    SELECT e.id, e.event_time, e.log_source, e.event_type, e.outcome,
           e.username, e.host, e.src_ip, e.dst_ip, e.dst_port,
           e.batch_id, b.source_name,
           {_ALERT_COUNT_SQL} AS alert_count,
           {_TOP_SEVERITY_SQL} AS top_severity
      FROM security_events AS e
      JOIN ingestion_batches AS b ON b.id = e.batch_id
"""


def _order_by(f: EventFilters) -> str:
    """The one sort order used by the table and by the export."""
    direction = SORT_CHOICES[f.sort]
    return f" ORDER BY e.event_time {direction}, e.id {direction}"


def list_events(db: sqlite3.Connection, f: EventFilters) -> Dict[str, Any]:
    """One page of events plus paging numbers.

    ``f.page`` is clamped to the last page when it is too large, and the clamped
    value is written back so links and the page indicator agree with the rows.
    """
    where, params = _where(f)

    total_all = db.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    total = db.execute(
        "SELECT COUNT(*) FROM security_events AS e" + where, params
    ).fetchone()[0]

    pages = max(1, -(-total // f.per_page))
    if f.page > pages:
        f.page = pages
    offset = (f.page - 1) * f.per_page

    rows = db.execute(
        f"{_LIST_SQL}{where}{_order_by(f)} LIMIT ? OFFSET ?",
        [*params, f.per_page, offset],
    ).fetchall()

    return {
        "rows": [dict(row) for row in rows],
        "total": total,
        "total_all": total_all,
        "pages": pages,
        "first": offset + 1 if rows else 0,
        "last": offset + len(rows),
    }


# --------------------------------------------------------------------------- #
# CSV export of the filtered list
# --------------------------------------------------------------------------- #
#
# The export uses the same ``_where`` and ``_order_by`` as the table, so it
# always matches what the filters show, across ALL pages. Page number and page
# size are ignored. ``raw_line`` and ``ground_truth_label`` are never selected.
# Rows are fetched in chunks and streamed, so memory stays flat; a hard limit
# keeps downloads sensible and is reported instead of silently truncating.

EXPORT_ROW_LIMIT = 50_000
EXPORT_CHUNK = 1_000
EXPORT_FILENAME = "sentinel-events.csv"          # fixed: never built from user input

# (CSV header, SQL expression). The header order is the column order.
_EXPORT_FIELDS: Tuple[Tuple[str, str], ...] = (
    ("Event ID", "e.id"),
    ("Event time (UTC)", "e.event_time"),
    ("Log source", "e.log_source"),
    ("Event type", "e.event_type"),
    ("Outcome", "e.outcome"),
    ("Username", "e.username"),
    ("Host", "e.host"),
    ("Source IP", "e.src_ip"),
    ("Source port", "e.src_port"),
    ("Destination IP", "e.dst_ip"),
    ("Destination port", "e.dst_port"),
    ("Protocol", "e.protocol"),
    ("Country", "e.geo_country"),
    ("Domain", "e.domain"),
    ("User agent", "e.user_agent"),
    ("Bytes out", "e.bytes_out"),
    ("Bytes in", "e.bytes_in"),
    ("Alerts", _ALERT_COUNT_SQL),
    ("Highest alert severity", _TOP_SEVERITY_SQL),   # empty when no alert is linked
    ("Extra fields (JSON)", "e.details"),
    ("Ingested (UTC)", "e.ingested_at"),
    ("Source line", "e.source_line"),
    ("Import ID", "e.batch_id"),
    ("Import file", "b.source_name"),
    ("Import status", "b.status"),
    ("Import started (UTC)", "b.started_at"),
)
EXPORT_COLUMNS = tuple(header for header, _ in _EXPORT_FIELDS)

_EXPORT_SQL = (
    "SELECT " + ", ".join(f"{expr} AS c{i}" for i, (_, expr) in enumerate(_EXPORT_FIELDS))
    + " FROM security_events AS e JOIN ingestion_batches AS b ON b.id = e.batch_id"
)


class ExportTooLarge(Exception):
    """The filtered list has more rows than ``EXPORT_ROW_LIMIT``."""

    def __init__(self, total: int):
        super().__init__(
            f"This export would contain {total:,} events, more than the "
            f"{EXPORT_ROW_LIMIT:,}-event limit. Narrow the filters "
            "(for example a date range or one import) and try again."
        )
        self.total = total


def _encode(rows: List[Tuple[Any, ...]], header: bool = False) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    if header:
        writer.writerow(EXPORT_COLUMNS)
    for row in rows:
        writer.writerow([csv_safe(cell) for cell in row])
    return buffer.getvalue().encode("utf-8")


def export_events(
    db: sqlite3.Connection, f: EventFilters, close_when_done: bool = False
) -> Tuple[int, Iterator[bytes]]:
    """Return ``(row_count, chunks)`` for every event matching ``f``.

    With ``close_when_done`` the connection is closed when the chunks are
    exhausted or the generator is closed (the route passes a private
    connection, because the request's own connection is torn down before a
    streamed body has been sent).

    The count, the size check and the first fetch happen here, before any bytes
    are sent, so a database error or an oversized export can still be reported
    as a proper error response. ``chunks`` then yields UTF-8 bytes: a byte-order
    mark and the header first, then rows. ``sqlite3.Error`` may only surface
    mid-stream for a failure after the first chunk.
    """
    try:
        where, params = _where(f)
        total = db.execute("SELECT COUNT(*) FROM security_events AS e" + where, params).fetchone()[0]
        if total > EXPORT_ROW_LIMIT:
            raise ExportTooLarge(total)

        # LIMIT keeps the export within bounds even if rows are added after the count.
        cursor = db.execute(
            f"{_EXPORT_SQL}{where}{_order_by(f)} LIMIT ?", [*params, EXPORT_ROW_LIMIT]
        )
        first = [tuple(r) for r in cursor.fetchmany(EXPORT_CHUNK)]
    except BaseException:
        if close_when_done:
            db.close()
        raise

    def chunks() -> Iterator[bytes]:
        try:
            yield b"\xef\xbb\xbf" + _encode(first, header=True)
            while True:
                batch = [tuple(r) for r in cursor.fetchmany(EXPORT_CHUNK)]
                if not batch:
                    break
                yield _encode(batch)
        finally:
            cursor.close()
            if close_when_done:
                db.close()

    return total, chunks()


def filter_options(db: sqlite3.Connection) -> Dict[str, List[Any]]:
    """Values for the filter drop-downs, taken from the stored data."""
    def column(name: str) -> List[str]:
        return [r[0] for r in db.execute(
            f"SELECT DISTINCT {name} FROM security_events ORDER BY {name} LIMIT ?",
            (_OPTION_LIMIT,),
        )]

    batches = [dict(r) for r in db.execute(
        "SELECT id, source_name FROM ingestion_batches "
        "WHERE EXISTS (SELECT 1 FROM security_events e WHERE e.batch_id = ingestion_batches.id) "
        "ORDER BY id DESC LIMIT ?",
        (_OPTION_LIMIT,),
    )]
    return {
        "log_sources": column("log_source"),
        "event_types": column("event_type"),
        "batches": batches,
    }


def get_event(db: sqlite3.Connection, event_id: int) -> Optional[Dict[str, Any]]:
    """Every stored field of one event, its import info and the alerts it triggered."""
    row = db.execute(
        """
        SELECT e.*, b.source_name, b.started_at AS batch_started_at,
               b.status AS batch_status
          FROM security_events AS e
          JOIN ingestion_batches AS b ON b.id = e.batch_id
         WHERE e.id = ?
        """,
        (event_id,),
    ).fetchone()
    if row is None:
        return None

    event = dict(row)
    try:
        extras = json.loads(event["details"] or "{}")
    except (TypeError, ValueError):
        extras = {}
    event["details_pretty"] = json.dumps(extras, indent=2, sort_keys=True, ensure_ascii=False)
    event["has_details"] = bool(extras)

    event["alerts"] = [dict(r) for r in db.execute(
        f"""
        SELECT a.id, a.rule_id, a.severity, a.status, a.risk_score,
               r.name AS rule_name
          FROM alert_events AS ae
          JOIN alerts AS a ON a.id = ae.alert_id
          LEFT JOIN detection_rules AS r ON r.rule_id = a.rule_id
         WHERE ae.event_id = ?
         ORDER BY {_SEVERITY_RANK_SQL} DESC, a.id
        """,
        (event_id,),
    )]
    return event