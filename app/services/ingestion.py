"""CSV log ingestion for SENTINEL.

Pipeline for one file (``ingest_csv`` / ``ingest_file``):

1. Read the file once as bytes, hash those exact bytes (SHA-256), then decode
   them as UTF-8. What is hashed is what is parsed.
2. Validate the header, then validate and normalize every data row on its own.
   One bad row never stops the others.
3. In ONE SQLite transaction: create the ``ingestion_batches`` row, insert the
   valid rows into ``security_events``, store rejected rows in
   ``ingestion_errors`` and finalize the batch counters. Any unexpected error
   rolls everything back, so there are never partial commits.
4. Return an ``IngestionResult``.

The validation rules mirror the CHECK constraints in ``schema.sql``. The
schema stays the source of truth and is the last line of defence.

``ground_truth_label`` is stored as given and never used for any decision here.

The core (``ingest_file``) takes a plain ``sqlite3.Connection`` and does not
need Flask. ``ingest_csv`` is the thin wrapper that uses ``get_db()``.

The functions from the first version (``read_csv_file``, ``validate_event``,
``validate_events``) are kept with the same signatures and return shapes.
"""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import logging
import re
import sqlite3
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Tuple

logger = logging.getLogger(__name__)

__all__ = [
    "ALLOWED_OUTCOMES",
    "DuplicateImportError",
    "IngestionError",
    "IngestionIssue",
    "IngestionResult",
    "REQUIRED_COLUMNS",
    "ingest_csv",
    "ingest_file",
    "read_csv_file",
    "validate_event",
    "validate_events",
]

# --------------------------------------------------------------------------- #
# Constants (limits mirror schema.sql)
# --------------------------------------------------------------------------- #

REQUIRED_COLUMNS = {
    "event_time",
    "log_source",
    "event_type",
    "outcome",
    "username",
    "host",
    "src_ip",
    "dst_ip",
}

#: CSV outcome (any case) -> value stored in security_events.outcome.
OUTCOME_MAP: Dict[str, str] = {
    "failed": "failure",
    "allowed": "success",
    "success": "success",
    "blocked": "blocked",
}
ALLOWED_OUTCOMES = frozenset(OUTCOME_MAP)

#: Columns that map one-to-one to security_events. Any other column is kept in
#: the ``details`` JSON object instead of being dropped.
KNOWN_COLUMNS = REQUIRED_COLUMNS | {
    "src_port", "dst_port", "protocol", "geo_country", "domain",
    "user_agent", "bytes_out", "bytes_in", "ground_truth_label",
}

MAX_FILE_BYTES = 50 * 1024 * 1024   # refuse absurdly large uploads up front
MAX_STORED_ERRORS = 1000            # rows kept in ingestion_errors per batch
MAX_RAW_LINE = 4096                 # security_events.raw_line CHECK
MAX_REASON = 500                    # ingestion_errors.reason / failure_reason CHECK
MAX_SQLITE_INT = 2**63 - 1

_LIMITS = {                         # field -> max length, from the CHECKs
    "log_source": 64, "event_type": 64, "username": 128, "host": 253,
    "protocol": 16, "domain": 253, "user_agent": 512,
}
_MIN_YEAR = 1970

_TIMESTAMP_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?"
    r"(?:([Zz])|([+-])(\d{2}):?(\d{2}))$",
    re.ASCII,
)
_DIGITS_RE = re.compile(r"^[0-9]+$", re.ASCII)
_COUNTRY_RE = re.compile(r"^[A-Za-z]{2}$", re.ASCII)

_INSERT_BATCH_SQL = (
    "INSERT INTO ingestion_batches (source_name, file_sha256) VALUES (?, ?)"
)
_FIND_ACTIVE_BATCH_SQL = (
    "SELECT id FROM ingestion_batches "
    "WHERE file_sha256 = ? AND status <> 'failed' ORDER BY id LIMIT 1"
)
_FINALIZE_BATCH_SQL = """
    UPDATE ingestion_batches
       SET status         = :status,
           rows_total     = :total,
           rows_accepted  = :accepted,
           rows_rejected  = :rejected,
           failure_reason = :failure_reason,
           completed_at   = max(started_at,
                                strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
     WHERE id = :batch_id
"""
_INSERT_EVENT_SQL = """
    INSERT INTO security_events (
        batch_id, source_line, event_time, log_source, event_type, outcome,
        username, host, src_ip, src_port, dst_ip, dst_port, protocol,
        geo_country, domain, user_agent, bytes_out, bytes_in,
        details, raw_line, ground_truth_label
    ) VALUES (
        :batch_id, :source_line, :event_time, :log_source, :event_type,
        :outcome, :username, :host, :src_ip, :src_port, :dst_ip, :dst_port,
        :protocol, :geo_country, :domain, :user_agent, :bytes_out, :bytes_in,
        :details, :raw_line, :ground_truth_label
    )
"""
_INSERT_ERROR_SQL = """
    INSERT INTO ingestion_errors (batch_id, line_number, field_name, reason, raw_line)
    VALUES (:batch_id, :line_number, :field_name, :reason, :raw_line)
"""


# --------------------------------------------------------------------------- #
# Public result and exception types
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class IngestionIssue:
    """One rejected CSV row. ``raw_line`` is untrusted: escape it when rendering."""

    line_number: int
    field_name: Optional[str]
    reason: str
    raw_line: Optional[str] = None


@dataclass(frozen=True)
class IngestionResult:
    """Outcome of one import.

    ``rows_rejected`` is always the TRUE number of rejected rows. ``errors``
    holds at most ``MAX_STORED_ERRORS`` of them; ``errors_truncated`` says
    whether some were left out.
    """

    batch_id: int
    source_name: str
    file_sha256: str
    status: str                       # completed | completed_with_errors | failed
    rows_total: int
    rows_accepted: int
    rows_rejected: int
    errors: Tuple[IngestionIssue, ...] = ()
    errors_truncated: bool = False
    failure_reason: Optional[str] = None
    blank_lines_skipped: int = 0
    extra_columns: Tuple[str, ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        """JSON-friendly dict (for routes / APIs)."""
        return asdict(self)


class IngestionError(Exception):
    """The import could not be completed. Nothing was committed for the data."""

    def __init__(self, message: str, batch_id: Optional[int] = None) -> None:
        super().__init__(message)
        self.batch_id = batch_id


class DuplicateImportError(IngestionError):
    """The same file content was already imported successfully."""

    def __init__(self, existing_batch_id: int) -> None:
        super().__init__(
            f"This file was already imported (batch {existing_batch_id})."
        )
        self.existing_batch_id = existing_batch_id


# --------------------------------------------------------------------------- #
# Row validation and normalization
# --------------------------------------------------------------------------- #

# (field_name, message) pairs produced while validating one row.
_FieldErrors = List[Tuple[Optional[str], str]]


def _parse_timestamp(value: str) -> str:
    """Return ``value`` as ``YYYY-MM-DDTHH:MM:SSZ`` in UTC or raise ValueError.

    A timezone designator (``Z`` or ``+hh:mm``) is mandatory: a naive time
    would silently be guessed as UTC. Fractional seconds are truncated.
    """
    match = _TIMESTAMP_RE.match(value)
    if not match:
        raise ValueError("expected ISO-8601 such as 2026-11-30T08:00:00Z")
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    if match.group(8):                       # "Z"
        tzinfo = timezone.utc
    else:
        offset = timedelta(hours=int(match.group(10)), minutes=int(match.group(11)))
        tzinfo = timezone(offset if match.group(9) == "+" else -offset)
    try:
        moment = datetime(year, month, day, hour, minute, second, tzinfo=tzinfo)
        utc = moment.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        raise ValueError("not a real calendar date/time or offset") from None
    if utc.year < _MIN_YEAR:
        raise ValueError(f"year before {_MIN_YEAR}")
    return utc.strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ip(value: str) -> str:
    """Return the canonical (lowercase) text form of an IP or raise ValueError."""
    if "%" in value:
        raise ValueError("scoped addresses are not supported")
    return str(ipaddress.ip_address(value))


def _parse_int(value: str, maximum: int) -> int:
    """Parse a plain non-negative decimal integer (ASCII digits only)."""
    if not _DIGITS_RE.match(value):
        raise ValueError("must be a whole number without sign or decimals")
    number = int(value)
    if number > maximum:
        raise ValueError(f"must be at most {maximum}")
    return number


def _normalize_row(
    row: Mapping[str, Optional[str]],
) -> Tuple[Optional[Dict[str, Any]], _FieldErrors]:
    """Validate one CSV record.

    Returns ``(event, errors)``. ``event`` holds the normalized security_events
    columns (without batch/line/raw bookkeeping) and is ``None`` when there is
    at least one error. ``ground_truth_label`` is only clipped, never judged.
    """
    errors: _FieldErrors = []

    def text(name: str) -> str:
        value = row.get(name)
        return "" if value is None else value.strip()

    if any(value and "\x00" in value for value in row.values()):
        return None, [(None, "row contains a NUL character")]

    event: Dict[str, Any] = {}

    def required(name: str) -> str:
        value = text(name)
        if not value:
            errors.append((name, "missing required value"))
        return value

    def optional_text(name: str, lower: bool = False) -> Optional[str]:
        value = text(name)
        if not value:
            return None
        if len(value) > _LIMITS[name]:
            errors.append((name, f"longer than {_LIMITS[name]} characters"))
            return None
        return value.lower() if lower else value

    # event_time
    raw_time = required("event_time")
    event["event_time"] = None
    if raw_time:
        try:
            event["event_time"] = _parse_timestamp(raw_time)
        except ValueError as exc:
            errors.append(("event_time", f"invalid timestamp ({exc})"))

    # log_source / event_type (required, 1-64 chars)
    for name in ("log_source", "event_type"):
        value = required(name)
        if len(value) > _LIMITS[name]:
            errors.append((name, f"longer than {_LIMITS[name]} characters"))
        event[name] = value

    # outcome
    raw_outcome = required("outcome")
    event["outcome"] = None
    if raw_outcome:
        mapped = OUTCOME_MAP.get(raw_outcome.lower())
        if mapped is None:
            allowed = ", ".join(sorted(ALLOWED_OUTCOMES))
            errors.append(("outcome", f"unknown value {raw_outcome[:30]!r} (allowed: {allowed})"))
        event["outcome"] = mapped

    # username / host / protocol / domain: optional, stored lowercase
    event["username"] = optional_text("username", lower=True)
    event["host"] = optional_text("host", lower=True)
    event["protocol"] = optional_text("protocol", lower=True)
    event["domain"] = optional_text("domain", lower=True)
    event["user_agent"] = optional_text("user_agent")

    # IP addresses: required by the ingestion rules
    for name in ("src_ip", "dst_ip"):
        value = required(name)
        event[name] = None
        if value:
            try:
                event[name] = _parse_ip(value)
            except ValueError as exc:
                detail = str(exc) if "scoped" in str(exc) else "not a valid IPv4/IPv6 address"
                errors.append((name, detail))

    # ports and byte counters: optional integers
    for name, maximum in (
        ("src_port", 65535), ("dst_port", 65535),
        ("bytes_out", MAX_SQLITE_INT), ("bytes_in", MAX_SQLITE_INT),
    ):
        value = text(name)
        event[name] = None
        if value:
            try:
                event[name] = _parse_int(value, maximum)
            except ValueError as exc:
                errors.append((name, str(exc)))

    # geo_country: optional, 2 letters, stored uppercase
    country = text("geo_country")
    event["geo_country"] = None
    if country:
        if _COUNTRY_RE.match(country):
            event["geo_country"] = country.upper()
        else:
            errors.append(("geo_country", "must be a 2-letter country code"))

    # ground_truth_label: evaluation metadata only. Clipped, never rejected.
    label = text("ground_truth_label")
    event["ground_truth_label"] = label[:100] or None

    # Unknown columns are preserved in details rather than silently dropped.
    extras = {
        key: value.strip()
        for key, value in row.items()
        if key not in KNOWN_COLUMNS and value and value.strip()
    }
    event["details"] = json.dumps(extras, ensure_ascii=False, sort_keys=True)

    return (None if errors else event), errors


def _format_errors(errors: _FieldErrors) -> Tuple[Optional[str], str]:
    """Collapse field errors into (field_name, reason) for ingestion_errors."""
    fields = [name for name, _ in errors if name]
    field_name = ", ".join(dict.fromkeys(fields)) or None
    reason = "; ".join(f"{name}: {msg}" if name else msg for name, msg in errors)
    return field_name, reason[:MAX_REASON]


# --------------------------------------------------------------------------- #
# CSV parsing (pure, no database)
# --------------------------------------------------------------------------- #

class _LineTracker:
    """Iterate physical lines and remember which ones the CSV reader consumed.

    A quoted field may span several physical lines. The tracker lets us report
    the line a record STARTS on and keep its exact raw text.
    """

    def __init__(self, text: str) -> None:
        self._lines = io.StringIO(text, newline="")
        self.count = 0
        self.buffer: List[str] = []

    def __iter__(self) -> Iterator[str]:
        return self

    def __next__(self) -> str:
        line = next(self._lines)
        self.count += 1
        self.buffer.append(line)
        return line

    def start_record(self) -> int:
        """Forget the previous record; return the next record's first line number."""
        self.buffer = []
        return self.count + 1

    def raw(self) -> str:
        return "".join(self.buffer).rstrip("\r\n")


@dataclass
class _ParsedCsv:
    header_error: Optional[str] = None
    rows_total: int = 0
    rows_rejected: int = 0
    blank_lines: int = 0
    extra_columns: Tuple[str, ...] = ()
    events: List[Dict[str, Any]] = field(default_factory=list)
    issues: List[IngestionIssue] = field(default_factory=list)  # capped list


def _check_header(fieldnames: List[str]) -> None:
    """Raise ValueError (legacy messages) if the header is unusable."""
    if not fieldnames:
        raise ValueError("The CSV file is empty or has no header.")
    missing = REQUIRED_COLUMNS - set(fieldnames)
    if missing:
        raise ValueError(f"Missing required columns: {', '.join(sorted(missing))}")
    if "" in fieldnames:
        raise ValueError("The header contains an empty column name.")
    if len(set(fieldnames)) != len(fieldnames):
        raise ValueError("The header contains duplicate column names.")


def _parse_csv_text(text: str, max_errors: int = MAX_STORED_ERRORS) -> _ParsedCsv:
    """Validate a whole CSV text. Never touches the database."""
    parsed = _ParsedCsv()
    tracker = _LineTracker(text)
    reader = csv.reader(tracker, strict=True)

    def reject(line: int, errors: _FieldErrors, raw: str) -> None:
        parsed.rows_rejected += 1
        if len(parsed.issues) < max_errors:
            name, reason = _format_errors(errors)
            parsed.issues.append(IngestionIssue(line, name, reason, raw[:MAX_RAW_LINE] or None))

    header: Optional[List[str]] = None
    while True:
        line_number = tracker.start_record()
        try:
            record = next(reader)
        except StopIteration:
            break
        except csv.Error as exc:
            if header is None:
                parsed.header_error = f"The header could not be read as CSV ({exc})."
                return parsed
            parsed.rows_total += 1
            reject(line_number, [(None, f"malformed CSV ({exc})")], tracker.raw())
            if not tracker.buffer:       # reader made no progress: stop, don't loop
                break
            continue

        if header is None:
            if not record:               # blank lines before the header
                continue
            header = [name.strip().lower() for name in record]
            try:
                _check_header(header)
            except ValueError as exc:
                parsed.header_error = str(exc)
                return parsed
            parsed.extra_columns = tuple(n for n in header if n not in KNOWN_COLUMNS)
            continue

        if not record or (len(record) == 1 and not record[0].strip()):
            parsed.blank_lines += 1      # reported in the result, not a data row
            continue

        parsed.rows_total += 1
        raw = tracker.raw()
        if len(record) != len(header):
            reject(line_number,
                   [(None, f"expected {len(header)} fields but found {len(record)}")], raw)
            continue

        event, errors = _normalize_row(dict(zip(header, record)))
        if errors or event is None:
            reject(line_number, errors, raw)
            continue
        event["source_line"] = line_number
        event["raw_line"] = raw[:MAX_RAW_LINE]
        parsed.events.append(event)

    if header is None:
        parsed.header_error = "The CSV file is empty or has no header."
    return parsed


# --------------------------------------------------------------------------- #
# Database work
# --------------------------------------------------------------------------- #

def _begin(db: sqlite3.Connection) -> None:
    """Start a write transaction explicitly (takes the write lock up front)."""
    db.execute("BEGIN IMMEDIATE")


def _record_failed_batch(
    db: sqlite3.Connection, source_name: str, sha256: str, reason: str
) -> Optional[int]:
    """Best effort: store a ``failed`` batch in its own transaction.

    Used after a rollback so the attempt is visible. Returns the batch id, or
    ``None`` if even this could not be written.
    """
    try:
        if db.in_transaction:
            db.rollback()
        _begin(db)
        batch_id = db.execute(_INSERT_BATCH_SQL, (source_name, sha256)).lastrowid
        db.execute(_FINALIZE_BATCH_SQL, {
            "status": "failed", "total": 0, "accepted": 0, "rejected": 0,
            "failure_reason": reason[:MAX_REASON], "batch_id": batch_id,
        })
        db.commit()
        return batch_id
    except sqlite3.Error:
        logger.exception("Could not record the failed ingestion batch")
        if db.in_transaction:
            db.rollback()
        return None


def _final_status(accepted: int, rejected: int) -> Tuple[str, Optional[str]]:
    """Map counters to (status, failure_reason).

    A file with no valid row is ``failed`` (not "completed_with_errors") so the
    corrected file can be imported again: the unique index ignores failed batches.
    """
    if accepted == 0:
        reason = ("No valid rows were found: every data row was rejected."
                  if rejected else "The file contains a header but no data rows.")
        return "failed", reason
    return ("completed_with_errors" if rejected else "completed"), None


def ingest_file(
    db: sqlite3.Connection,
    file_path: Any,
    source_name: Optional[str] = None,
    max_errors: int = MAX_STORED_ERRORS,
) -> IngestionResult:
    """Import ``file_path`` using an open connection (no Flask needed).

    Raises:
        ValueError: ``source_name`` is unusable.
        DuplicateImportError: identical content was already imported.
        IngestionError: unreadable file or a database failure (rolled back).

    A file that is readable but unusable as a whole (bad header, no valid rows)
    does NOT raise: it returns ``status == "failed"`` with ``failure_reason``.
    """
    path = Path(file_path)
    name = (source_name if source_name is not None else path.name)
    name = re.split(r"[\\/]", name.strip())[-1]       # filename only, never a path
    if not 1 <= len(name) <= 255:
        raise ValueError("source_name must be a file name of 1-255 characters.")

    try:
        if path.stat().st_size > MAX_FILE_BYTES:
            raise IngestionError(f"File is larger than {MAX_FILE_BYTES // (1024 * 1024)} MB.")
        data = path.read_bytes()
    except OSError as exc:
        raise IngestionError(f"Cannot read the file: {exc.strerror or exc}") from exc

    sha256 = hashlib.sha256(data).hexdigest()
    try:
        parsed = _parse_csv_text(data.decode("utf-8-sig"), max_errors)
    except UnicodeDecodeError:
        parsed = _ParsedCsv(header_error="The file is not valid UTF-8 text.")

    if db.in_transaction:
        raise IngestionError(
            "A transaction is already open on this connection; "
            "commit or roll it back before importing."
        )

    batch_id: Optional[int] = None
    try:
        _begin(db)
        existing = db.execute(_FIND_ACTIVE_BATCH_SQL, (sha256,)).fetchone()
        if existing is not None:
            raise DuplicateImportError(existing[0])
        try:
            batch_id = db.execute(_INSERT_BATCH_SQL, (name, sha256)).lastrowid
        except sqlite3.IntegrityError as exc:       # unique index, e.g. a race
            found = db.execute(_FIND_ACTIVE_BATCH_SQL, (sha256,)).fetchone()
            if found is None:
                raise
            raise DuplicateImportError(found[0]) from exc

        if parsed.header_error:
            status, reason = "failed", parsed.header_error
            accepted = 0
        else:
            accepted = len(parsed.events)
            status, reason = _final_status(accepted, parsed.rows_rejected)
            db.executemany(
                _INSERT_EVENT_SQL,
                [{**event, "batch_id": batch_id} for event in parsed.events],
            )
            db.executemany(
                _INSERT_ERROR_SQL,
                [{"batch_id": batch_id, "line_number": i.line_number,
                  "field_name": i.field_name, "reason": i.reason,
                  "raw_line": i.raw_line} for i in parsed.issues],
            )

        db.execute(_FINALIZE_BATCH_SQL, {
            "status": status, "total": parsed.rows_total, "accepted": accepted,
            "rejected": parsed.rows_rejected,
            "failure_reason": reason[:MAX_REASON] if reason else None,
            "batch_id": batch_id,
        })
        db.commit()
    except DuplicateImportError:
        db.rollback()
        raise
    except Exception as exc:                        # incl. sqlite3.Error
        if db.in_transaction:
            db.rollback()
        logger.exception("Ingestion of %s failed and was rolled back", name)
        failed_id = _record_failed_batch(
            db, name, sha256, f"Database error during import: {exc}"
        )
        raise IngestionError(
            f"Import failed and was rolled back: {exc}", batch_id=failed_id
        ) from exc

    logger.info("Ingested %s as batch %s: %s (%d accepted, %d rejected)",
                name, batch_id, status, accepted, parsed.rows_rejected)
    return IngestionResult(
        batch_id=batch_id,
        source_name=name,
        file_sha256=sha256,
        status=status,
        rows_total=parsed.rows_total,
        rows_accepted=accepted,
        rows_rejected=parsed.rows_rejected,
        errors=tuple(parsed.issues),
        errors_truncated=parsed.rows_rejected > len(parsed.issues),
        failure_reason=reason,
        blank_lines_skipped=parsed.blank_lines,
        extra_columns=parsed.extra_columns,
    )


def ingest_csv(file_path: Any, source_name: Optional[str] = None) -> IngestionResult:
    """Import a CSV file using the application's database connection.

    Must be called inside a Flask application context. ``source_name`` defaults
    to the file's name; only the final path component is ever stored.
    """
    from app.database.db import get_db     # local import keeps the core Flask-free

    return ingest_file(get_db(), file_path, source_name)


# --------------------------------------------------------------------------- #
# Functions from the first version (kept compatible)
# --------------------------------------------------------------------------- #

def read_csv_file(file_path):
    """Read a CSV file and validate its column headers."""

    with open(file_path, "r", encoding="utf-8-sig", newline="") as csv_file:
        reader = csv.DictReader(csv_file)

        if not reader.fieldnames:
            raise ValueError("The CSV file is empty or has no header.")

        missing_columns = REQUIRED_COLUMNS - set(reader.fieldnames)

        if missing_columns:
            missing = ", ".join(sorted(missing_columns))
            raise ValueError(f"Missing required columns: {missing}")

        return list(reader)


def validate_event(row):
    """Validate one security event record.

    Returns a list of human-readable error strings (empty when valid). Uses the
    same rules as the database import.
    """
    _, errors = _normalize_row(row)
    return [f"{name}: {message}" if name else message for name, message in errors]


def validate_events(rows):
    """Separate valid and invalid security event records."""

    valid_events = []
    invalid_events = []

    for line_number, row in enumerate(rows, start=2):
        errors = validate_event(row)

        if errors:
            invalid_events.append({
                "line_number": line_number,
                "errors": errors,
                "raw_data": row,
            })
        else:
            valid_events.append(row)

    return valid_events, invalid_events