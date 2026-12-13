"""Web upload layer for CSV ingestion.

This module does NOT parse or validate CSV rows. It only:

1. checks the upload itself (a file was sent, ``.csv`` name, not empty, size),
2. stores the bytes in a private temporary file (the client's file name is never
   used as a path) and hands that file to ``ingestion.ingest_file``, the
   existing ingestion workflow (header and row validation, batch tracking,
   duplicate protection, one transaction),
3. confirms in the database that what the service reports was really stored,
4. reads batch summaries back from the database for the Data Ingestion page.

Everything the page shows about an import is read from ``ingestion_batches``,
``ingestion_errors`` and ``security_events``, never from the request.
"""

from __future__ import annotations

import re
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from app.services.ingestion import (
    ALLOWED_OUTCOMES,
    KNOWN_COLUMNS,
    MAX_FILE_BYTES,
    REQUIRED_COLUMNS,
    IngestionError,
    IngestionResult,
    ingest_file,
)

__all__ = [
    "ImportNotConfirmed",
    "UploadRejected",
    "count_events",
    "describe_limit",
    "format_guide",
    "get_batch",
    "get_batch_errors",
    "import_upload",
    "list_recent_batches",
    "max_upload_bytes",
]

MAX_ERRORS_SHOWN = 50
_ALLOWED_EXTENSION = ".csv"
_MAX_NAME_LENGTH = 255
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

# Display order only. The columns themselves come from the ingestion service,
# so this page can never disagree with what the service actually requires.
_COLUMN_ORDER = (
    "event_time", "log_source", "event_type", "outcome", "username", "host",
    "src_ip", "src_port", "dst_ip", "dst_port", "protocol", "geo_country",
    "domain", "user_agent", "bytes_out", "bytes_in", "ground_truth_label",
)


class UploadRejected(Exception):
    """The upload itself is unusable. Nothing was imported, no batch was created."""


class ImportNotConfirmed(Exception):
    """The ingestion service reported a result the database does not back up."""


# --------------------------------------------------------------------------- #
# Format guidance (derived from the ingestion service)
# --------------------------------------------------------------------------- #

def _ordered(columns) -> List[str]:
    rank = {name: i for i, name in enumerate(_COLUMN_ORDER)}
    return sorted(columns, key=lambda name: (rank.get(name, len(rank)), name))


def format_guide(max_bytes: int) -> Dict[str, Any]:
    """What the upload page tells the user about the accepted format."""
    return {
        "required": _ordered(REQUIRED_COLUMNS),
        "optional": _ordered(KNOWN_COLUMNS - REQUIRED_COLUMNS),
        "outcomes": sorted(ALLOWED_OUTCOMES),
        "max_size": describe_limit(max_bytes),
        "header_example": ",".join(_ordered(REQUIRED_COLUMNS)),
    }


def describe_limit(max_bytes: int) -> str:
    """Human-readable size limit, e.g. ``10 MB`` or ``512 KB``."""
    if max_bytes >= 1024 * 1024:
        return f"{max_bytes // (1024 * 1024)} MB"
    return f"{max(1, max_bytes // 1024)} KB"


def max_upload_bytes(config) -> int:
    """Upload limit: the app's MAX_CONTENT_LENGTH, never above the service limit."""
    configured = config.get("MAX_CONTENT_LENGTH")
    if not configured:
        return MAX_FILE_BYTES
    return min(int(configured), MAX_FILE_BYTES)


# --------------------------------------------------------------------------- #
# Upload handling
# --------------------------------------------------------------------------- #

def _clean_name(raw_name: Optional[str]) -> str:
    """Final path component of the client's file name, without control characters."""
    name = (raw_name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return _CONTROL_CHARS.sub("", name).strip()


def import_upload(db: sqlite3.Connection, upload: Any, max_bytes: int) -> IngestionResult:
    """Validate an uploaded file object and import it through the ingestion service.

    ``upload`` is a werkzeug ``FileStorage`` (or anything with ``filename`` and
    ``save``). Returns the service's ``IngestionResult`` once the database
    confirms it.

    Raises:
        UploadRejected: no file, wrong extension, empty or too large.
        DuplicateImportError, IngestionError: from the ingestion service.
        ImportNotConfirmed: the stored data does not match the reported result.
    """
    name = _clean_name(getattr(upload, "filename", None))
    if upload is None or not name:
        raise UploadRejected("No file was selected. Choose a .csv file to import.")
    if len(name) > _MAX_NAME_LENGTH:
        raise UploadRejected(f"The file name is longer than {_MAX_NAME_LENGTH} characters.")
    if not name.lower().endswith(_ALLOWED_EXTENSION):
        raise UploadRejected(
            f"'{name}' is not a .csv file. Only files with the .csv extension are accepted."
        )

    # Private temp directory: the file on disk has a fixed name, so the client's
    # file name can never influence where anything is written.
    with tempfile.TemporaryDirectory(prefix="sentinel-upload-") as folder:
        path = Path(folder) / "upload.csv"
        upload.save(path)

        size = path.stat().st_size
        if size > max_bytes:
            raise UploadRejected(
                f"The file is larger than the {describe_limit(max_bytes)} upload limit."
            )
        if size == 0 or not path.read_bytes().strip():
            raise UploadRejected(f"'{name}' is empty. Upload a CSV file that has a header and data rows.")

        result = ingest_file(db, path, source_name=name)

    _confirm(db, result)
    return result


def _confirm(db: sqlite3.Connection, result: IngestionResult) -> None:
    """Check the committed data against the service's report."""
    batch = db.execute(
        "SELECT status, rows_total, rows_accepted, rows_rejected "
        "FROM ingestion_batches WHERE id = ?",
        (result.batch_id,),
    ).fetchone()
    stored = db.execute(
        "SELECT COUNT(*) FROM security_events WHERE batch_id = ?", (result.batch_id,)
    ).fetchone()[0]

    if (
        batch is None
        or batch["status"] != result.status
        or batch["rows_accepted"] != result.rows_accepted
        or batch["rows_rejected"] != result.rows_rejected
        or stored != result.rows_accepted
    ):
        raise ImportNotConfirmed(
            "The import could not be confirmed in the database, so it is not "
            "reported as successful. Check the batch list before importing again."
        )


# --------------------------------------------------------------------------- #
# Reading batches back (all values come from the database)
# --------------------------------------------------------------------------- #

_BATCH_SQL = """
    SELECT b.id, b.source_name, b.file_sha256, b.status, b.rows_total,
           b.rows_accepted, b.rows_rejected, b.failure_reason,
           b.started_at, b.completed_at,
           (SELECT COUNT(*) FROM security_events e WHERE e.batch_id = b.id) AS events_stored
      FROM ingestion_batches AS b
"""


def get_batch(db: sqlite3.Connection, batch_id: int) -> Optional[Dict[str, Any]]:
    row = db.execute(_BATCH_SQL + " WHERE b.id = ?", (batch_id,)).fetchone()
    return dict(row) if row else None


def list_recent_batches(db: sqlite3.Connection, limit: int = 10) -> List[Dict[str, Any]]:
    rows = db.execute(_BATCH_SQL + " ORDER BY b.id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(row) for row in rows]


def get_batch_errors(
    db: sqlite3.Connection, batch_id: int, limit: int = MAX_ERRORS_SHOWN
) -> List[Dict[str, Any]]:
    rows = db.execute(
        "SELECT line_number, field_name, reason, raw_line FROM ingestion_errors "
        "WHERE batch_id = ? ORDER BY line_number, id LIMIT ?",
        (batch_id, limit),
    ).fetchall()
    return [dict(row) for row in rows]


def count_events(db: sqlite3.Connection) -> int:
    return db.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]