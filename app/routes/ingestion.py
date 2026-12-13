"""Data Ingestion page: upload a CSV and review what the database stored."""

from flask import (
    Blueprint, current_app, flash, redirect, render_template, request, url_for,
)
from werkzeug.exceptions import RequestEntityTooLarge

from app.database.db import get_db
from app.services import uploads
from app.services.ingestion import DuplicateImportError, IngestionError

bp = Blueprint("ingestion", __name__)


def _render(status=200, batch_id=None, error=None):
    """Render the page. Batch details always come from the database."""
    db = get_db()
    max_bytes = uploads.max_upload_bytes(current_app.config)

    batch = None
    batch_errors = []
    if batch_id is not None:
        batch = uploads.get_batch(db, batch_id)
        if batch is None:
            error = error or f"Import batch {batch_id} does not exist."
            status = 404
        else:
            batch_errors = uploads.get_batch_errors(db, batch_id)

    return render_template(
        "ingestion.html",
        active_page="ingestion",
        search_hint="Search",
        guide=uploads.format_guide(max_bytes),
        batch=batch,
        batch_errors=batch_errors,
        errors_hidden=(batch["rows_rejected"] - len(batch_errors)) if batch else 0,
        recent=uploads.list_recent_batches(db),
        event_total=uploads.count_events(db),
        error=error,
    ), status


@bp.get("/ingestion")
def ingestion_page():
    raw = request.args.get("batch")
    if raw is None:
        return _render()
    if not raw.isdigit() or len(raw) > 12:
        return _render(status=404, error="That import batch id is not valid.")
    return _render(batch_id=int(raw))


@bp.post("/ingestion/upload")
def upload():
    db = get_db()
    max_bytes = uploads.max_upload_bytes(current_app.config)

    try:
        result = uploads.import_upload(db, request.files.get("file"), max_bytes)

    except uploads.UploadRejected as exc:
        return _render(status=400, error=str(exc))

    except DuplicateImportError as exc:
        flash(
            f"This exact file was already imported as batch {exc.existing_batch_id}. "
            "Nothing was imported again.",
            "warning",
        )
        return redirect(url_for("ingestion.ingestion_page", batch=exc.existing_batch_id), 303)

    except uploads.ImportNotConfirmed as exc:
        return _render(status=500, error=str(exc))

    except IngestionError as exc:
        return _render(status=500, batch_id=exc.batch_id, error=str(exc))

    if result.status == "failed":
        flash(f"Import failed: {result.failure_reason}", "error")
    elif result.rows_rejected:
        flash(
            f"Imported {result.rows_accepted} of {result.rows_total} rows. "
            f"{result.rows_rejected} rows were rejected.",
            "warning",
        )
    else:
        flash(f"Imported all {result.rows_accepted} rows.", "success")

    return redirect(url_for("ingestion.ingestion_page", batch=result.batch_id), 303)


@bp.errorhandler(RequestEntityTooLarge)
def too_large(_error):
    """Raised by Flask when the request body exceeds MAX_CONTENT_LENGTH."""
    max_bytes = uploads.max_upload_bytes(current_app.config)
    return _render(status=413, error=(
        f"The file is larger than the {uploads.describe_limit(max_bytes)} upload limit."
    ))