"""Events page: browse and inspect the security events stored in SQLite."""

import logging
import sqlite3

from flask import Blueprint, Response, current_app, render_template, request

from app.database.db import get_db
from app.services import events as events_service

bp = Blueprint("events", __name__)
logger = logging.getLogger(__name__)

_LOAD_ERROR = "The events could not be loaded from the database. Please try again."
_EXPORT_ERROR = "The events could not be exported from the database. Please try again."


@bp.get("/events")
def events_page():
    filters = events_service.parse_filters(request.args)
    db = get_db()

    try:
        page = events_service.list_events(db, filters)
        options = events_service.filter_options(db)
    except sqlite3.Error:
        logger.exception("Could not load events")
        return render_template(
            "events.html", active_page="events", search_hint="Search",
            filters=filters, load_error=_LOAD_ERROR,
        ), 500

    return render_template(
        "events.html",
        active_page="events",
        search_hint="Search",
        filters=filters,
        options=options,
        outcomes=events_service.OUTCOMES,
        per_page_choices=events_service.PER_PAGE_CHOICES,
        load_error=None,
        **page,
    )


@bp.get("/events/export.csv")
def events_export():
    """Download every event matching the current filters (all pages) as CSV."""
    filters = events_service.parse_filters(request.args)

    # A streamed body is sent after the request's own connection is closed, so
    # the export gets a private read connection that it closes itself.
    db = sqlite3.connect(current_app.config["DATABASE"], detect_types=sqlite3.PARSE_DECLTYPES)
    db.row_factory = sqlite3.Row

    try:
        _count, chunks = events_service.export_events(db, filters, close_when_done=True)
    except events_service.ExportTooLarge as exc:
        return render_template(
            "events.html", active_page="events", search_hint="Search",
            filters=filters, load_error=str(exc),
        ), 413
    except sqlite3.Error:
        logger.exception("Could not export events")
        return render_template(
            "events.html", active_page="events", search_hint="Search",
            filters=filters, load_error=_EXPORT_ERROR,
        ), 500

    # Rows are written chunk by chunk; the export is never built up in memory.
    return Response(
        chunks,
        mimetype="text/csv",
        headers={
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": f'attachment; filename="{events_service.EXPORT_FILENAME}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@bp.get("/events/<int:event_id>")
def event_detail(event_id):
    # The list filters travel in the query string so "Back to events" returns
    # to the same view. They are re-validated, never echoed as raw text.
    filters = events_service.parse_filters(request.args)

    try:
        event = events_service.get_event(get_db(), event_id)
    except sqlite3.Error:
        logger.exception("Could not load event %s", event_id)
        return render_template(
            "event_detail.html", active_page="events", search_hint="Search",
            filters=filters, event=None, load_error=_LOAD_ERROR,
        ), 500

    if event is None:
        return render_template(
            "event_detail.html", active_page="events", search_hint="Search",
            filters=filters, event=None, load_error=None, missing_id=event_id,
        ), 404

    return render_template(
        "event_detail.html", active_page="events", search_hint="Search",
        filters=filters, event=event, load_error=None,
    )