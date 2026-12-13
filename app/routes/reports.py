"""Reports: a catalogue, six printable reports and their CSV exports. Read-only."""

import logging
import sqlite3

from flask import Blueprint, Response, render_template, request

from app.database.db import get_db
from app.services import reports as svc

bp = Blueprint("reports", __name__)
logger = logging.getLogger(__name__)

_LOAD_ERROR = "The report could not be built from the database. Please try again."


def _common(**extra):
    return dict(active_page="reports", search_hint="Search", **extra)


@bp.get("/reports")
def reports_page():
    db = get_db()
    try:
        period = svc.parse_period(request.args, db)
    except sqlite3.Error:
        logger.exception("Could not read the reporting period")
        return render_template("reports.html", **_common(load_error=_LOAD_ERROR, period=None,
                                                         catalog=[])), 500
    return render_template("reports.html", **_common(load_error=None, period=period, catalog=svc.CATALOG))


@bp.get("/reports/<slug>")
def report_view(slug):
    if svc.get_spec(slug) is None:
        return render_template("report_view.html", **_common(
            report=None, period=None, load_error=None, missing=slug)), 404
    db = get_db()
    try:
        period = svc.parse_period(request.args, db)
        report = svc.build_report(db, slug, period)
    except sqlite3.Error:
        logger.exception("Could not build report %s", slug)
        return render_template("report_view.html", **_common(
            report=None, period=None, load_error=_LOAD_ERROR, missing=None)), 500
    return render_template("report_view.html", **_common(
        report=report, period=period, load_error=None, missing=None))


@bp.get("/reports/<slug>.csv")
def report_csv(slug):
    if svc.get_spec(slug) is None:
        return render_template("report_view.html", **_common(
            report=None, period=None, load_error=None, missing=slug)), 404
    db = get_db()
    try:
        period = svc.parse_period(request.args, db)
        filename, payload = svc.export_csv(db, slug, period)
    except svc.ExportTooLarge as exc:
        return render_template("report_view.html", **_common(
            report=None, period=None, load_error=str(exc), missing=None)), 413
    except sqlite3.Error:
        logger.exception("Could not export report %s", slug)
        return render_template("report_view.html", **_common(
            report=None, period=None, load_error=_LOAD_ERROR, missing=None)), 500

    return Response(
        payload,
        mimetype="text/csv",
        headers={
            "Content-Type": "text/csv; charset=utf-8",
            "Content-Disposition": f'attachment; filename="{filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )