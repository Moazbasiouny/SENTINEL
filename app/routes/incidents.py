"""Incidents: list, create from an alert, and work an incident."""

import logging
import sqlite3

from flask import (
    Blueprint, flash, redirect, render_template, request, session, url_for,
)

from app.database.db import get_db
from app.services import incidents as svc

bp = Blueprint("incidents", __name__)
logger = logging.getLogger(__name__)

_LOAD_ERROR = "The incident data could not be loaded from the database. Please try again."
_SAVE_ERROR = "The change could not be saved because of a database error. Nothing was changed."


def _common(**extra):
    return dict(active_page="incidents", search_hint="Search", **extra)


def _analyst_name():
    """The name last typed by this browser, to pre-fill forms. Not an account."""
    return session.get("analyst", "")


def _remember(name):
    name = (name or "").strip()
    if name and len(name) <= svc.MAX_NAME:
        session["analyst"] = name


# --------------------------------------------------------------------------- #
# List
# --------------------------------------------------------------------------- #

@bp.get("/incidents")
def incidents_page():
    filters = svc.parse_filters(request.args)
    db = get_db()
    try:
        page = svc.list_incidents(db, filters)
        options = svc.filter_options(db)
        open_total = svc.count_open(db)
    except sqlite3.Error:
        logger.exception("Could not load incidents")
        return render_template("incidents.html", **_common(
            filters=filters, load_error=_LOAD_ERROR)), 500

    return render_template(
        "incidents.html",
        **_common(
            filters=filters, options=options, load_error=None,
            status_choices=svc.STATUS_CHOICES, severities=svc.SEVERITIES,
            per_page_choices=svc.PER_PAGE_CHOICES, unassigned=svc.UNASSIGNED,
            nav_counts={"incidents": open_total},
        ),
        **page,
    )


# --------------------------------------------------------------------------- #
# Create
# --------------------------------------------------------------------------- #

def _new_form(status=200, values=None, error=None, field=None, existing=None):
    db = get_db()
    submitted = bool(values)                 # a POST that failed: keep what was typed
    values = dict(values or {})
    alert_id = (values.get("alert_id") or request.args.get("alert") or "").strip()
    try:
        alert = svc.alert_defaults(db, int(alert_id)) if alert_id.isascii() and alert_id.isdigit() and len(alert_id) <= 18 else None
        choices = [] if alert else svc.linkable_alerts(db)
    except sqlite3.Error:
        logger.exception("Could not load the new-incident form")
        return render_template("incident_new.html", **_common(
            load_error=_LOAD_ERROR, values={}, alert=None, choices=[])), 500

    if alert and not submitted:
        values.update(title=alert["suggested_title"], summary=alert["summary"],
                      severity=alert["severity"])
    values.setdefault("analyst", _analyst_name())
    values.setdefault("severity", "medium")
    if alert_id and alert is None and not error:
        error, status = f"Alert {alert_id} does not exist.", 404

    return render_template("incident_new.html", **_common(
        load_error=None, values=values, alert=alert, choices=choices,
        severities=svc.SEVERITIES, error=error, error_field=field,
        existing_incident=existing)), status


@bp.get("/incidents/new")
def new_incident():
    return _new_form()


@bp.post("/incidents")
def create_incident():
    form = request.form
    values = {k: form.get(k, "") for k in ("alert_id", "title", "summary", "severity", "assigned_to", "analyst")}
    db = get_db()
    try:
        incident_id = svc.create_incident(db, **values)
    except svc.DuplicateIncidentError as exc:
        return _new_form(409, values, str(exc), exc.field, existing=exc.incident_id)
    except svc.AlertNotFound as exc:
        return _new_form(404, values, str(exc), "alert_id")
    except svc.IncidentError as exc:
        return _new_form(400, values, str(exc), exc.field)
    except sqlite3.Error:
        logger.exception("Could not create incident")
        return _new_form(500, values, _SAVE_ERROR)

    _remember(values["analyst"])
    flash("Incident created.", "success")
    return redirect(url_for("incidents.incident_detail", incident_id=incident_id), 303)


# --------------------------------------------------------------------------- #
# Detail and actions
# --------------------------------------------------------------------------- #

def _detail(incident_id, status=200, error=None, field=None, form=None, existing=None):
    db = get_db()
    try:
        incident = svc.get_incident(db, incident_id)
        choices = svc.linkable_alerts(db) if incident and not incident["is_resolved"] else []
    except sqlite3.Error:
        logger.exception("Could not load incident %s", incident_id)
        return render_template("incident_detail.html", **_common(
            incident=None, load_error=_LOAD_ERROR)), 500

    if incident is None:
        return render_template("incident_detail.html", **_common(
            incident=None, load_error=None, missing_id=incident_id)), 404

    return render_template(
        "incident_detail.html",
        **_common(
            incident=incident, load_error=None, error=error, error_field=field,
            form=form or {}, existing_incident=existing, analyst=_analyst_name(),
            status_choices=svc.STATUS_CHOICES, resolutions=svc.RESOLUTIONS,
            link_choices=choices, nav_counts={"incidents": svc.count_open(db)},
        ),
    ), status


@bp.get("/incidents/<int:incident_id>")
def incident_detail(incident_id):
    return _detail(incident_id)


def _action(incident_id, form_name, operation):
    """Run one write action and answer with a redirect or an error page.

    ``operation`` receives the DB and the submitted form. The submitted values
    are returned to the page on an error so nothing has to be typed again.
    """
    db = get_db()
    submitted = {"form": form_name, **request.form.to_dict()}
    try:
        operation(db, request.form)
    except svc.AlertNotFound as exc:
        return _detail(incident_id, 404, str(exc), "alert_id", submitted)
    except svc.IncidentNotFound:
        return _detail(incident_id)            # renders the incident 404 page
    except svc.DuplicateIncidentError as exc:
        return _detail(incident_id, 409, str(exc), exc.field, submitted, existing=exc.incident_id)
    except svc.IncidentError as exc:
        return _detail(incident_id, 400, str(exc), exc.field, submitted)
    except sqlite3.Error:
        logger.exception("Incident action %s failed", form_name)
        return _detail(incident_id, 500, _SAVE_ERROR, None, submitted)

    _remember(request.form.get("analyst"))
    return redirect(url_for("incidents.incident_detail", incident_id=incident_id) + "#timeline", 303)


@bp.post("/incidents/<int:incident_id>/status")
def update_status(incident_id):
    return _action(incident_id, "status", lambda db, f: svc.change_status(
        db, incident_id, f.get("status"), f.get("analyst"), f.get("resolution"), f.get("comment")))


@bp.post("/incidents/<int:incident_id>/assign")
def assign(incident_id):
    return _action(incident_id, "assign", lambda db, f: svc.assign_incident(
        db, incident_id, f.get("assigned_to"), f.get("analyst")))


@bp.post("/incidents/<int:incident_id>/notes")
def add_note(incident_id):
    return _action(incident_id, "note", lambda db, f: svc.add_note(
        db, incident_id, f.get("analyst"), f.get("body")))


@bp.post("/incidents/<int:incident_id>/alerts")
def link_alert(incident_id):
    return _action(incident_id, "link", lambda db, f: svc.link_alert(
        db, incident_id, f.get("alert_id"), f.get("analyst")))