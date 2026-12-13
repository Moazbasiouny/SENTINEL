"""Threat intelligence page: browse the watchlist, add indicators, switch them on or off."""

import logging
import sqlite3

from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.database.db import get_db
from app.services import intel as svc

bp = Blueprint("intel", __name__)
logger = logging.getLogger(__name__)

_LOAD_ERROR = "The threat indicators could not be loaded from the database. Please try again."
_SAVE_ERROR = "The indicator could not be saved because of a database error. Nothing was changed."

# Pages the activate/disable button may return to. The form sends a key, never a URL.
_RETURN_TO = {"list", "detail"}

_FORM_FIELDS = ("indicator_type", "value", "threat_category", "confidence", "source", "description", "expires")


def _common(**extra):
    return dict(active_page="intel", search_hint="Search", **extra)


def _form_context(**extra):
    return _common(types=svc.INDICATOR_TYPES, type_labels=svc.TYPE_LABELS,
                   confidences=svc.CONFIDENCES, default_source=svc.DEFAULT_SOURCE,
                   max_description=svc.MAX_DESCRIPTION, **extra)


@bp.get("/threat-intel")
def intel_page():
    filters = svc.parse_filters(request.args)
    db = get_db()
    try:
        page = svc.list_indicators(db, filters)
        stats = svc.summary(db)
        options = svc.filter_options(db)
        rule = svc.intel_rule(db)
    except sqlite3.Error:
        logger.exception("Could not load threat indicators")
        return render_template("intel.html", **_common(filters=filters, load_error=_LOAD_ERROR)), 500

    return render_template(
        "intel.html",
        **_common(filters=filters, load_error=None, stats=stats, options=options, rule=rule,
                  types=svc.INDICATOR_TYPES, type_labels=svc.TYPE_LABELS,
                  confidences=svc.CONFIDENCES, statuses=svc.STATUSES, sorts=list(svc.SORT_CHOICES)),
        **page,
    )


@bp.route("/threat-intel/new", methods=("GET", "POST"))
def intel_new():
    if request.method == "GET":
        return render_template("intel_new.html", **_form_context(
            values={"confidence": "medium", "source": svc.DEFAULT_SOURCE}, error=None,
            error_field="", existing=None))

    values = {name: request.form.get(name, "") for name in _FORM_FIELDS}
    try:
        new_id = svc.add_indicator(get_db(), values)
    except svc.DuplicateIndicator as exc:
        return render_template("intel_new.html", **_form_context(
            values=values, error=str(exc), error_field=exc.field, existing=exc.existing_id)), 409
    except svc.IndicatorError as exc:
        return render_template("intel_new.html", **_form_context(
            values=values, error=str(exc), error_field=exc.field, existing=None)), 400
    except sqlite3.Error:
        logger.exception("Could not add a threat indicator")
        return render_template("intel_new.html", **_form_context(
            values=values, error=_SAVE_ERROR, error_field="", existing=None)), 500

    flash("Indicator added. It is used the next time detection runs.", "success")
    return redirect(url_for("intel.intel_detail", indicator_id=new_id), 303)


@bp.get("/threat-intel/<int:indicator_id>")
def intel_detail(indicator_id):
    filters = svc.parse_filters(request.args)      # so "Back to indicators" keeps the list view
    db = get_db()
    try:
        indicator = svc.get_indicator(db, indicator_id)
        rule = svc.intel_rule(db)
    except sqlite3.Error:
        logger.exception("Could not load indicator %s", indicator_id)
        return render_template("intel_detail.html", **_common(
            filters=filters, indicator=None, rule=None, load_error=_LOAD_ERROR)), 500

    if indicator is None:
        return render_template("intel_detail.html", **_common(
            filters=filters, indicator=None, rule=None, load_error=None, missing_id=indicator_id)), 404
    return render_template("intel_detail.html", **_common(
        filters=filters, indicator=indicator, rule=rule, load_error=None))


@bp.post("/threat-intel/<int:indicator_id>/active")
def set_active(indicator_id):
    """Switch an indicator on or off. Takes effect the next time detection runs."""
    back = request.form.get("next") if request.form.get("next") in _RETURN_TO else "list"
    filters = svc.parse_filters(request.form)      # keeps the list filters through the redirect
    target = (
        url_for("intel.intel_detail", indicator_id=indicator_id, **filters.as_args())
        if back == "detail" else url_for("intel.intel_page", **filters.as_args())
    )

    try:
        changed, value = svc.set_active(get_db(), indicator_id, request.form.get("active"))
    except svc.IndicatorNotFound:
        return render_template("intel_detail.html", **_common(
            filters=filters, indicator=None, rule=None, load_error=None, missing_id=indicator_id)), 404
    except svc.IndicatorError as exc:
        flash(str(exc), "error")
        return redirect(target, 303)
    except sqlite3.Error:
        logger.exception("Could not update indicator %s", indicator_id)
        flash(_SAVE_ERROR, "error")
        return redirect(target, 303)

    on = request.form.get("active") == "1"
    if not changed:
        flash(f"{value} was already {'active' if on else 'disabled'}. Nothing changed.", "warning")
    elif on:
        flash(f"{value} is active again. It is matched the next time detection runs "
              "(unless it has expired).", "success")
    else:
        flash(f"{value} is disabled. It is ignored the next time detection runs; "
              "existing alerts are kept.", "success")
    return redirect(target, 303)