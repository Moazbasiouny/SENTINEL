"""Detection rules page: browse rules and switch them on or off."""

import logging
import sqlite3

from flask import Blueprint, flash, redirect, render_template, request, url_for

from app.database.db import get_db
from app.services import rules as svc

bp = Blueprint("rules", __name__)
logger = logging.getLogger(__name__)

_LOAD_ERROR = "The detection rules could not be loaded from the database. Please try again."
_SAVE_ERROR = "The rule could not be updated because of a database error. Nothing was changed."

# Pages the toggle button may return to. The form sends a key, never a URL.
_RETURN_TO = {"list", "detail"}


def _common(**extra):
    return dict(active_page="rules", search_hint="Search", **extra)


@bp.get("/rules")
def rules_page():
    filters = svc.parse_filters(request.args)
    db = get_db()
    try:
        page = svc.list_rules(db, filters)
        stats = svc.summary(db)
        options = svc.filter_options(db)
    except sqlite3.Error:
        logger.exception("Could not load detection rules")
        return render_template("rules.html", **_common(filters=filters, load_error=_LOAD_ERROR)), 500

    return render_template(
        "rules.html",
        **_common(filters=filters, load_error=None, stats=stats, options=options,
                  severities=svc.SEVERITIES, sorts=list(svc.SORT_CHOICES)),
        **page,
    )


@bp.get("/rules/<rule_id>")
def rule_detail(rule_id):
    filters = svc.parse_filters(request.args)      # so "Back to rules" keeps the list view
    try:
        rule = svc.get_rule(get_db(), rule_id)
    except sqlite3.Error:
        logger.exception("Could not load rule %s", rule_id)
        return render_template("rule_detail.html", **_common(
            filters=filters, rule=None, load_error=_LOAD_ERROR)), 500

    if rule is None:
        return render_template("rule_detail.html", **_common(
            filters=filters, rule=None, load_error=None, missing_id=rule_id)), 404
    return render_template("rule_detail.html", **_common(filters=filters, rule=rule, load_error=None))


@bp.post("/rules/<rule_id>/enabled")
def set_enabled(rule_id):
    """Turn a rule on or off. Takes effect the next time detection runs."""
    back = request.form.get("next") if request.form.get("next") in _RETURN_TO else "list"
    filters = svc.parse_filters(request.form)      # keeps the list filters through the redirect
    target = (
        url_for("rules.rule_detail", rule_id=rule_id, **filters.as_args())
        if back == "detail" else url_for("rules.rules_page", **filters.as_args())
    )

    try:
        changed, name = svc.set_enabled(get_db(), rule_id, request.form.get("enabled"))
    except svc.RuleNotFound:
        return render_template("rule_detail.html", **_common(
            filters=filters, rule=None, load_error=None, missing_id=rule_id)), 404
    except svc.RuleError as exc:
        flash(str(exc), "error")
        return redirect(target, 303)
    except sqlite3.Error:
        logger.exception("Could not update rule %s", rule_id)
        flash(_SAVE_ERROR, "error")
        return redirect(target, 303)

    if not changed:
        state = "enabled" if request.form.get("enabled") == "1" else "disabled"
        flash(f"{name} was already {state}. Nothing changed.", "warning")
    elif request.form.get("enabled") == "1":
        flash(f"{name} is enabled. It will run the next time detection runs.", "success")
    else:
        flash(f"{name} is disabled. It is skipped the next time detection runs; "
              "existing alerts are kept.", "success")
    return redirect(target, 303)