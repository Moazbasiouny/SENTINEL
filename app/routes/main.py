"""Main routes for the SENTINEL web application."""

from flask import Blueprint, render_template

bp = Blueprint("main", __name__)


@bp.get("/")
def dashboard():
    """Render the main dashboard."""
    return render_template("dashboard.html")