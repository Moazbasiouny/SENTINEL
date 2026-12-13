"""Database connection and initialization for SENTINEL."""

import os
import sqlite3
from pathlib import Path

import click
from flask import current_app, g, make_response, render_template, request

# Tables created by schema.sql. If none of them exist the database has never been
# initialised (a brand-new or empty file); see ``database_is_initialized``.
CORE_TABLES = (
    "ingestion_batches",
    "ingestion_errors",
    "security_events",
    "detection_rules",
    "threat_indicators",
    "alerts",
    "alert_events",
    "incidents",
    "incident_alerts",
    "incident_notes",
)


def get_db():
    """Get the database connection for the current application context."""

    if "db" not in g:
        g.db = sqlite3.connect(
            current_app.config["DATABASE"],
            detect_types=sqlite3.PARSE_DECLTYPES,
        )

        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(error=None):
    """Close the database connection when the application context ends."""

    db = g.pop("db", None)

    if db is not None:
        db.close()


def database_is_initialized():
    """True when the configured database already holds SENTINEL's tables.

    Read-only: a missing file is reported as "not initialised" without creating
    it, and nothing is ever written. A database that has some, but not all, of
    the tables counts as initialised (it is not this check's job to judge a
    damaged database; the pages report that through their normal error pages).
    """

    path = current_app.config["DATABASE"]

    if path != ":memory:" and not os.path.isfile(path):
        return False

    marks = ", ".join("?" for _ in CORE_TABLES)
    row = get_db().execute(
        f"SELECT 1 FROM sqlite_master WHERE type = 'table' AND name IN ({marks}) LIMIT 1",
        CORE_TABLES,
    ).fetchone()

    return row is not None


def init_db():
    """Create database tables using the schema.sql file.

    schema.sql only uses CREATE ... IF NOT EXISTS and never drops anything, so
    running this against an existing database keeps all of its data.
    """

    db = get_db()

    schema_path = (
        Path(current_app.root_path)
        / "database"
        / "schema.sql"
    )

    with schema_path.open("r", encoding="utf-8") as schema_file:
        db.executescript(schema_file.read())


def init_app(app):
    """Register database functions with the Flask application."""

    app.teardown_appcontext(close_db)

    @app.before_request
    def require_initialized_database():
        """Answer with a clear setup page, not a raw error, when nothing is set up yet.

        The status stays 500 (the contract the pages already had for an unreadable
        database); only the message changes. Nothing is created, written or seeded
        here: the person runs ``init-db``.
        """

        if request.endpoint in (None, "static", "health"):
            return None

        try:
            if database_is_initialized():
                return None
        except sqlite3.Error:
            # Unreadable or damaged file: the route's own error handling reports it.
            return None

        response = make_response(render_template("db_not_initialized.html"), 500)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.cli.command("init-db")
    def init_db_command():
        """Initialize the SENTINEL database (existing data is kept)."""

        already = database_is_initialized()
        init_db()
        click.echo("SENTINEL database initialized successfully.")

        if already:
            click.echo("The database already existed; its data was kept and nothing was reset.")