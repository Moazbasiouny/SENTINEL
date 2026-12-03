
"""Database connection and initialization for SENTINEL."""

import sqlite3
from pathlib import Path

import click
from flask import current_app, g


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


def init_db():
    """Create database tables using the schema.sql file."""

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

    @app.cli.command("init-db")
    def init_db_command():
        """Initialize the SENTINEL database."""

        init_db()
        click.echo("SENTINEL database initialized successfully.")
