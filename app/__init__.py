
"""SENTINEL application package."""

import logging
import os
import secrets
from logging.handlers import RotatingFileHandler

from flask import Flask, jsonify, make_response, render_template
from flask.config import Config

from app.database import db


def create_app(config_object="app.config.Config", test_config=None):
    """Create and configure a SENTINEL Flask application."""

    app = Flask(__name__, instance_relative_config=True)

    # Set safe default configuration.
    app.config.from_mapping(
        SECRET_KEY=os.environ.get("SENTINEL_SECRET_KEY")
        or secrets.token_hex(32),
        DATABASE=os.path.join(app.instance_path, "sentinel.sqlite"),
    )

    # Load application configuration.
    if config_object is not None:
        _load_config_object(app, config_object)

    # Apply test configuration.
    if test_config is not None:
        app.config.from_mapping(test_config)

    # Ensure the instance folder exists.
    os.makedirs(app.instance_path, exist_ok=True)

    _configure_logging()

    # Register database functions and commands.
    db.init_app(app)

    from app.database import seed
    seed.init_app(app)

    # Register application routes.
    _register_blueprints(app)

    @app.errorhandler(500)
    def internal_error(_error):
        """Unhandled errors: a generic page for the user, the details in the log.

        Flask has already logged the traceback by the time this runs.
        """

        response = make_response(render_template("error.html"), 500)
        response.headers["Cache-Control"] = "no-store"
        return response

    return app


def _configure_logging():
    """Send the application's log records to the console, and optionally to a file.

    * ``SENTINEL_LOG_LEVEL``  DEBUG, INFO (default), WARNING, ERROR
    * ``SENTINEL_LOG_FILE``   also write to this file (rotating, UTF-8)

    Safe to call repeatedly (every ``create_app``): handlers are added only once.
    """

    logger = logging.getLogger("app")
    level = getattr(logging, os.environ.get("SENTINEL_LOG_LEVEL", "INFO").strip().upper(), logging.INFO)
    logger.setLevel(level)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")

    def has(kind, key=None):
        return any(
            isinstance(h, kind) and getattr(h, "_sentinel_key", None) == key for h in logger.handlers
        )

    if not has(logging.StreamHandler, "console"):
        console = logging.StreamHandler()
        console._sentinel_key = "console"
        console.setFormatter(formatter)
        logger.addHandler(console)

    path = os.environ.get("SENTINEL_LOG_FILE", "").strip()
    if path and not has(RotatingFileHandler, path):
        handler = RotatingFileHandler(path, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
        handler._sentinel_key = path
        handler.setFormatter(formatter)
        logger.addHandler(handler)


def _load_config_object(app, config_object):
    """Load configuration without overwriting defaults with empty values."""

    loader = Config(app.root_path)
    loader.from_object(config_object)

    for key, value in loader.items():
        if value is None:
            continue

        if isinstance(value, str) and not value.strip():
            continue

        app.config[key] = value


def _register_blueprints(app):
    """Register application routes."""

    from app.routes.events import bp as events_bp
    from app.routes.incidents import bp as incidents_bp
    from app.routes.ingestion import bp as ingestion_bp
    from app.routes.main import bp as main_bp
    from app.routes.rules import bp as rules_bp
    from app.routes.intel import bp as intel_bp
    from app.routes.reports import bp as reports_bp

    app.register_blueprint(main_bp)
    app.register_blueprint(ingestion_bp)
    app.register_blueprint(events_bp)
    app.register_blueprint(incidents_bp)
    app.register_blueprint(rules_bp)
    app.register_blueprint(intel_bp)
    app.register_blueprint(reports_bp)

    @app.get("/health")
    def health():
        return jsonify(status="ok", app="SENTINEL")
