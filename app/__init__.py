
"""SENTINEL application package."""

import os
import secrets

from flask import Flask, jsonify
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

    # Register database functions and commands.
    db.init_app(app)

    from app.database import seed
    seed.init_app(app)

    # Register application routes.
    _register_blueprints(app)

    return app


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

    from app.routes.main import bp as main_bp

    app.register_blueprint(main_bp)

    @app.get("/health")
    def health():
        return jsonify(status="ok", app="SENTINEL")
