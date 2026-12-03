
"""Configuration settings for SENTINEL."""

import os


class Config:
    """Default application configuration."""

    SECRET_KEY = os.environ.get("SENTINEL_SECRET_KEY")
    DATABASE = os.environ.get("SENTINEL_DATABASE")

    DEBUG = False
    TESTING = False
