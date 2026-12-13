"""Configuration settings for SENTINEL."""

import os

# Policy value, not a measurement: the target for the Overview's "median time to
# acknowledge" KPI, in minutes. Change it here; nothing is stored in the database.
MTTA_TARGET_MINUTES = 15

# Largest CSV upload the Data Ingestion page accepts. Flask rejects bigger
# request bodies with HTTP 413 before reading them.
MAX_UPLOAD_MB = 10


class Config:
    """Default application configuration."""

    SECRET_KEY = os.environ.get("SENTINEL_SECRET_KEY")
    DATABASE = os.environ.get("SENTINEL_DATABASE")

    MTTA_TARGET_MINUTES = MTTA_TARGET_MINUTES
    MAX_CONTENT_LENGTH = MAX_UPLOAD_MB * 1024 * 1024

    DEBUG = False
    TESTING = False