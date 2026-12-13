"""Run the SENTINEL application.

Normal use (also for demonstrations) runs without debug mode:

    python run.py

Development mode (auto-reload and the interactive debugger; only on your own
machine) is opt-in, either way:

    set SENTINEL_DEBUG=1 && python run.py          (Command Prompt)
    $env:SENTINEL_DEBUG = "1"; python run.py       (PowerShell)
    python -m flask --app app run --debug

Optional settings: SENTINEL_HOST (default 127.0.0.1), SENTINEL_PORT (default 5000).
"""

import os

from app import create_app

app = create_app()

_TRUE = {"1", "true", "yes", "on"}


def settings_from_env(environ=None):
    """Host, port and debug flag from the environment. Debug is off unless asked for."""

    environ = os.environ if environ is None else environ
    raw_port = (environ.get("SENTINEL_PORT") or "5000").strip()

    try:
        port = int(raw_port)
        if not 1 <= port <= 65535:
            raise ValueError
    except ValueError:
        raise SystemExit(f"SENTINEL_PORT must be a number from 1 to 65535, not {raw_port!r}.")

    return {
        "host": (environ.get("SENTINEL_HOST") or "127.0.0.1").strip(),
        "port": port,
        "debug": (environ.get("SENTINEL_DEBUG") or "").strip().lower() in _TRUE,
    }


if __name__ == "__main__":
    app.run(**settings_from_env())
