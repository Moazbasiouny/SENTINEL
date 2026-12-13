"""Demo/production configuration: debug off by default, errors logged, details not shown."""

import importlib.util
import logging
import re
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db

ROOT = Path(__file__).resolve().parents[1]


def _load_run():
    spec = importlib.util.spec_from_file_location("sentinel_run_module", ROOT / "run.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # must not start a server
    return module


@pytest.fixture(scope="module")
def run_module():
    return _load_run()


def test_debug_is_off_by_default(run_module):
    assert run_module.settings_from_env({}) == {"host": "127.0.0.1", "port": 5000, "debug": False}


@pytest.mark.parametrize("value", ["1", "true", "TRUE", "yes", "on", " On "])
def test_debug_can_be_switched_on(run_module, value):
    assert run_module.settings_from_env({"SENTINEL_DEBUG": value})["debug"] is True


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", "banana"])
def test_other_values_keep_debug_off(run_module, value):
    assert run_module.settings_from_env({"SENTINEL_DEBUG": value})["debug"] is False


def test_host_and_port_come_from_the_environment(run_module):
    s = run_module.settings_from_env({"SENTINEL_HOST": "0.0.0.0", "SENTINEL_PORT": "8080"})
    assert (s["host"], s["port"]) == ("0.0.0.0", 8080)


@pytest.mark.parametrize("port", ["abc", "0", "70000", "-1"])
def test_bad_port_is_rejected_with_a_clear_message(run_module, port):
    with pytest.raises(SystemExit) as info:
        run_module.settings_from_env({"SENTINEL_PORT": port})
    assert "SENTINEL_PORT" in str(info.value)


def test_run_py_never_hardcodes_debug_true():
    source = (ROOT / "run.py").read_text(encoding="utf-8")
    assert "debug=True" not in source
    assert "app.run(**settings_from_env())" in source


def test_importing_run_py_does_not_start_a_server(run_module):
    assert run_module.app.name == "app"


# ---- logging ------------------------------------------------------------------------------------

def test_logging_setup_is_idempotent(tmp_path):
    for _ in range(3):
        create_app(test_config={"DATABASE": str(tmp_path / "x.sqlite"), "TESTING": True})
    handlers = [h for h in logging.getLogger("app").handlers if getattr(h, "_sentinel_key", None) == "console"]
    assert len(handlers) == 1


def test_optional_log_file_is_written_once(tmp_path, monkeypatch):
    log = tmp_path / "sentinel.log"
    monkeypatch.setenv("SENTINEL_LOG_FILE", str(log))
    for _ in range(2):
        create_app(test_config={"DATABASE": str(tmp_path / "x.sqlite"), "TESTING": True})
    logging.getLogger("app.test").error("hello-log-file")
    for handler in logging.getLogger("app").handlers:
        handler.flush()
    assert log.read_text(encoding="utf-8").count("hello-log-file") == 1
    for handler in list(logging.getLogger("app").handlers):
        if getattr(handler, "_sentinel_key", None) == str(log):
            logging.getLogger("app").removeHandler(handler)
            handler.close()


# ---- errors are logged, never shown ---------------------------------------------------------------

SECRET = "Secret-Internal-Detail-12345"


@pytest.fixture
def app(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "e.sqlite"), "TESTING": True, "SECRET_KEY": "k"})
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    assert runner.invoke(args=["seed-db"]).exit_code == 0
    return app


def test_failed_detection_shows_a_generic_message_and_logs_the_details(app, monkeypatch, caplog):
    import app.routes.main as main_routes

    def boom(_db):
        raise RuntimeError(SECRET)

    monkeypatch.setattr(main_routes, "run_detection", boom)
    client = app.test_client()
    with caplog.at_level(logging.ERROR):
        response = client.post("/run-detection", follow_redirects=True)
    html = response.get_data(as_text=True)
    assert response.status_code == 200
    assert SECRET not in html and "RuntimeError" not in html
    assert "Detection could not be completed" in html
    assert any(SECRET in (r.exc_text or "") or SECRET in r.getMessage() for r in caplog.records)


def test_failed_detection_rolls_back_and_changes_nothing(app, monkeypatch):
    import app.routes.main as main_routes

    def boom(db):
        db.execute("UPDATE detection_rules SET enabled = 0")
        raise RuntimeError(SECRET)

    monkeypatch.setattr(main_routes, "run_detection", boom)
    app.test_client().post("/run-detection")
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM detection_rules WHERE enabled = 1").fetchone()[0] == 4


def test_unhandled_error_gives_generic_page_not_a_traceback(tmp_path):
    app = create_app(test_config={
        "DATABASE": str(tmp_path / "e.sqlite"), "TESTING": False, "PROPAGATE_EXCEPTIONS": False,
        "SECRET_KEY": "k",
    })
    runner = app.test_cli_runner()
    runner.invoke(args=["init-db"])

    @app.route("/_boom")
    def boom():
        raise RuntimeError(SECRET)

    response = app.test_client().get("/_boom")
    html = response.get_data(as_text=True)
    assert response.status_code == 500
    assert SECRET not in html and "Traceback" not in html and "RuntimeError" not in html
    assert "Something went wrong" in html
    assert response.headers["Cache-Control"] == "no-store"
    assert 'href="/"' in html


def test_unhandled_error_is_written_to_the_log(tmp_path, caplog):
    app = create_app(test_config={
        "DATABASE": str(tmp_path / "e.sqlite"), "TESTING": False, "PROPAGATE_EXCEPTIONS": False,
        "SECRET_KEY": "k",
    })
    app.test_cli_runner().invoke(args=["init-db"])

    @app.route("/_boom")
    def boom():
        raise RuntimeError(SECRET)

    with caplog.at_level(logging.ERROR):
        app.test_client().get("/_boom")
    assert SECRET in caplog.text
