"""The topbar search must do what it says on every page."""

import re
from pathlib import Path

import pytest

from app import create_app


def _form(html):
    match = re.search(r'<form class="global-search".*?</form>', html, re.S)
    return match.group(0) if match else None


@pytest.fixture()
def client(tmp_path):
    app = create_app(test_config={"TESTING": True, "DATABASE": str(tmp_path / "s.db"), "SECRET_KEY": "k"})
    runner = app.test_cli_runner()
    assert runner.invoke(args=["init-db"]).exit_code == 0
    assert runner.invoke(args=["seed-db"]).exit_code == 0
    return app.test_client()


@pytest.mark.parametrize("path,action,word", [
    ("/events", "/events", "Search events"),
    ("/incidents", "/incidents", "Search incidents"),
    ("/rules", "/rules", "Search rules"),
    ("/threat-intel", "/threat-intel", "Search indicators"),
])
def test_list_pages_have_a_real_get_search_to_their_own_list(client, path, action, word):
    html = client.get(path).get_data(as_text=True)
    form = _form(html)
    assert form is not None
    assert 'method="get"' in form and f'action="{action}"' in form
    assert 'name="q"' in form and word in form
    assert 'data-search-mode="server"' in form


@pytest.mark.parametrize("path", ["/", "/alerts"])
def test_overview_and_alerts_keep_the_local_alert_filter(client, path):
    form = _form(client.get(path).get_data(as_text=True))
    assert 'data-search-mode="local"' in form
    assert "action=" not in form and 'name="q"' not in form
    assert "Filter alerts" in form


@pytest.mark.parametrize("path", ["/ingestion", "/reports"])
def test_pages_with_nothing_to_search_have_no_search_box(client, path):
    html = client.get(path).get_data(as_text=True)
    assert _form(html) is None
    assert 'id="global-search"' not in html


def test_search_box_keeps_other_filters_and_current_query_on_the_list(client):
    html = client.get("/events?q=admin&outcome=failure&sort=oldest&page=3").get_data(as_text=True)
    form = _form(html)
    assert 'value="admin"' in form
    assert '<input type="hidden" name="outcome" value="failure">' in form
    assert '<input type="hidden" name="sort" value="oldest">' in form
    assert 'name="page"' not in form  # a new search starts on page 1


def test_search_box_on_detail_pages_starts_a_clean_search(client):
    html = client.get("/rules/SNT-9999?q=zzz&severity=high").get_data(as_text=True)
    form = _form(html)
    assert form is not None
    assert 'action="/rules"' in form
    assert 'type="hidden"' not in form
    assert 'value="zzz"' not in form


def test_hostile_query_is_escaped_in_the_box(client):
    html = client.get('/incidents?q="><script>alert(1)</script>').get_data(as_text=True)
    assert "<script>alert(1)</script>" not in _form(html)


def test_submitting_the_topbar_form_really_filters_the_list(client):
    all_rules = client.get("/rules").get_data(as_text=True)
    filtered = client.get("/rules?q=SNT-1002").get_data(as_text=True)
    assert "SNT-1001" in all_rules and "SNT-1002" in all_rules
    assert "SNT-1002" in filtered
    assert "SNT-1001" not in filtered.split("<tbody", 1)[-1]


def test_threat_intel_search_finds_a_seeded_indicator(client):
    html = client.get("/threat-intel?q=198.51.100.25").get_data(as_text=True)
    body = html.split("<tbody", 1)[-1]
    assert "198.51.100.25" in body and "suspicious-example.test" not in body


def test_javascript_does_not_cancel_server_side_search_submit():
    js = Path(__file__).resolve().parents[1].joinpath("app/static/js/app.js").read_text(encoding="utf-8")
    block = js.split("function initGlobalSearch", 1)[1].split("/* Alerts table", 1)[0]
    assert "searchMode === 'local'" in block
    assert block.index("searchMode === 'local'") < block.index("preventDefault();\n        const target")


def test_a_new_search_never_carries_the_old_page_number(tmp_path):
    from pathlib import Path as P
    from app.database.db import get_db
    from app.services.ingestion import ingest_file

    app = create_app(test_config={"TESTING": True, "DATABASE": str(tmp_path / "p.db"), "SECRET_KEY": "k"})
    assert app.test_cli_runner().invoke(args=["init-db"]).exit_code == 0
    with app.app_context():
        ingest_file(get_db(), P(__file__).resolve().parents[1] / "app" / "database" / "demo_security_events.csv")
        get_db().commit()
    html = app.test_client().get("/events?per_page=25&page=3&q=10.").get_data(as_text=True)
    form = _form(html)
    assert 'name="per_page"' in form and 'name="page"' not in form
