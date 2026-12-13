"""Tests for Incident management (run: python -m pytest)."""

import html
import re
import sqlite3
from pathlib import Path

import pytest

from app import create_app
from app.database.db import get_db, init_db
from app.database.seed import seed_database
from app.services import incidents as svc
from app.services.detection import run_detection
from app.services.ingestion import ingest_file

SAMPLE = Path(__file__).resolve().parent.parent / "app" / "database" / "sample_security_events.csv"


def make_app(tmp_path, with_alerts=True):
    app = create_app(test_config={"DATABASE": str(tmp_path / "t.sqlite"), "TESTING": True,
                                  "SECRET_KEY": "test"})
    with app.app_context():
        init_db()
        seed_database()
        if with_alerts:
            db = get_db()
            ingest_file(db, SAMPLE)
            run_detection(db)
            db.commit()
    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


@pytest.fixture
def client(app):
    return app.test_client()


@pytest.fixture
def empty_app(tmp_path):
    return make_app(tmp_path, with_alerts=False)


@pytest.fixture
def empty_client(empty_app):
    return empty_app.test_client()


# ----------------------------------------------------------------------------- helpers

def sql(app, query, *params):
    with app.app_context():
        db = get_db()
        cur = db.execute(query, params)
        rows = cur.fetchall()
        db.commit()
        return rows


def scalar(app, query, *params):
    return sql(app, query, *params)[0][0]


def alert_ids(app):
    return [r[0] for r in sql(app, "SELECT id FROM alerts ORDER BY id")]


def create(client, alert_id=1, **overrides):
    data = {"alert_id": alert_id, "title": "Brute force on server-01", "summary": "Investigate login failures",
            "severity": "high", "assigned_to": "", "analyst": "Sara"}
    data.update(overrides)
    return client.post("/incidents", data=data)


def made(client, app, alert_id=1, **overrides):
    resp = create(client, alert_id, **overrides)
    assert resp.status_code == 303, resp.get_data(as_text=True)[:400]
    return int(resp.headers["Location"].split("/incidents/")[1].split("#")[0].split("?")[0])


def page(resp):
    return html.unescape(resp.get_data(as_text=True))


def post(client, incident_id, action, **data):
    return client.post(f"/incidents/{incident_id}/{action}", data=data)


def notes(app, incident_id):
    return [dict(r) for r in sql(app, "SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id", incident_id)]


def incident(app, incident_id):
    return dict(sql(app, "SELECT * FROM incidents WHERE id = ?", incident_id)[0])


def display_id(app, incident_id):
    row = incident(app, incident_id)
    return f"INC-{row['created_at'][:4]}-{incident_id:04d}"


# ----------------------------------------------------------------------------- list & navigation

def test_empty_list_state(empty_client):
    resp = empty_client.get("/incidents")
    body = page(resp)
    assert resp.status_code == 200
    assert "No incidents yet" in body
    assert 'href="/incidents/new"' in body
    assert "incident-table" not in body


def test_sidebar_link_is_real_and_active(client):
    body = client.get("/incidents").get_data(as_text=True)
    link = re.search(r'<a class="nav-link" href="/incidents"[^>]*>', body).group(0)
    assert 'aria-current="page"' in link and "data-planned" not in link
    for url in ("/", "/alerts", "/events", "/ingestion"):
        assert 'href="/incidents"' in client.get(url).get_data(as_text=True)


def test_other_pages_still_render(client):
    for url in ("/", "/alerts", "/events", "/ingestion", "/events/1"):
        assert client.get(url).status_code == 200, url


def test_list_shows_real_incident_data(app, client):
    iid = made(client, app, 1, assigned_to="Omar")
    body = page(client.get("/incidents"))
    assert display_id(app, iid) in body
    assert "Brute force on server-01" in body
    assert "Omar" in body and "Open" in body
    assert "Showing 1–1 of 1 incident" in body
    assert 'class="nav-badge">1<' in client.get("/incidents").get_data(as_text=True)


# ----------------------------------------------------------------------------- new-incident form

def test_new_form_prefills_from_the_alert(app, client):
    body = page(client.get("/incidents/new?alert=1"))
    row = sql(app, "SELECT severity, summary FROM alerts WHERE id = 1")[0]
    assert 'name="alert_id" value="1"' in body
    assert row["summary"] in body
    assert f'<option value="{row["severity"]}" selected>' in body


def test_new_form_without_alert_lists_only_unlinked_alerts(app, client):
    made(client, app, 1)
    body = page(client.get("/incidents/new"))
    assert "ALT-00001 ·" not in body
    assert "ALT-00002 ·" in body
    assert "Choose an alert" in body


def test_new_form_with_no_alerts_has_empty_state(empty_client):
    body = page(empty_client.get("/incidents/new"))
    assert "No alerts available" in body and 'href="/alerts"' in body


def test_new_form_unknown_alert_is_404(client):
    for value in ("99999", "abc"):
        resp = client.get(f"/incidents/new?alert={value}")
        assert resp.status_code == 404 if value == "99999" else resp.status_code in (200, 404)
    assert "does not exist" in page(client.get("/incidents/new?alert=99999"))


def test_new_form_for_linked_alert_points_to_its_incident(app, client):
    iid = made(client, app, 1)
    body = page(client.get("/incidents/new?alert=1"))
    assert "already has an incident" in body and f"/incidents/{iid}" in body


# ----------------------------------------------------------------------------- create

def test_create_stores_incident_link_and_history(app, client):
    resp = create(client, 1, assigned_to="Omar")
    assert resp.status_code == 303
    iid = int(re.search(r"/incidents/(\d+)", resp.headers["Location"]).group(1))

    row = incident(app, iid)
    assert (row["title"], row["severity"], row["status"], row["assigned_to"]) == (
        "Brute force on server-01", "high", "new", "Omar")
    assert row["closed_at"] is None and row["resolution"] is None

    link = sql(app, "SELECT * FROM incident_alerts WHERE incident_id = ?", iid)
    assert [(r["alert_id"], r["linked_by"]) for r in link] == [(1, "Sara")]

    history = notes(app, iid)
    assert [(n["note_type"], n["author"]) for n in history] == [("system", "Sara"), ("assignment", "Sara")]
    assert "Incident created from ALT-00001" in history[0]["body"]
    assert history[1]["body"] == "Assigned to Omar."
    assert all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", n["created_at"]) for n in history)


def test_create_redirects_to_the_detail_page_with_a_message(app, client):
    resp = create(client, 1)
    follow = client.get(resp.headers["Location"])
    assert "Incident created." in follow.get_data(as_text=True)


def test_create_acknowledges_a_new_alert_only(app, client):
    assert scalar(app, "SELECT status FROM alerts WHERE id = 1") == "new"
    made(client, app, 1)
    row = sql(app, "SELECT status, acknowledged_at FROM alerts WHERE id = 1")[0]
    assert row["status"] == "triaged" and row["acknowledged_at"]

    sql(app, "UPDATE alerts SET status = 'false_positive', acknowledged_at = '2026-01-01T00:00:00Z' WHERE id = 2")
    made(client, app, 2)
    row = sql(app, "SELECT status, acknowledged_at FROM alerts WHERE id = 2")[0]
    assert (row["status"], row["acknowledged_at"]) == ("false_positive", "2026-01-01T00:00:00Z")


def test_duplicate_incident_from_the_same_alert_is_blocked(app, client):
    first = made(client, app, 1)
    resp = create(client, 1, title="Second try")
    body = page(resp)

    assert resp.status_code == 409
    assert "ALT-00001 is already part of an incident." in body
    assert f"/incidents/{first}" in body
    assert scalar(app, "SELECT COUNT(*) FROM incidents") == 1
    assert scalar(app, "SELECT COUNT(*) FROM incident_alerts") == 1


def test_unique_index_race_is_reported_as_duplicate(app, client, monkeypatch):
    """Both analysts pass the check; the unique index stops the second insert."""
    first = made(client, app, 1)
    calls = {"n": 0}

    def flaky(db, alert_id):
        calls["n"] += 1
        return None if calls["n"] == 1 else first

    monkeypatch.setattr(svc, "_existing_link", flaky)
    resp = create(client, 1)
    assert resp.status_code == 409
    assert scalar(app, "SELECT COUNT(*) FROM incidents") == 1


@pytest.mark.parametrize("overrides,message,field", [
    ({"title": ""}, "Title is required.", "n-title"),
    ({"title": "   "}, "Title is required.", "n-title"),
    ({"title": "x" * 201}, "Title must be at most 200 characters", "n-title"),
    ({"analyst": ""}, "Your name is required.", "n-analyst"),
    ({"analyst": "n" * 101}, "Your name must be at most 100 characters", "n-analyst"),
    ({"severity": "extreme"}, "Choose a severity", "n-sev"),
    ({"severity": ""}, "Choose a severity", "n-sev"),
    ({"assigned_to": "a" * 101}, "Assignee must be at most 100 characters", "n-owner"),
    ({"summary": "s" * 4001}, "Summary must be at most 4000 characters", "n-summary"),
    ({"alert_id": ""}, "Choose the alert", "n-alert"),
    ({"alert_id": "abc"}, "Choose the alert", "n-alert"),
    ({"alert_id": "-4"}, "Choose the alert", "n-alert"),
    ({"title": "bad\x00title"}, "invalid character", "n-title"),
])
def test_create_validation_messages(app, client, overrides, message, field):
    resp = create(client, overrides.pop("alert_id", 1), **overrides)
    body = page(resp)
    assert resp.status_code == 400
    assert message in body
    assert scalar(app, "SELECT COUNT(*) FROM incidents") == 0
    assert scalar(app, "SELECT status FROM alerts WHERE id = 1") == "new"      # nothing half-done


def test_create_with_unknown_alert_is_404_and_changes_nothing(app, client):
    resp = create(client, 99999)
    assert resp.status_code == 404
    assert "does not exist" in page(resp)
    assert scalar(app, "SELECT COUNT(*) FROM incidents") == 0


def test_create_keeps_typed_values_on_error(app, client):
    body = page(create(client, 1, title="", summary="keep me", assigned_to="Omar"))
    assert "keep me" in body and 'value="Omar"' in body and 'value="Sara"' in body


def test_failure_while_saving_rolls_everything_back(app, client):
    sql(app, """CREATE TRIGGER fail_note BEFORE INSERT ON incident_notes
                BEGIN SELECT RAISE(ABORT, 'simulated'); END""")
    resp = create(client, 1)
    assert resp.status_code == 500
    assert "Nothing was changed" in page(resp) and "simulated" not in page(resp)
    assert scalar(app, "SELECT COUNT(*) FROM incidents") == 0
    assert scalar(app, "SELECT COUNT(*) FROM incident_alerts") == 0
    assert scalar(app, "SELECT status FROM alerts WHERE id = 1") == "new"


def test_analyst_name_is_remembered_for_the_next_form(app, client):
    made(client, app, 1, analyst="Nour")
    assert 'value="Nour"' in client.get("/incidents/new?alert=2").get_data(as_text=True)


def test_script_text_is_escaped_everywhere(app, client):
    iid = made(client, app, 1, title="<script>alert(1)</script>", summary="<img src=x onerror=1>")
    post(client, iid, "notes", analyst="<b>me</b>", body="<script>alert(2)</script>")
    for url in (f"/incidents/{iid}", "/incidents"):
        raw = client.get(url).get_data(as_text=True)
        assert "<script>alert" not in raw and "<img src=x" not in raw and "<b>me</b>" not in raw


# ----------------------------------------------------------------------------- detail

def test_detail_shows_alerts_events_and_history_from_the_database(app, client):
    iid = made(client, app, 1)
    body = page(client.get(f"/incidents/{iid}"))

    assert display_id(app, iid) in body and "Brute force on server-01" in body
    assert "ALT-00001" in body
    expected_events = scalar(app, "SELECT COUNT(DISTINCT event_id) FROM alert_events WHERE alert_id = 1")
    assert f"{expected_events} total" in body
    ids = [int(i) for i in re.findall(r'aria-label="Open event (\d+)"', body)]
    assert sorted(ids) == sorted(r[0] for r in sql(app, "SELECT event_id FROM alert_events WHERE alert_id = 1"))
    assert "Incident created from ALT-00001" in body and "Sara" in body
    assert "Linked alerts" in body and "Related events" in body


def test_detail_unknown_and_invalid_ids(client):
    assert client.get("/incidents/9999").status_code == 404
    assert "Incident not found" in page(client.get("/incidents/9999"))
    assert client.get("/incidents/abc").status_code == 404
    assert client.get("/incidents/0").status_code == 404


def test_detail_event_links_open_the_event_page(app, client):
    iid = made(client, app, 1)
    link = re.search(r'href="(/events/\d+)"', client.get(f"/incidents/{iid}").get_data(as_text=True)).group(1)
    assert client.get(link).status_code == 200


def test_actions_on_unknown_incident_are_404(client):
    for action, data in (("status", {"status": "in_progress", "analyst": "x"}), ("assign", {"analyst": "x"}),
                         ("notes", {"analyst": "x", "body": "y"}), ("alerts", {"analyst": "x", "alert_id": "1"})):
        assert client.post(f"/incidents/777/{action}", data=data).status_code == 404


# ----------------------------------------------------------------------------- status workflow

def test_status_workflow_open_to_in_progress_to_resolved(app, client):
    iid = made(client, app, 1)

    resp = post(client, iid, "status", status="in_progress", analyst="Omar", comment="Looking at auth logs")
    assert resp.status_code == 303
    assert incident(app, iid)["status"] == "investigating"
    last = notes(app, iid)[-1]
    assert last["note_type"] == "status_change" and last["author"] == "Omar"
    assert last["body"] == "Status changed from Open to In progress.\nLooking at auth logs"

    resp = post(client, iid, "status", status="resolved", resolution="true_positive", analyst="Omar")
    assert resp.status_code == 303
    row = incident(app, iid)
    assert (row["status"], row["resolution"]) == ("closed", "true_positive")
    assert row["closed_at"] and row["closed_at"] >= row["created_at"]
    assert notes(app, iid)[-1]["body"] == "Status changed from In progress to Resolved. Resolution: True positive."

    body = page(client.get(f"/incidents/{iid}"))
    assert "Resolved" in body and "True positive" in body


def test_open_can_be_resolved_directly_and_reopened(app, client):
    iid = made(client, app, 1)
    post(client, iid, "status", status="resolved", resolution="false_positive", analyst="Sara")
    assert incident(app, iid)["status"] == "closed"

    post(client, iid, "status", status="open", analyst="Sara", comment="New evidence")
    row = incident(app, iid)
    assert (row["status"], row["resolution"], row["closed_at"]) == ("new", None, None)
    assert "Status changed from Resolved to Open." in notes(app, iid)[-1]["body"]


def test_resolving_requires_a_resolution(app, client):
    iid = made(client, app, 1)
    for value in ("", "maybe"):
        resp = post(client, iid, "status", status="resolved", resolution=value, analyst="Sara")
        assert resp.status_code == 400
        assert "Choose how the incident was resolved." in page(resp)
    assert incident(app, iid)["status"] == "new"
    assert len(notes(app, iid)) == 1


@pytest.mark.parametrize("data,message", [
    ({"status": "bogus", "analyst": "Sara"}, "Choose a status"),
    ({"status": "", "analyst": "Sara"}, "Choose a status"),
    ({"status": "in_progress", "analyst": ""}, "Your name is required."),
    ({"status": "in_progress", "analyst": "Sara", "comment": "c" * 3001}, "Comment must be at most 3000"),
    ({"status": "open", "analyst": "Sara"}, "already Open"),
])
def test_status_validation(app, client, data, message):
    iid = made(client, app, 1)
    resp = post(client, iid, "status", **data)
    assert resp.status_code == 400 and message in page(resp)
    assert incident(app, iid)["status"] == "new" and len(notes(app, iid)) == 1


def test_contained_incidents_are_displayed_and_can_be_moved(app, client):
    iid = made(client, app, 1)
    sql(app, "UPDATE incidents SET status = 'contained' WHERE id = ?", iid)
    assert "Contained" in page(client.get(f"/incidents/{iid}"))
    assert "Contained" in page(client.get("/incidents?status=contained"))
    assert post(client, iid, "status", status="in_progress", analyst="Sara").status_code == 303
    assert "from Contained to In progress" in notes(app, iid)[-1]["body"]


def test_resolving_an_incident_does_not_change_its_alerts(app, client):
    iid = made(client, app, 1)
    before = [tuple(r) for r in sql(app, "SELECT id, status, acknowledged_at, updated_at FROM alerts ORDER BY id")]
    post(client, iid, "status", status="resolved", resolution="true_positive", analyst="Sara")
    post(client, iid, "status", status="open", analyst="Sara")
    after = [tuple(r) for r in sql(app, "SELECT id, status, acknowledged_at, updated_at FROM alerts ORDER BY id")]
    assert before == after


def test_status_change_and_note_are_saved_together(app, client):
    iid = made(client, app, 1)
    sql(app, """CREATE TRIGGER fail_note2 BEFORE INSERT ON incident_notes
                WHEN NEW.note_type = 'status_change' BEGIN SELECT RAISE(ABORT, 'simulated'); END""")
    resp = post(client, iid, "status", status="in_progress", analyst="Sara")
    assert resp.status_code == 500
    assert incident(app, iid)["status"] == "new"


# ----------------------------------------------------------------------------- assignment

def test_assign_reassign_and_unassign_are_recorded(app, client):
    iid = made(client, app, 1)
    assert post(client, iid, "assign", assigned_to="Omar", analyst="Sara").status_code == 303
    assert incident(app, iid)["assigned_to"] == "Omar"
    assert notes(app, iid)[-1]["body"] == "Assigned to Omar." and notes(app, iid)[-1]["note_type"] == "assignment"

    post(client, iid, "assign", assigned_to="Layla", analyst="Sara")
    assert notes(app, iid)[-1]["body"] == "Reassigned from Omar to Layla."

    post(client, iid, "assign", assigned_to="", analyst="Sara")
    row = incident(app, iid)
    assert row["assigned_to"] is None
    assert notes(app, iid)[-1]["body"] == "Unassigned (was Layla)."


@pytest.mark.parametrize("data,message", [
    ({"assigned_to": "x" * 101, "analyst": "Sara"}, "Assignee must be at most 100"),
    ({"assigned_to": "Omar", "analyst": ""}, "Your name is required."),
    ({"assigned_to": "", "analyst": "Sara"}, "already unassigned"),
])
def test_assign_validation(app, client, data, message):
    iid = made(client, app, 1)
    resp = post(client, iid, "assign", **data)
    assert resp.status_code == 400 and message in page(resp)
    assert incident(app, iid)["assigned_to"] is None


def test_assigning_the_same_person_is_rejected(app, client):
    iid = made(client, app, 1, assigned_to="Omar")
    resp = post(client, iid, "assign", assigned_to="Omar", analyst="Sara")
    assert resp.status_code == 400 and "already assigned to that person" in page(resp)


# ----------------------------------------------------------------------------- notes

def test_add_note_is_stored_with_author_and_timestamp(app, client):
    iid = made(client, app, 1)
    assert post(client, iid, "notes", analyst="Omar", body="Checked the firewall.\nNothing else.").status_code == 303
    note = notes(app, iid)[-1]
    assert (note["note_type"], note["author"], note["body"]) == ("comment", "Omar", "Checked the firewall.\nNothing else.")
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", note["created_at"])
    body = page(client.get(f"/incidents/{iid}"))
    assert "Checked the firewall." in body and "Omar" in body and note["created_at"][:10] in body


def test_notes_are_listed_newest_first(app, client):
    iid = made(client, app, 1)
    for text in ("first note", "second note"):
        post(client, iid, "notes", analyst="Sara", body=text)
    body = page(client.get(f"/incidents/{iid}"))
    assert body.index("second note") < body.index("first note") < body.index("Incident created from")


@pytest.mark.parametrize("data,message", [
    ({"analyst": "Sara", "body": ""}, "Note is required."),
    ({"analyst": "Sara", "body": "   \n "}, "Note is required."),
    ({"analyst": "", "body": "text"}, "Your name is required."),
    ({"analyst": "Sara", "body": "n" * 4001}, "Note must be at most 4000"),
])
def test_note_validation(app, client, data, message):
    iid = made(client, app, 1)
    resp = post(client, iid, "notes", **data)
    assert resp.status_code == 400 and message in page(resp)
    assert len(notes(app, iid)) == 1


def test_invalid_note_keeps_the_typed_text(app, client):
    iid = made(client, app, 1)
    body = page(post(client, iid, "notes", analyst="", body="my long thought"))
    assert "my long thought" in body


def test_notes_cannot_be_edited_in_the_database(app, client):
    iid = made(client, app, 1)
    with app.app_context():
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            get_db().execute("UPDATE incident_notes SET body = 'changed' WHERE incident_id = ?", (iid,))


# ----------------------------------------------------------------------------- linking more alerts

def test_link_another_alert(app, client):
    iid = made(client, app, 1)
    assert post(client, iid, "alerts", alert_id="2", analyst="Omar").status_code == 303
    assert scalar(app, "SELECT COUNT(*) FROM incident_alerts WHERE incident_id = ?", iid) == 2
    assert "Linked ALT-00002 to the incident." in notes(app, iid)[-1]["body"]
    assert scalar(app, "SELECT status FROM alerts WHERE id = 2") == "triaged"
    body = page(client.get(f"/incidents/{iid}"))
    assert "ALT-00002" in body and "2 alerts in this incident" in body


def test_an_alert_cannot_join_two_incidents(app, client):
    one = made(client, app, 1)
    two = made(client, app, 2)
    resp = post(client, two, "alerts", alert_id="1", analyst="Sara")
    assert resp.status_code == 409
    assert f"/incidents/{one}" in page(resp) and "already part of an incident" in page(resp)
    assert scalar(app, "SELECT COUNT(*) FROM incident_alerts WHERE incident_id = ?", two) == 1


def test_cannot_link_to_a_resolved_incident(app, client):
    iid = made(client, app, 1)
    post(client, iid, "status", status="resolved", resolution="duplicate", analyst="Sara")
    resp = post(client, iid, "alerts", alert_id="2", analyst="Sara")
    assert resp.status_code == 400 and "Reopen it" in page(resp)
    assert "Link another alert" not in page(client.get(f"/incidents/{iid}"))


@pytest.mark.parametrize("data,status,message", [
    ({"alert_id": "", "analyst": "Sara"}, 400, "Choose an alert to link."),
    ({"alert_id": "xyz", "analyst": "Sara"}, 400, "Choose an alert to link."),
    ({"alert_id": "2", "analyst": ""}, 400, "Your name is required."),
    ({"alert_id": "99999", "analyst": "Sara"}, 404, None),
])
def test_link_validation(app, client, data, status, message):
    iid = made(client, app, 1)
    resp = post(client, iid, "alerts", **data)
    assert resp.status_code == status
    if message:
        assert message in page(resp)
    assert scalar(app, "SELECT COUNT(*) FROM incident_alerts") == 1


# ----------------------------------------------------------------------------- search, filters, pagination

@pytest.fixture
def populated(app, client):
    ids = alert_ids(app)
    assert len(ids) >= 4
    a = made(client, app, ids[0], title="Alpha brute force", severity="critical", assigned_to="Omar")
    b = made(client, app, ids[1], title="Beta port scan", severity="low")
    c = made(client, app, ids[2], title="Gamma exfil", severity="medium", assigned_to="Layla")
    post(client, b, "status", status="in_progress", analyst="Sara")
    post(client, c, "status", status="resolved", resolution="benign_activity", analyst="Sara")
    return {"a": a, "b": b, "c": c, "alerts": ids}


def shown(resp):
    return re.findall(r'aria-label="Open incident (INC-[\d-]+)"', resp.get_data(as_text=True))


def test_search_by_title_owner_and_summary(app, client, populated):
    assert len(shown(client.get("/incidents?q=beta"))) == 1
    assert len(shown(client.get("/incidents?q=layla"))) == 1
    assert len(shown(client.get("/incidents?q=Investigate"))) == 3          # summary text


@pytest.mark.parametrize("fmt", ["{id}", "inc-{id:04d}", "INC-{year}-{id:04d}"])
def test_search_by_incident_id(app, client, populated, fmt):
    year = incident(app, populated["a"])["created_at"][:4]
    resp = client.get("/incidents", query_string={"q": fmt.format(id=populated["a"], year=year)})
    if fmt == "{id}":          # a bare number is also a text search, so other rows may match too
        assert display_id(app, populated["a"]) in shown(resp)
    else:
        assert shown(resp) == [display_id(app, populated["a"])]


def test_search_by_linked_alert_fields(app, client, populated):
    src = scalar(app, "SELECT src_ip FROM alerts WHERE id = ?", populated["alerts"][0])
    if src:
        assert display_id(app, populated["a"]) in shown(client.get("/incidents", query_string={"q": src}))


def test_search_wildcards_are_literal(client, populated):
    assert shown(client.get("/incidents?q=%25")) == []
    assert shown(client.get("/incidents?q=_")) == []


def test_status_filter(client, populated):
    assert len(shown(client.get("/incidents?status=open"))) == 1
    assert len(shown(client.get("/incidents?status=in_progress"))) == 1
    assert len(shown(client.get("/incidents?status=resolved"))) == 1


def test_severity_and_assignee_filters(client, populated):
    assert len(shown(client.get("/incidents?severity=critical"))) == 1
    assert len(shown(client.get("/incidents?assignee=Omar"))) == 1
    assert len(shown(client.get(f"/incidents?assignee={svc.UNASSIGNED}"))) == 1
    assert len(shown(client.get("/incidents?assignee=Nobody"))) == 0


def test_filters_combine_and_empty_result_state(client, populated):
    assert len(shown(client.get("/incidents?severity=critical&status=open"))) == 1
    resp = client.get("/incidents?severity=critical&status=resolved")
    body = page(resp)
    assert shown(resp) == [] and "No matching incidents" in body and "Reset" in body


def test_sort_by_severity(app, client, populated):
    order = shown(client.get("/incidents?sort=severity"))
    assert order[0] == display_id(app, populated["a"])           # critical first
    assert order[-1] == display_id(app, populated["b"])          # low last


def test_filter_form_keeps_values(client, populated):
    body = client.get("/incidents?q=alpha&status=open&severity=critical").get_data(as_text=True)
    assert 'value="alpha"' in body
    assert re.search(r'<option value="open" selected>', body)
    assert re.search(r'<option value="critical" selected>', body)


@pytest.mark.parametrize("params,notice", [
    ({"status": "nope"}, "unknown status"), ({"severity": "huge"}, "unknown severity"),
    ({"sort": "random"}, "unknown sort"), ({"per_page": "9999"}, "unsupported page size"),
    ({"page": "abc"}, "invalid page number"), ({"assignee": "x" * 200}, "too long"),
])
def test_invalid_filters_are_ignored_with_a_notice(client, populated, params, notice):
    resp = client.get("/incidents", query_string=params)
    assert resp.status_code == 200 and notice in page(resp)
    assert len(shown(resp)) == 3


def test_pagination(app, client):
    sql(app, "INSERT INTO incidents (title, severity) " + " UNION ALL ".join(
        ["SELECT 'Bulk incident ' || n, 'low' FROM (SELECT %d AS n)" % n for n in range(1, 61)]).replace(
        "INSERT INTO incidents (title, severity) SELECT", "INSERT INTO incidents (title, severity) SELECT", 1))
    assert scalar(app, "SELECT COUNT(*) FROM incidents") == 60

    seen = []
    for n in (1, 2, 3):
        resp = client.get(f"/incidents?page={n}")
        assert f"Page {n} of 3" in resp.get_data(as_text=True)
        seen += shown(resp)
    assert len(seen) == 60 == len(set(seen))
    body = client.get("/incidents?page=2").get_data(as_text=True)
    assert "Showing 26–50 of 60 incidents" in page(client.get("/incidents?page=2"))
    assert 'rel="prev"' in body and 'rel="next"' in body
    assert "Page 3 of 3" in client.get("/incidents?page=999").get_data(as_text=True)
    assert len(shown(client.get("/incidents?per_page=10"))) == 10


def test_pagination_links_keep_filters(app, client):
    sql(app, "INSERT INTO incidents (title, severity) " + " UNION ALL ".join(
        ["SELECT 'Bulk ' || %d, 'low'" % n for n in range(1, 31)]))
    body = client.get("/incidents?severity=low&per_page=10").get_data(as_text=True)
    nxt = re.search(r'href="([^"]+)" rel="next"', body).group(1)
    assert "severity=low" in nxt and "per_page=10" in nxt


# ----------------------------------------------------------------------------- integration with the rest of the app

def test_overview_counts_and_links_incidents(app, client):
    iid = made(client, app, 1)
    body = client.get("/").get_data(as_text=True)
    assert 'href="/incidents"' in body and "data-planned" not in body.split("All incidents")[0].rsplit("<a", 1)[1]
    assert "Brute force on server-01" in page(client.get("/"))
    post(client, iid, "status", status="resolved", resolution="true_positive", analyst="Sara")
    body = page(client.get("/"))                                            # resolved = no longer open
    assert "No open incidents" in body and "Other open incidents" not in body


def test_alerts_page_links_to_create_or_open_incident(app, client):
    body = page(client.get("/alerts"))
    assert 'href="/incidents/new?alert=1"' in body and "Create incident" in body
    iid = made(client, app, 1)
    body = page(client.get("/alerts"))
    assert f'href="/incidents/{iid}"' in body and display_id(app, iid) in body
    assert 'href="/incidents/new?alert=1"' not in body


def test_nothing_is_invented(app, client):
    """A fresh database shows no analyst names, notes or incidents."""
    body = page(client.get("/incidents"))
    assert "No incidents yet" in body
    assert scalar(app, "SELECT COUNT(*) FROM incidents") == 0
    assert scalar(app, "SELECT COUNT(*) FROM incident_notes") == 0


# ----------------------------------------------------------------------------- database errors

def test_database_error_on_list_is_reported_safely(client, monkeypatch):
    def boom(db, filters):
        raise sqlite3.OperationalError("disk I/O error /secret/db.sqlite")

    monkeypatch.setattr(svc, "list_incidents", boom)
    resp = client.get("/incidents")
    assert resp.status_code == 500
    assert "could not be loaded" in resp.get_data(as_text=True)
    assert "/secret" not in resp.get_data(as_text=True)


def test_database_error_on_detail_is_reported_safely(app, client, monkeypatch):
    iid = made(client, app, 1)
    monkeypatch.setattr(svc, "get_incident", lambda db, i: (_ for _ in ()).throw(sqlite3.DatabaseError("x")))
    resp = client.get(f"/incidents/{iid}")
    assert resp.status_code == 500 and "could not be loaded" in resp.get_data(as_text=True)


def test_missing_tables_do_not_leak_errors(tmp_path):
    app = create_app(test_config={"DATABASE": str(tmp_path / "blank.sqlite"), "TESTING": True, "SECRET_KEY": "k"})
    client = app.test_client()
    for url in ("/incidents", "/incidents/1", "/incidents/new?alert=1"):
        resp = client.get(url)
        assert resp.status_code == 500 and "Traceback" not in resp.get_data(as_text=True)


# ----------------------------------------------------------------------------- service layer

def test_parse_filters_defaults_and_args():
    f = svc.parse_filters({})
    assert f.as_args() == {} and f.active_count == 0 and f.notices == []
    f = svc.parse_filters({"q": " beta ", "status": "OPEN", "page": "3", "sort": "severity"})
    assert f.as_args() == {"q": "beta", "status": "open", "sort": "severity", "page": 3}
    assert f.as_args(page="") == {"q": "beta", "status": "open", "sort": "severity"}


def test_service_functions_work_without_flask(tmp_path):
    app = make_app(tmp_path)
    with app.app_context():
        db = get_db()
        iid = svc.create_incident(db, alert_id=1, title="T", summary="", severity="low",
                                  assigned_to="", analyst="Sara")
        svc.change_status(db, iid, "in_progress", "Sara")
        with pytest.raises(svc.DuplicateIncidentError) as info:
            svc.create_incident(db, alert_id=1, title="T2", summary="", severity="low", assigned_to="", analyst="x")
        assert info.value.incident_id == iid
        detail = svc.get_incident(db, iid)
        assert detail["status_label"] == "In progress" and len(detail["notes"]) == 2
        assert svc.get_incident(db, 9999) is None
        with pytest.raises(svc.IncidentNotFound):
            svc.add_note(db, 9999, "Sara", "x")