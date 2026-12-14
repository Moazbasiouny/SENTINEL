
import unittest
import tempfile
import sqlite3

from pathlib import Path
from io import BytesIO

from app import create_app
from app.database.db import init_db


class TestCSVIngestionIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_sentinel.sqlite"

        self.app = create_app(test_config={
            "TESTING": True,
            "SECRET_KEY": "integration-test-secret",
            "DATABASE": str(self.db_path),
        })

        self.client = self.app.test_client()

        with self.app.app_context():
            init_db()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_csv_upload_and_event_storage(self):

        project_dir = Path(__file__).resolve().parents[1]

        csv_path = (
            project_dir
            / "app"
            / "database"
            / "demo_security_events.csv"
        )

        with csv_path.open("rb") as csv_file:
            response = self.client.post(
                "/ingestion/upload",
                data={
                    "file": (
                        BytesIO(csv_file.read()),
                        "demo_security_events.csv"
                    )
                },
                content_type="multipart/form-data",
                follow_redirects=True
            )

        # Verify successful upload workflow
        self.assertEqual(response.status_code, 200)

        # Verify batch and stored events in SQLite
        connection = sqlite3.connect(self.db_path)

        batch = connection.execute(
            "SELECT id, status, rows_accepted, rows_rejected "
            "FROM ingestion_batches"
        ).fetchone()

        self.assertIsNotNone(batch)
        self.assertIn(batch[1], ("completed", "completed_with_errors"))
        self.assertGreater(batch[2], 0)

        stored_events = connection.execute(
            "SELECT COUNT(*) FROM security_events WHERE batch_id = ?",
            (batch[0],)
        ).fetchone()[0]

        self.assertEqual(stored_events, batch[2])

        connection.close()

        # Verify events page can read the imported data
        events_response = self.client.get("/events")

        self.assertEqual(events_response.status_code, 200)


if __name__ == "__main__":
    unittest.main()

class TestDetectionIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_detection.sqlite"

        self.app = create_app(test_config={
            "TESTING": True,
            "SECRET_KEY": "integration-test-secret",
            "DATABASE": str(self.db_path),
        })

        self.client = self.app.test_client()

        from app.database.seed import seed_rules

        with self.app.app_context():
            init_db()

            from app.database.db import get_db
            db = get_db()
            seed_rules(db)
            db.commit()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_detection_creates_alert_from_failed_logins(self):

        from app.database.db import get_db

        with self.app.app_context():
            db = get_db()

            
            cursor = db.execute("""
               INSERT INTO ingestion_batches (
                    source_name, file_sha256, status,
                    rows_total, rows_accepted, rows_rejected,
                    started_at, completed_at
                )
                VALUES (?, ?, 'completed', 5, 5, 0, ?, ?)
            """, (
                "test_detection.csv",
                "a" * 64,
                "2026-12-14T12:00:00Z",
                "2026-12-14T12:00:00Z"
            ))


            batch_id = cursor.lastrowid

            for i in range(5):
                db.execute("""
                    INSERT INTO security_events (
                        batch_id, source_line, event_time,
                        log_source, event_type, outcome,
                        username, host, src_ip, raw_line
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    batch_id,
                    i + 1,
                    f"2026-12-14T12:0{i}:00Z",
                    "auth",
                    "auth.failed",
                    "failure",
                    "testuser",
                    "server01",
                    "192.0.2.10",
                    f"Failed login attempt {i + 1}"
                ))

            db.commit()

        # Run the actual detection route
        response = self.client.post(
            "/run-detection",
            data={"next": "alerts"},
            follow_redirects=True
        )

        self.assertEqual(response.status_code, 200)

        # Verify alert creation in SQLite
        with self.app.app_context():
            db = get_db()

            alert = db.execute("""
                SELECT rule_id, severity, username, event_count
                FROM alerts
                WHERE rule_id = 'SNT-1001'
            """).fetchone()

            self.assertIsNotNone(alert)
            self.assertEqual(alert["username"], "testuser")
            self.assertEqual(alert["event_count"], 5)

            linked_events = db.execute("""
                SELECT COUNT(*)
                FROM alert_events
                WHERE alert_id = (
                    SELECT id FROM alerts
                    WHERE rule_id = 'SNT-1001'
                )
            """).fetchone()[0]

            self.assertEqual(linked_events, 5)

        # Verify alert appears on the Alerts page
        alerts_response = self.client.get("/alerts")

        self.assertEqual(alerts_response.status_code, 200)
        self.assertIn(b"Repeated Failed Logins", alerts_response.data)

class TestIncidentIntegration(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.temp_dir.name) / "test_incident.sqlite"

        self.app = create_app(test_config={
            "TESTING": True,
            "SECRET_KEY": "integration-test-secret",
            "DATABASE": str(self.db_path),
        })

        self.client = self.app.test_client()

        from app.database.seed import seed_rules

        with self.app.app_context():
            init_db()
            from app.database.db import get_db

            db = get_db()
            seed_rules(db)
            db.commit()

            # Create a test alert
            cursor = db.execute("""
                INSERT INTO alerts (
                    rule_id, dedup_key, severity, risk_score,
                    risk_factors, summary, username,
                    event_count, first_event_time, last_event_time
                )
                VALUES (
                    'SNT-1001', 'integration-test-alert',
                    'high', 75, '["repeated_failed_logins"]',
                    'Repeated failed login attempts for testuser',
                    'testuser', 5,
                    '2026-12-14T12:00:00Z',
                    '2026-12-14T12:04:00Z'
                )
            """)

            self.alert_id = cursor.lastrowid
            db.commit()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_incident_creation_and_alert_linking(self):

        from app.database.db import get_db

        # Submit the Create Incident form
        response = self.client.post(
            "/incidents",
            data={
                "alert_id": str(self.alert_id),
                "title": "Repeated Failed Login Incident",
                "summary": "Investigation of repeated failed logins.",
                "severity": "high",
                "assigned_to": "Test Analyst",
                "analyst": "Test Analyst"
            },
            follow_redirects=True
        )

        self.assertEqual(response.status_code, 200)

        with self.app.app_context():
            db = get_db()

            # Verify incident creation
            incident = db.execute("""
                SELECT id, title, severity, status, assigned_to
                FROM incidents
                WHERE title = ?
            """, ("Repeated Failed Login Incident",)).fetchone()

            self.assertIsNotNone(incident)
            self.assertEqual(incident["status"], "new")
            self.assertEqual(incident["assigned_to"], "Test Analyst")

            incident_id = incident["id"]

            # Verify alert-incident relationship
            link = db.execute("""
                SELECT COUNT(*)
                FROM incident_alerts
                WHERE incident_id = ? AND alert_id = ?
            """, (incident_id, self.alert_id)).fetchone()[0]

            self.assertEqual(link, 1)

            # Verify alert acknowledgement
            alert = db.execute("""
                SELECT status, acknowledged_at
                FROM alerts
                WHERE id = ?
            """, (self.alert_id,)).fetchone()

            self.assertEqual(alert["status"], "triaged")
            self.assertIsNotNone(alert["acknowledged_at"])

            # Verify incident timeline
            notes = db.execute("""
                SELECT note_type, author, body
                FROM incident_notes
                WHERE incident_id = ?
            """, (incident_id,)).fetchall()

            self.assertTrue(any(
                note["note_type"] == "system"
                and "Incident created" in note["body"]
                for note in notes
            ))

            self.assertTrue(any(
                note["note_type"] == "assignment"
                and "Test Analyst" in note["body"]
                for note in notes
            ))

        # Verify incident details page
        detail_response = self.client.get(
            f"/incidents/{incident_id}"
        )

        self.assertEqual(detail_response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
