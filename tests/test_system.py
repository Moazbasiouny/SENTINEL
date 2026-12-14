
import tempfile
import unittest
from pathlib import Path

from app import create_app
from app.database.db import init_db, get_db
from app.database.seed import seed_database


class TestSentinelSystem(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.db_path = Path(self.temp_dir.name) / "system_test.sqlite"

        self.app = create_app(test_config={
            "TESTING": True,
            "SECRET_KEY": "system-test-secret",
            "DATABASE": str(self.db_path),
        })

        self.client = self.app.test_client()

        with self.app.app_context():
            init_db()
            seed_database()

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_complete_security_investigation_workflow(self):

        # Step 1: Upload CSV file
        csv_path = (
            Path(__file__).resolve().parents[1]
            / "app"
            / "database"
            / "sample_security_events.csv"
        )

        with open(csv_path, "rb") as csv_file:
            upload_response = self.client.post(
                "/ingestion/upload",
                data={
                    "file": (csv_file, "system_test_sample.csv")
                },
                content_type="multipart/form-data",
                follow_redirects=True
            )

        self.assertEqual(upload_response.status_code, 200)

        # Step 2: Verify event ingestion
        with self.app.app_context():
            db = get_db()

            batch = db.execute("""
                SELECT id, status, rows_accepted
                FROM ingestion_batches
                WHERE source_name = 'system_test_sample.csv'
            """).fetchone()

            self.assertIsNotNone(batch)
            self.assertEqual(batch["status"], "completed")
            self.assertGreater(batch["rows_accepted"], 0)

            event_count = db.execute("""
                SELECT COUNT(*)
                FROM security_events
                WHERE batch_id = ?
            """, (batch["id"],)).fetchone()[0]

            self.assertEqual(event_count, batch["rows_accepted"])

        # Step 3: Run threat detection
        detection_response = self.client.post(
            "/run-detection",
            data={"next": "alerts"},
            follow_redirects=True
        )

        self.assertEqual(detection_response.status_code, 200)

        # Step 4: Verify generated security alert
        with self.app.app_context():
            db = get_db()

            alert = db.execute("""
                SELECT id, rule_id, status
                FROM alerts
                WHERE rule_id = 'SNT-1001'
            """).fetchone()

            self.assertIsNotNone(alert)

            alert_id = alert["id"]

        # Step 5: Create an incident from the generated alert
        incident_response = self.client.post(
            "/incidents",
            data={
                "alert_id": str(alert_id),
                "title": "System Test Security Incident",
                "summary": "Investigation of repeated failed login attempts.",
                "severity": "high",
                "assigned_to": "System Test Analyst",
                "analyst": "System Test Analyst"
            },
            follow_redirects=True
        )

        self.assertEqual(incident_response.status_code, 200)

        # Step 6: Verify the complete incident workflow
        with self.app.app_context():
            db = get_db()

            incident = db.execute("""
                SELECT id, status, assigned_to
                FROM incidents
                WHERE title = 'System Test Security Incident'
            """).fetchone()

            self.assertIsNotNone(incident)
            self.assertEqual(incident["status"], "new")
            self.assertEqual(
                incident["assigned_to"],
                "System Test Analyst"
            )

            link = db.execute("""
                SELECT COUNT(*)
                FROM incident_alerts
                WHERE incident_id = ? AND alert_id = ?
            """, (incident["id"], alert_id)).fetchone()[0]

            self.assertEqual(link, 1)

            updated_alert = db.execute("""
                SELECT status
                FROM alerts
                WHERE id = ?
            """, (alert_id,)).fetchone()

            self.assertEqual(updated_alert["status"], "triaged")

            timeline = db.execute("""
                SELECT COUNT(*)
                FROM incident_notes
                WHERE incident_id = ?
            """, (incident["id"],)).fetchone()[0]

            self.assertGreater(timeline, 0)

        # Step 7: Verify incident details page
        detail_response = self.client.get(
            f"/incidents/{incident['id']}"
        )

        self.assertEqual(detail_response.status_code, 200)


if __name__ == "__main__":
    unittest.main()
