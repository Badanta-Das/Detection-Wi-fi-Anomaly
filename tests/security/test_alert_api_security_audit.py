"""
Stage E Security Audit Test Suite:
API Input Validation, SQL Injection Resistance, Boundary Handling, and Immutability Enforcement.
"""

import os
import unittest
import tempfile
import json
from src.dashboard.database import DatabaseManager
from src.alerts.alert_manager import AlertManager
from src.alerts.alert_lifecycle import InvalidLifecycleTransitionError
from src.dashboard.app import create_app
from src.dashboard.state_manager import DashboardStateManager


class TestAlertAPISecurityAudit(unittest.TestCase):
    """Rigorous security, adversarial, and injection audit for Alert Management subsystem."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "security_audit.db")
        self.db = DatabaseManager(self.db_path)
        self.alert_mgr = AlertManager(self.db)

        # Seed valid event and alert for testing
        self.event_id = "EVT-SEC-001"
        self.db.insert_event({
            "event_id": self.event_id,
            "session_id": "SESS-SEC",
            "timestamp": 1700000000.0,
            "capture_source": "WIFI_80211",
            "detector_name": "AWID3_DualDetector",
            "anomaly_score": -0.15,
            "decision": "ATTACK_ALERT",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "forensic_reason": "High-confidence deauth flooding attack pattern.",
            "transmitter": "00:14:6c:7e:40:80",
            "evidence": {
                "channel_disrupted": True,
                "deauth_flag": True,
                "channel_state": "DEAUTH_FLOOD"
            },
            "is_suppressed": 0
        })
        self.alert = self.alert_mgr.ingest_event_as_alert(self.event_id)
        self.alert_id = self.alert["alert_id"]

        # Configure Flask test client
        self.app = create_app()
        self.app.config["TESTING"] = True
        self.app.db_manager = self.db
        self.app.state_manager = DashboardStateManager(db_manager=self.db)
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    # =========================================================================
    # 1. SQL INJECTION AUDIT
    # =========================================================================

    def test_sql_injection_in_alert_id(self):
        """Attempts SQL injection via URL path parameter in alert endpoints."""
        injection_payloads = [
            "' OR '1'='1",
            "ALT-001'; DROP TABLE alert_management; --",
            "UNION SELECT * FROM sqlite_master --",
            "../../../etc/passwd",
            "' UNION SELECT 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28 --"
        ]
        for inj in injection_payloads:
            # 1. Alert detail endpoint
            res = self.client.get(f"/api/alerts/{inj}")
            self.assertIn(res.status_code, [400, 404])

            # 2. Status update endpoint
            res_post = self.client.post(f"/api/alerts/{inj}/status", json={"status": "ACKNOWLEDGED"})
            self.assertIn(res_post.status_code, [400, 404])

            # 3. Severity override endpoint
            res_sev = self.client.post(f"/api/alerts/{inj}/severity", json={"severity": "HIGH", "reason": "Test"})
            self.assertIn(res_sev.status_code, [400, 404])

        # Verify table was NOT dropped
        with self.db.get_connection() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM alert_management").fetchone()[0]
            self.assertEqual(cnt, 1)

    def test_sql_injection_in_query_parameters(self):
        """Attempts SQL injection in queue filtering parameters."""
        inj_params = [
            {"status": "' OR 1=1 --"},
            {"severity": "'; DELETE FROM alert_management; --"},
            {"assignee": "' UNION SELECT * FROM users --"},
            {"search": "' OR 'a'='a"},
            {"sort_by": "status; DROP TABLE alert_notes; --"}
        ]
        for params in inj_params:
            res = self.client.get("/api/alerts", query_string=params)
            # Must return 200 with safe filtered results or 400 validation error
            self.assertIn(res.status_code, [200, 400])

        # Verify tables are intact
        with self.db.get_connection() as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM alert_management").fetchone()[0]
            self.assertEqual(cnt, 1)

    # =========================================================================
    # 2. BOUNDARY VALIDATION & PAYLOAD SANITIZATION
    # =========================================================================

    def test_missing_and_empty_payload_rejection(self):
        """Verifies strict 400 rejection for missing or empty JSON payloads."""
        # 1. Empty body to status update
        res = self.client.post(f"/api/alerts/{self.alert_id}/status", data="", content_type="application/json")
        self.assertEqual(res.status_code, 400)

        # 2. Empty JSON dict to status update
        res = self.client.post(f"/api/alerts/{self.alert_id}/status", json={})
        self.assertEqual(res.status_code, 400)

        # 3. Missing reason in severity override
        res = self.client.post(f"/api/alerts/{self.alert_id}/severity", json={"severity": "HIGH", "reason": "   "})
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertFalse(data["success"])
        self.assertIn("mandatory", data["error"].lower())

    def test_invalid_lifecycle_transition_rejection(self):
        """Verifies state machine rejects unauthorized transitions with 400."""
        # NEW cannot jump directly to RESOLVED without mandatory resolution notes
        res = self.client.post(f"/api/alerts/{self.alert_id}/status", json={"status": "RESOLVED"})
        self.assertEqual(res.status_code, 400)

        # Non-existent status name
        res = self.client.post(f"/api/alerts/{self.alert_id}/status", json={"status": "DESTROYED"})
        self.assertEqual(res.status_code, 400)

    def test_unregistered_analyst_assignment_rejection(self):
        """Verifies assignment to unregistered analyst is rejected with 400."""
        res = self.client.post(
            f"/api/alerts/{self.alert_id}/assign",
            json={"assigned_to": "Hacker_Eve", "assigned_by": "SOC Analyst"}
        )
        self.assertEqual(res.status_code, 400)
        data = res.get_json()
        self.assertFalse(data["success"])
        self.assertIn("not in the registered analysts roster", data["error"])

    def test_xss_and_html_injection_in_notes(self):
        """Verifies XSS and script payloads in notes are stored safely as text without executing."""
        xss_payload = "<script>alert('XSS')</script><img src=x onerror=alert(1)>"
        res = self.client.post(
            f"/api/alerts/{self.alert_id}/notes",
            json={"content": xss_payload, "author": "SOC Analyst"}
        )
        self.assertEqual(res.status_code, 201)

        # Fetch notes
        res_get = self.client.get(f"/api/alerts/{self.alert_id}/notes")
        self.assertEqual(res_get.status_code, 200)
        notes = res_get.get_json()["data"]
        self.assertEqual(len(notes), 1)
        # Content is stored raw in DB and escaped when rendered in UI
        self.assertEqual(notes[0]["content"], xss_payload)

    # =========================================================================
    # 3. DIRECT IMMUTABILITY & TAMPER TESTS
    # =========================================================================

    def test_database_trigger_immutability(self):
        """Verifies database-level triggers strictly block direct UPDATE/DELETE operations."""
        # 1. Attempt direct DELETE on operational alert
        with self.assertRaises(Exception):
            with self.db.get_connection() as conn:
                conn.execute("DELETE FROM alert_management WHERE alert_id = ?", (self.alert_id,))

        # 2. Add status history entry
        with self.db.get_connection() as conn:
            hist_row = conn.execute("SELECT history_id FROM alert_status_history WHERE alert_id = ?", (self.alert_id,)).fetchone()
            if hist_row:
                hid = hist_row["history_id"]
                with self.assertRaises(Exception):
                    conn.execute("DELETE FROM alert_status_history WHERE history_id = ?", (hid,))
                with self.assertRaises(Exception):
                    conn.execute("UPDATE alert_status_history SET reason = 'tampered' WHERE history_id = ?", (hid,))


if __name__ == "__main__":
    unittest.main()
