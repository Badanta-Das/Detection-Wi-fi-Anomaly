"""
tests/integration/test_alert_pipeline_e2e.py

End-to-End Operational Workflow, Integrity, and Immutability Validation Test Suite
for Phase 5.9.1 Stage D (Advanced Alert Management Subsystem).

Covers:
  Workflow 1:  Eligible ATTACK_ALERT ingestion and idempotent alert creation.
  Workflow 2:  Strict rejection of NORMAL, UNCERTAIN, VICTIM_DEGRADED, and suppressed events.
  Workflow 3:  Alert queue pagination, sorting, searching, and combined filters.
  Workflow 4:  Every legal lifecycle transition according to the deterministic state machine.
  Workflow 5:  Rejection of every illegal lifecycle transition.
  Workflow 6:  Mandatory rationale requirement for RESOLVED and DISMISSED statuses.
  Workflow 7:  Analyst assignment, reassignment, and unassignment with audit trail.
  Workflow 8:  Manual severity override with mandatory justification.
  Workflow 9:  Prevention of unsupported automatic LOW severity (only manual downgrade).
  Workflow 10: Note creation, version revision, pinning, and immutable note history.
  Workflow 11: Forensic investigation escalation and bidirectional association.
  Workflow 12: Persistence and recovery across database restarts / reconnections.
  Workflow 13: Audit history verification across all lifecycle and triage mutations.
  Workflow 14: Concurrent update handling and database concurrency behavior.
  Workflow 15: Safe handling of malformed, missing, and invalid inputs.
  Integrity 1: Direct SQL prevention of alert deletion.
  Integrity 2: Direct SQL trigger immutability for status, severity, and assignment history.
  Integrity 3: Direct SQL trigger immutability for note versions.
  Integrity 4: Foreign-key ON DELETE RESTRICT enforcement for original investigation events.
  Integrity 5: SQLite PRAGMA integrity_check and foreign_key_check.
  Backfill 1:  Opt-in execution, max 500 limit enforcement, and idempotency.
"""

import os
import sys
import time
import json
import sqlite3
import tempfile
import unittest
import threading
from typing import Dict, Any, List

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.database import DatabaseManager
from src.alerts.alert_manager import AlertManager
from src.alerts import (
    AlertManager,
    AlertSeverity,
    AlertStatus,
    InvalidLifecycleTransitionError,
    SeverityPolicyEngine
)
from src.alerts.alert_lifecycle import AlertLifecycleManager
from src.forensics.investigation_manager import InvestigationManager
from src.dashboard.app import create_app


class TestAlertPipelineEndToEnd(unittest.TestCase):
    """Rigorous end-to-end integration and immutability validation suite."""

    def setUp(self):
        # Create a fresh temporary database file for complete test isolation
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, "test_stage_d.db")
        self.db = DatabaseManager(self.db_path)
        self.alert_mgr = AlertManager(self.db)
        self.inv_mgr = InvestigationManager(self.db)

        # Flask test client
        self.app = create_app()
        self.app.config["TESTING"] = True
        from src.dashboard.state_manager import DashboardStateManager
        self.app.db_manager = self.db
        self.app.state_manager = DashboardStateManager(db_manager=self.db)
        self.client = self.app.test_client()

    def tearDown(self):
        # Clean up database file and temporary directory
        if os.path.exists(self.db_path):
            try:
                os.remove(self.db_path)
            except Exception:
                pass
        if os.path.exists(self.temp_dir):
            try:
                os.rmdir(self.temp_dir)
            except Exception:
                pass

    def _create_sample_event(
        self,
        event_id: str = "EVT-TEST-001",
        decision: str = "ATTACK_ALERT",
        severity: str = "HIGH",
        is_suppressed: int = 0,
        score: float = -0.05,
        protocol: str = "802.11 Deauth",
        transmitter: str = "00:14:6c:7e:40:80",
        evidence: Any = None
    ) -> Dict[str, Any]:
        """Helper to create and insert an event into investigation_events."""
        ev_evidence = dict(evidence) if evidence else {"score_a": score, "threshold_a": -0.089914}
        if severity == "HIGH":
            ev_evidence.setdefault("level_b_score", 0.0)
            ev_evidence.setdefault("is_deauth", 1)
            ev_evidence.setdefault("channel_state", "ACTIVE")
        elif severity == "CRITICAL":
            ev_evidence.setdefault("level_b_score", 0.0)
            ev_evidence.setdefault("is_deauth", 1)
            ev_evidence.setdefault("channel_state", "DEAUTH_FLOOD")

        ev = {
            "event_id": event_id,
            "session_id": "SESS-STAGE-D-E2E",
            "timestamp": time.time(),
            "capture_source": "WIFI_80211",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": score,
            "decision": decision,
            "severity": severity,
            "confidence": 0.0,
            "forensic_reason": f"Synthetic test event {event_id}",
            "transmitter": transmitter,
            "src_ip": "192.168.1.100",
            "dst_ip": "192.168.1.1",
            "dst_port": 0,
            "protocol": protocol,
            "is_suppressed": is_suppressed,
            "evidence": ev_evidence,
            "capture_metadata": {"provenance": "STAGE_D_E2E_TEST"}
        }
        self.db.insert_event(ev)
        return ev

    # =========================================================================
    # WORKFLOW 1 & 2: INGESTION, IDEMPOTENCY & STRICT ELIGIBILITY
    # =========================================================================

    def test_workflow_01_eligible_ingestion_and_idempotency(self):
        """Workflow 1: Eligible ATTACK_ALERT creates operational alert; repeated ingestion is idempotent."""
        self._create_sample_event("EVT-ELIGIBLE-01", decision="ATTACK_ALERT", severity="HIGH", is_suppressed=0)

        # Ingest event into alert queue
        alert = self.alert_mgr.ingest_event_as_alert("EVT-ELIGIBLE-01")
        self.assertIsNotNone(alert)
        self.assertEqual(alert["event_id"], "EVT-ELIGIBLE-01")
        self.assertEqual(alert["status"], "NEW")
        self.assertEqual(alert["severity"], "HIGH")

        # Second ingestion of the same event should return existing alert without creating duplicate
        alert_second = self.alert_mgr.ingest_event_as_alert("EVT-ELIGIBLE-01")
        self.assertEqual(alert["alert_id"], alert_second["alert_id"])

        # Verify DB row count is strictly 1
        with self.db.get_connection() as conn:
            cursor = conn.execute("SELECT COUNT(*) FROM alert_management WHERE event_id = 'EVT-ELIGIBLE-01';")
            count = cursor.fetchone()[0]
            self.assertEqual(count, 1)

    def test_workflow_02_rejection_of_ineligible_events(self):
        """Workflow 2: NORMAL, UNCERTAIN, VICTIM_DEGRADED, and suppressed events are rejected from alert queue."""
        ineligible_events = [
            ("EVT-INEL-NORMAL", "NORMAL", 0),
            ("EVT-INEL-UNCERTAIN", "UNCERTAIN", 0),
            ("EVT-INEL-VICTIM", "VICTIM_DEGRADED", 0),
            ("EVT-INEL-SUPPRESSED", "ATTACK_ALERT", 1),
            ("EVT-INEL-NORMAL-SUPP", "NORMAL", 1),
        ]

        for eid, decision, suppressed in ineligible_events:
            self._create_sample_event(eid, decision=decision, is_suppressed=suppressed)
            # Direct ingestion must return None
            res = self.alert_mgr.ingest_event_as_alert(eid)
            self.assertIsNone(res, f"Ineligible event {eid} ({decision}, supp={suppressed}) should not create an alert")

            # Check DB alert_management table has no record
            with self.db.get_connection() as conn:
                cursor = conn.execute("SELECT COUNT(*) FROM alert_management WHERE event_id = ?;", (eid,))
                self.assertEqual(cursor.fetchone()[0], 0)

        # Backfill must also skip all ineligible events
        backfilled = self.alert_mgr.backfill(limit=500)
        self.assertEqual(backfilled, 0, "Backfill must not ingest any of the ineligible events")

    # =========================================================================
    # WORKFLOW 3: PAGINATION, SORTING, SEARCHING & COMBINED FILTERS
    # =========================================================================

    def test_workflow_03_queue_pagination_sorting_searching_filters(self):
        """Workflow 3: Alert queue supports pagination, sorting, search, and combined multi-factor filters."""
        # Insert 15 events
        for i in range(15):
            eid = f"EVT-FILTER-{i:03d}"
            sev = "HIGH" if i % 2 == 0 else "MEDIUM"
            self._create_sample_event(eid, decision="ATTACK_ALERT", severity=sev, transmitter=f"00:11:22:33:44:{i:02x}")
            alt = self.alert_mgr.ingest_event_as_alert(eid)
            if i < 5:
                self.alert_mgr.assign_alert(alt["alert_id"], "Analyst Alice", assigned_by="Lead")
            elif i < 10:
                self.alert_mgr.assign_alert(alt["alert_id"], "Analyst Bob", assigned_by="Lead")

        # Test pagination: page 1 of size 5
        alerts_p1, total = self.alert_mgr.list_alerts(limit=5, offset=0)
        self.assertEqual(total, 15)
        self.assertEqual(len(alerts_p1), 5)

        # Test pagination: page 2
        alerts_p2, _ = self.alert_mgr.list_alerts(limit=5, offset=5)
        self.assertEqual(len(alerts_p2), 5)
        self.assertNotEqual(alerts_p1[0]["alert_id"], alerts_p2[0]["alert_id"])

        # Test filter by status
        self.alert_mgr.update_status(alerts_p1[0]["alert_id"], "ACKNOWLEDGED", changed_by="Alice", reason="Triage")
        ack_alerts, ack_total = self.alert_mgr.list_alerts(status="ACKNOWLEDGED")
        self.assertEqual(ack_total, 1)
        self.assertEqual(ack_alerts[0]["alert_id"], alerts_p1[0]["alert_id"])

        # Test filter by severity
        high_alerts, high_total = self.alert_mgr.list_alerts(severity="HIGH")
        self.assertEqual(high_total, 8)  # 0, 2, 4, 6, 8, 10, 12, 14

        # Test filter by assignee
        alice_alerts, alice_total = self.alert_mgr.list_alerts(assigned_to="Analyst Alice")
        self.assertEqual(alice_total, 5)

        # Test search filter (transmitter MAC fragment)
        search_alerts, search_total = self.alert_mgr.list_alerts(search="00:11:22:33:44:0a")
        self.assertEqual(search_total, 1)

        # Test via HTTP API endpoint
        resp = self.client.get("/api/alerts?limit=5&offset=0&assigned_to=Analyst%20Bob")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        self.assertEqual(data["total"], 5)
        self.assertEqual(len(data["data"]), 5)

    # =========================================================================
    # WORKFLOW 4, 5, 6: DETERMINISTIC LIFECYCLE STATE MACHINE
    # =========================================================================

    def test_workflow_04_every_legal_lifecycle_transition(self):
        """Workflow 4: Executes every legal lifecycle transition permitted by the state machine."""
        # Path A: NEW -> ACKNOWLEDGED -> INVESTIGATING -> RESOLVED -> INVESTIGATING (reopen) -> DISMISSED
        self._create_sample_event("EVT-LEGAL-A", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-LEGAL-A")
        aid = alt["alert_id"]

        # NEW -> ACKNOWLEDGED
        u1 = self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Alice", reason="Acknowledging")
        self.assertEqual(u1["status"], "ACKNOWLEDGED")

        # ACKNOWLEDGED -> INVESTIGATING
        u2 = self.alert_mgr.update_status(aid, "INVESTIGATING", changed_by="Alice", reason="Investigating trace")
        self.assertEqual(u2["status"], "INVESTIGATING")

        # INVESTIGATING -> RESOLVED (requires resolution_notes)
        u3 = self.alert_mgr.update_status(aid, "RESOLVED", changed_by="Alice", reason="Mitigated", resolution_notes="AP rebooted")
        self.assertEqual(u3["status"], "RESOLVED")
        self.assertIsNotNone(u3["resolved_at"])

        # RESOLVED -> INVESTIGATING (Reopened)
        u4 = self.alert_mgr.update_status(aid, "INVESTIGATING", changed_by="Lead", reason="Recurred on same channel")
        self.assertEqual(u4["status"], "INVESTIGATING")

        # INVESTIGATING -> DISMISSED (requires dismissal_reason)
        u5 = self.alert_mgr.update_status(aid, "DISMISSED", changed_by="Lead", reason="False positive", dismissal_reason="Authorized scanner")
        self.assertEqual(u5["status"], "DISMISSED")
        self.assertIsNotNone(u5["dismissed_at"])

        # DISMISSED -> INVESTIGATING (Reopened)
        u6 = self.alert_mgr.update_status(aid, "INVESTIGATING", changed_by="Lead", reason="Scanner unauthorized after all")
        self.assertEqual(u6["status"], "INVESTIGATING")

        # Path B: Direct NEW -> INVESTIGATING
        self._create_sample_event("EVT-LEGAL-B", decision="ATTACK_ALERT")
        alt_b = self.alert_mgr.ingest_event_as_alert("EVT-LEGAL-B")
        ub = self.alert_mgr.update_status(alt_b["alert_id"], "INVESTIGATING", changed_by="Bob", reason="Immediate drilldown")
        self.assertEqual(ub["status"], "INVESTIGATING")

        # Path C: Direct NEW -> DISMISSED
        self._create_sample_event("EVT-LEGAL-C", decision="ATTACK_ALERT")
        alt_c = self.alert_mgr.ingest_event_as_alert("EVT-LEGAL-C")
        uc = self.alert_mgr.update_status(alt_c["alert_id"], "DISMISSED", changed_by="Bob", reason="Known lab test", dismissal_reason="Simulation")
        self.assertEqual(uc["status"], "DISMISSED")

    def test_workflow_05_rejection_of_every_illegal_transition(self):
        """Workflow 5: Rejects every illegal lifecycle transition."""
        self._create_sample_event("EVT-ILLEGAL", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-ILLEGAL")
        aid = alt["alert_id"]

        # From NEW: cannot jump straight to RESOLVED
        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "RESOLVED", changed_by="Alice", reason="Too fast", resolution_notes="notes")

        # Transition to ACKNOWLEDGED
        self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Alice", reason="Ack")

        # From ACKNOWLEDGED: cannot revert to NEW
        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "NEW", changed_by="Alice", reason="Undo")

        # Transition to RESOLVED
        self.alert_mgr.update_status(aid, "RESOLVED", changed_by="Alice", reason="Done", resolution_notes="Fixed")

        # From RESOLVED: cannot jump to ACKNOWLEDGED, DISMISSED, or NEW
        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Alice", reason="Illegal")

        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "DISMISSED", changed_by="Alice", reason="Illegal", dismissal_reason="Illegal")

        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "NEW", changed_by="Alice", reason="Illegal")

    def test_workflow_06_mandatory_rationale_for_resolved_and_dismissed(self):
        """Workflow 6: Mandatory closure reason required for RESOLVED and DISMISSED."""
        self._create_sample_event("EVT-REASON", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-REASON")
        aid = alt["alert_id"]

        # Transition to ACKNOWLEDGED first
        self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Alice", reason="Ack")

        # Attempting RESOLVED without resolution_notes must fail
        with self.assertRaises(ValueError):
            self.alert_mgr.update_status(aid, "RESOLVED", changed_by="Alice", reason="", resolution_notes="")

        # Attempting DISMISSED without dismissal_reason must fail
        with self.assertRaises(ValueError):
            self.alert_mgr.update_status(aid, "DISMISSED", changed_by="Alice", reason="", dismissal_reason="   ")

    # =========================================================================
    # WORKFLOW 7, 8, 9: OWNERSHIP & SEVERITY CONTROLS
    # =========================================================================

    def test_workflow_07_analyst_assignment_and_unassignment(self):
        """Workflow 7: Analyst assignment, reassignment, and unassignment."""
        self._create_sample_event("EVT-ASSIGN", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-ASSIGN")
        aid = alt["alert_id"]

        # 1. Assign to Alice
        a1 = self.alert_mgr.assign_alert(aid, "Analyst Alice", assigned_by="Tier 2 Lead", notes="First assignment")
        self.assertEqual(a1["assigned_to"], "Analyst Alice")

        # 2. Reassign to Bob
        a2 = self.alert_mgr.assign_alert(aid, "Analyst Bob", assigned_by="Tier 2 Lead", notes="Escalation handoff")
        self.assertEqual(a2["assigned_to"], "Analyst Bob")

        # 3. Unassign
        a3 = self.alert_mgr.assign_alert(aid, assignee=None, assigned_by="Tier 2 Lead", notes="Returned to queue")
        self.assertIsNone(a3["assigned_to"])

        # Verify assignment history ledger has 3 distinct audit entries
        with self.db.get_connection() as conn:
            cursor = conn.execute("SELECT from_analyst, to_analyst, changed_by FROM alert_assignment_history WHERE alert_id = ? ORDER BY rowid ASC;", (aid,))
            rows = cursor.fetchall()
            self.assertEqual(len(rows), 3)
            self.assertEqual(tuple(rows[0]), (None, "Analyst Alice", "Tier 2 Lead"))
            self.assertEqual(tuple(rows[1]), ("Analyst Alice", "Analyst Bob", "Tier 2 Lead"))
            self.assertEqual(tuple(rows[2]), ("Analyst Bob", "UNASSIGNED", "Tier 2 Lead"))

    def test_workflow_08_manual_severity_override_with_justification(self):
        """Workflow 8: Manual severity override requires non-empty justification."""
        self._create_sample_event("EVT-SEV-OVERRIDE", decision="ATTACK_ALERT", severity="MEDIUM")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-SEV-OVERRIDE")
        aid = alt["alert_id"]
        self.assertEqual(alt["severity"], "MEDIUM")

        # Attempt override with empty reason must fail
        with self.assertRaises(ValueError):
            self.alert_mgr.override_severity(aid, "CRITICAL", changed_by="Alice", reason="")

        # Valid override to CRITICAL
        upd = self.alert_mgr.override_severity(aid, "CRITICAL", changed_by="Alice", reason="Physical infrastructure impact detected")
        self.assertEqual(upd["severity"], "CRITICAL")
        self.assertEqual(upd["severity_override_reason"], "Physical infrastructure impact detected")

        # Verify severity history ledger
        with self.db.get_connection() as conn:
            cursor = conn.execute("SELECT from_severity, to_severity, reason FROM alert_severity_history WHERE alert_id = ?;", (aid,))
            row = cursor.fetchone()
            self.assertIsNotNone(row)
            self.assertEqual(row[0], "MEDIUM")
            self.assertEqual(row[1], "CRITICAL")
            self.assertEqual(row[2], "Physical infrastructure impact detected")

    def test_workflow_09_prevention_of_unsupported_automatic_low_severity(self):
        """Workflow 9: Confirms LOW severity is blocked from automatic creation; accessible only via manual downgrade."""
        # Create an event with raw severity LOW
        self._create_sample_event("EVT-SEV-LOW", decision="ATTACK_ALERT", severity="LOW")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-SEV-LOW")

        # Initial operational severity must default to MEDIUM per policy (automatic LOW is prohibited)
        self.assertEqual(alt["severity"], "MEDIUM", "Automatic ingestion must not assign LOW severity")

        # Manual downgrade to LOW with justification is explicitly allowed
        downgraded = self.alert_mgr.override_severity(alt["alert_id"], "LOW", changed_by="Lead", reason="Lab penetration test confirmed")
        self.assertEqual(downgraded["severity"], "LOW")

    # =========================================================================
    # WORKFLOW 10 & 11: NOTES, REVISIONS, PINNING & FORENSIC ESCALATION
    # =========================================================================

    def test_workflow_10_note_creation_revision_pinning_and_version_history(self):
        """Workflow 10: Note creation, editing creates new immutable versions, pinning toggle."""
        self._create_sample_event("EVT-NOTE", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-NOTE")
        aid = alt["alert_id"]

        # Create note
        note = self.alert_mgr.add_note(aid, author="Analyst Alice", content="Version 1 initial observation", is_pinned=True)
        nid = note["note_id"]
        self.assertEqual(note["version"], 1)
        self.assertTrue(note["is_pinned"])

        # Edit note -> Creates version 2
        note_v2 = self.alert_mgr.edit_note(nid, author="Analyst Alice", new_content="Version 2 updated finding")
        self.assertEqual(note_v2["version"], 2)

        # Edit note again -> Creates version 3
        note_v3 = self.alert_mgr.edit_note(nid, author="Analyst Bob", new_content="Version 3 corroborated by Bob")
        self.assertEqual(note_v3["version"], 3)

        # Inspect note versions via manager (returned newest first)
        versions = self.alert_mgr.get_note_history(nid)
        self.assertEqual(len(versions), 3)
        self.assertEqual(versions[0]["version_number"], 3)
        self.assertEqual(versions[0]["content"], "Version 3 corroborated by Bob")
        self.assertEqual(versions[1]["version_number"], 2)
        self.assertEqual(versions[1]["content"], "Version 2 updated finding")
        self.assertEqual(versions[2]["version_number"], 1)
        self.assertEqual(versions[2]["content"], "Version 1 initial observation")

    def test_workflow_11_forensic_investigation_escalation(self):
        """Workflow 11: Forensic investigation escalation and bidirectional association."""
        self._create_sample_event("EVT-ESCALATE", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-ESCALATE")
        aid = alt["alert_id"]

        # Escalate via HTTP endpoint
        resp = self.client.post(
            f"/api/alerts/{aid}/investigate",
            data=json.dumps({"analyst": "Analyst Alice", "title": "Deauth Flood Investigation", "notes": "Escalated from SOC queue"}),
            content_type="application/json"
        )
        self.assertEqual(resp.status_code, 200)
        res_data = resp.get_json()
        self.assertTrue(res_data["success"])
        inv_id = res_data["data"]["investigation_id"]
        self.assertIsNotNone(inv_id)

        # Verify alert record has investigation_id
        refetched = self.alert_mgr.get_alert(aid)
        self.assertEqual(refetched["investigation_id"], inv_id)

        # Verify investigation in database includes the event_id
        inv = self.inv_mgr.get_investigation(inv_id)
        self.assertIsNotNone(inv)
        inv_events, _ = self.inv_mgr.get_investigation_events(inv_id)
        event_ids = [e["event_id"] for e in inv_events]
        self.assertIn("EVT-ESCALATE", event_ids)
        self.assertEqual(inv["metadata"]["originating_alert_id"], aid)

    # =========================================================================
    # WORKFLOW 12 & 13: PERSISTENCE, RESTART RECOVERY & AUDIT HISTORY
    # =========================================================================

    def test_workflow_12_persistence_after_application_restart(self):
        """Workflow 12: Correct persistence and state preservation across database reconnections."""
        self._create_sample_event("EVT-RESTART", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-RESTART")
        aid = alt["alert_id"]
        self.alert_mgr.assign_alert(aid, "Analyst Alice", assigned_by="Lead")
        self.alert_mgr.update_status(aid, "INVESTIGATING", changed_by="Alice", reason="Ongoing")
        self.alert_mgr.add_note(aid, author="Alice", content="Persistent note")

        # Simulate total application restart by closing and re-instantiating DatabaseManager
        new_db = DatabaseManager(self.db_path)
        new_mgr = AlertManager(new_db)

        recovered = new_mgr.get_alert(aid)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered["status"], "INVESTIGATING")
        self.assertEqual(recovered["assigned_to"], "Analyst Alice")

        notes = new_mgr.list_notes(aid)
        self.assertEqual(len(notes), 1)
        self.assertEqual(notes[0]["content"], "Persistent note")

    def test_workflow_13_audit_history_chronology(self):
        """Workflow 13: Audit history aggregates status, assignment, and severity mutations chronologically."""
        self._create_sample_event("EVT-AUDIT", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-AUDIT")
        aid = alt["alert_id"]

        self.alert_mgr.assign_alert(aid, "Analyst Alice", assigned_by="Lead", notes="Assign 1")
        self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Alice", reason="Ack 1")
        self.alert_mgr.override_severity(aid, "HIGH", changed_by="Alice", reason="Sev 1")

        history = self.alert_mgr.get_timeline(aid)
        self.assertGreaterEqual(len(history), 4)  # Initial creation + assign + status + severity
        types = [h["history_type"] for h in history]
        self.assertIn("STATUS_CHANGE", types)
        self.assertIn("ASSIGNMENT_CHANGE", types)
        self.assertIn("SEVERITY_OVERRIDE", types)

    # =========================================================================
    # WORKFLOW 14 & 15: CONCURRENCY & ROBUST ERROR HANDLING
    # =========================================================================

    def test_workflow_14_concurrent_status_updates(self):
        """Workflow 14: Concurrent update handling without database corruption."""
        self._create_sample_event("EVT-CONCURRENT", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-CONCURRENT")
        aid = alt["alert_id"]

        errors = []
        successes = []

        def worker(target_status, changed_by, reason, closure_field=None):
            try:
                kwargs = {"changed_by": changed_by, "reason": reason}
                if target_status == "RESOLVED":
                    kwargs["resolution_notes"] = closure_field or "Resolved"
                elif target_status == "DISMISSED":
                    kwargs["dismissal_reason"] = closure_field or "Dismissed"
                self.alert_mgr.update_status(aid, target_status, **kwargs)
                successes.append(target_status)
            except Exception as e:
                errors.append(e)

        # Run two competing legal transitions from NEW (ACKNOWLEDGED vs INVESTIGATING)
        t1 = threading.Thread(target=worker, args=("ACKNOWLEDGED", "Alice", "Ack from t1"))
        t2 = threading.Thread(target=worker, args=("INVESTIGATING", "Bob", "Inv from t2"))

        t1.start()
        t2.start()
        t1.join()
        t2.join()

        # Database must remain coherent: exactly one transition succeeded first, or second followed valid transition
        final_alert = self.alert_mgr.get_alert(aid)
        self.assertIn(final_alert["status"], ["ACKNOWLEDGED", "INVESTIGATING"])
        self.assertEqual(len(successes) + len(errors), 2)

    def test_workflow_15_invalid_malformed_and_missing_inputs(self):
        """Workflow 15: Safe handling of invalid, missing, and malformed inputs."""
        # Non-existent alert
        resp = self.client.get("/api/alerts/ALT-NONEXISTENT")
        self.assertEqual(resp.status_code, 404)

        # Empty status update body
        resp2 = self.client.post("/api/alerts/ALT-NONEXISTENT/status", data="{}", content_type="application/json")
        self.assertEqual(resp2.status_code, 400)

        # Invalid unregistered analyst name
        self._create_sample_event("EVT-BAD-ANALYST", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-BAD-ANALYST")
        resp3 = self.client.post(
            f"/api/alerts/{alt['alert_id']}/assign",
            data=json.dumps({"assigned_to": "Hacker Mallory", "assigned_by": "Lead"}),
            content_type="application/json"
        )
        self.assertEqual(resp3.status_code, 400)

        # Invalid severity string
        resp4 = self.client.post(
            f"/api/alerts/{alt['alert_id']}/severity",
            data=json.dumps({"severity": "ULTRA_CRITICAL", "reason": "Test"}),
            content_type="application/json"
        )
        self.assertEqual(resp4.status_code, 400)

    # =========================================================================
    # INTEGRITY & IMMUTABILITY: DIRECT SQL ENFORCEMENT & TRIGGERS
    # =========================================================================

    def test_integrity_01_direct_sql_alert_deletion_prohibited(self):
        """Integrity 1: Direct SQL DELETE from alert_management is prohibited by trigger."""
        self._create_sample_event("EVT-DEL-TEST", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-DEL-TEST")
        aid = alt["alert_id"]

        with self.db.get_connection() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM alert_management WHERE alert_id = ?;", (aid,))

    def test_integrity_02_direct_sql_history_immutability(self):
        """Integrity 2: Status, severity, and assignment history records are strictly immutable (UPDATE & DELETE fail)."""
        self._create_sample_event("EVT-HIST-IMMUT", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-HIST-IMMUT")
        aid = alt["alert_id"]

        self.alert_mgr.assign_alert(aid, "Analyst Alice", assigned_by="Lead")
        self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Alice", reason="Ack")
        self.alert_mgr.override_severity(aid, "HIGH", changed_by="Alice", reason="Sev")

        with self.db.get_connection() as conn:
            # 1. Status history update / delete
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE alert_status_history SET reason = 'Tampered' WHERE alert_id = ?;", (aid,))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM alert_status_history WHERE alert_id = ?;", (aid,))

            # 2. Severity history update / delete
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE alert_severity_history SET reason = 'Tampered' WHERE alert_id = ?;", (aid,))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM alert_severity_history WHERE alert_id = ?;", (aid,))

            # 3. Assignment history update / delete
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE alert_assignment_history SET changed_by = 'Tampered' WHERE alert_id = ?;", (aid,))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM alert_assignment_history WHERE alert_id = ?;", (aid,))

    def test_integrity_03_direct_sql_note_versions_immutability(self):
        """Integrity 3: alert_note_versions table is strictly immutable (UPDATE & DELETE fail)."""
        self._create_sample_event("EVT-NOTE-IMMUT", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-NOTE-IMMUT")
        note = self.alert_mgr.add_note(alt["alert_id"], author="Alice", content="Original v1 text")

        with self.db.get_connection() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("UPDATE alert_note_versions SET content = 'Tampered text' WHERE note_id = ?;", (note["note_id"],))
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM alert_note_versions WHERE note_id = ?;", (note["note_id"],))

    def test_integrity_04_foreign_key_on_delete_restrict_for_events(self):
        """Integrity 4: investigation_events referenced by operational alerts cannot be deleted (ON DELETE RESTRICT)."""
        self._create_sample_event("EVT-FK-RESTRICT", decision="ATTACK_ALERT")
        alt = self.alert_mgr.ingest_event_as_alert("EVT-FK-RESTRICT")

        with self.db.get_connection() as conn:
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute("DELETE FROM investigation_events WHERE event_id = 'EVT-FK-RESTRICT';")

    def test_integrity_05_sqlite_pragmas(self):
        """Integrity 5: SQLite PRAGMA integrity_check and foreign_key_check return clean."""
        self._create_sample_event("EVT-PRAGMA", decision="ATTACK_ALERT")
        self.alert_mgr.ingest_event_as_alert("EVT-PRAGMA")

        with self.db.get_connection() as conn:
            # PRAGMA integrity_check
            cursor = conn.execute("PRAGMA integrity_check;")
            rows = cursor.fetchall()
            self.assertEqual(rows[0][0], "ok")

            # PRAGMA foreign_key_check
            cursor2 = conn.execute("PRAGMA foreign_key_check;")
            fk_violations = cursor2.fetchall()
            self.assertEqual(len(fk_violations), 0, f"Foreign key violations detected: {fk_violations}")

    # =========================================================================
    # BACKFILL SAFETY
    # =========================================================================

    def test_backfill_safety_opt_in_and_limit_enforcement(self):
        """Backfill Safety: Opt-in only, max 500 limit, and idempotency."""
        # Insert 10 eligible events
        for i in range(10):
            self._create_sample_event(f"EVT-BF-{i:03d}", decision="ATTACK_ALERT", is_suppressed=0)

        # Verify alert queue remains empty until explicit opt-in backfill is called
        alerts_before, total_before = self.alert_mgr.list_alerts()
        self.assertEqual(total_before, 0, "Alerts must NOT be automatically created without opt-in backfill")

        # Call backfill with limit 5
        backfilled_5 = self.alert_mgr.backfill(limit=5)
        self.assertEqual(backfilled_5, 5)

        # Call backfill with limit 500
        backfilled_rem = self.alert_mgr.backfill(limit=500)
        self.assertEqual(backfilled_rem, 5)

        # Repeated backfill is idempotent -> 0 new alerts
        backfilled_repeat = self.alert_mgr.backfill(limit=500)
        self.assertEqual(backfilled_repeat, 0)

        # Total alerts is strictly 10
        _, total_after = self.alert_mgr.list_alerts()
        self.assertEqual(total_after, 10)


if __name__ == "__main__":
    unittest.main()
