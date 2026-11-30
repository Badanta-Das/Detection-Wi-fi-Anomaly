"""
Unit & Integration Test Suite for Phase 5.9.1: Advanced Alert Management Subsystem.
Validates:
  1. Relational schema integrity and 6 approved tables (24 total tables)
  2. Table CHECK constraints (status, severity)
  3. Foreign key ON DELETE RESTRICT on investigation_events
  4. Unique constraint on event_id & idempotency
  5. Strict alert eligibility (ATTACK_ALERT only, exclusions for NORMAL, VICTIM_DEGRADED, UNCERTAIN, suppressed)
  6. Mathematical score direction (higher is more anomalous, Score >= Threshold) & boundary logic
  7. Multi-factor empirical severity evaluation hierarchy
  8. Uncalibrated confidence handling (None / N/A)
  9. Deterministic state machine allowed and disallowed transitions
  10. Idempotent status transitions
  11. Complete status transition audit logging
  12. Manual severity overrides and mandatory justification validation
  13. Severity override audit logging
  14. Analyst assignment to registered roster and unregistered rejection
  15. Analyst unassignment and assignment audit logging
  16. Version-controlled alert notes and revision snapshots
  17. Note pinning and version history retrieval
  18. Dynamic note counting (zero counter drift)
  19. Escalation to Phase 5.6 security investigations
  20. Bounded idempotent CLI/service backfill
  21. REST API endpoints end-to-end with dev-mode disclaimer
"""

import os
import json
import time
import shutil
import tempfile
import sqlite3
import unittest

import sys
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.app import create_app
from src.dashboard.database import DatabaseManager
from src.alerts import (
    AlertManager,
    AlertSeverity,
    AlertStatus,
    InvalidLifecycleTransitionError,
    SeverityPolicyEngine
)
from src.alerts.severity_policy import LEVEL_A_THRESHOLD, LEVEL_B_THRESHOLD


class TestAlertManagementSubsystem(unittest.TestCase):
    """Comprehensive test suite for Phase 5.9.1 Alert Management."""

    @classmethod
    def setUpClass(cls):
        cls.test_dir = tempfile.mkdtemp(prefix="test_alert_mgmt_")
        cls.db_path = os.path.join(cls.test_dir, "alerts_test.db")

        cls.db = DatabaseManager(db_path=cls.db_path)
        cls.alert_mgr = AlertManager(cls.db)

        cls._seed_events()

        cls.app = create_app({
            "TESTING": True,
            "DATABASE_PATH": cls.db_path
        })
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.test_dir, ignore_errors=True)

    @classmethod
    def _seed_events(cls):
        """Seeds multi-class events into investigation_events."""
        now = time.time()
        events = [
            # 1. Eligible ATTACK_ALERT: Critical DoS (Level A + Level B flood + Deauth)
            {
                "event_id": "EVT-CRIT-001",
                "session_id": "SESS-01",
                "timestamp": now - 100.0,
                "capture_source": "LIVE",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.050,  # anomalous (> -0.089914)
                "decision": "ATTACK_ALERT",
                "severity": "CRITICAL",
                "confidence": 0.95,
                "forensic_reason": "Severe Level A framing anomaly corroborated by macro channel collapse.",
                "transmitter": "00:11:22:33:44:55",
                "src_ip": "192.168.1.50",
                "dst_ip": "192.168.1.1",
                "dst_port": 80,
                "protocol": "802.11",
                "evidence_json": json.dumps({
                    "fc_subtype": 12,
                    "is_deauth": 1,
                    "level_b_score": -0.020,  # anomalous (> -0.112306)
                    "channel_state": "DEAUTH_FLOOD",
                    "threshold": -0.089914
                }),
                "metadata_json": json.dumps({"bssid": "00:11:22:33:44:55"}),
                "is_suppressed": 0
            },
            # 2. Eligible ATTACK_ALERT: Corroborated High (Level B anomaly + deauth vector)
            {
                "event_id": "EVT-HIGH-002",
                "session_id": "SESS-01",
                "timestamp": now - 80.0,
                "capture_source": "LIVE",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.075,  # anomalous
                "decision": "ATTACK_ALERT",
                "severity": "HIGH",
                "confidence": 0.88,
                "forensic_reason": "Deauth frames arriving during anomalous channel disturbance.",
                "transmitter": "AA:BB:CC:DD:EE:01",
                "src_ip": "192.168.1.55",
                "dst_ip": "192.168.1.1",
                "dst_port": 0,
                "protocol": "802.11",
                "evidence_json": json.dumps({
                    "fc_subtype": 12,
                    "is_deauth": 1,
                    "level_b_score": -0.090,  # anomalous (> -0.112306)
                    "channel_state": "ANOMALOUS",
                    "threshold": -0.089914
                }),
                "metadata_json": json.dumps({}),
                "is_suppressed": 0
            },
            # 3. Eligible ATTACK_ALERT: Medium uncorroborated framing anomaly
            {
                "event_id": "EVT-MED-003",
                "session_id": "SESS-01",
                "timestamp": now - 60.0,
                "capture_source": "PCAP",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.080,  # anomalous
                "decision": "ATTACK_ALERT",
                "severity": "MEDIUM",
                "confidence": 0.0,  # Stored in investigation_events, uncalibrated
                "forensic_reason": "Statistically aberrant packet length and retry distribution in quiet channel.",
                "transmitter": "AA:BB:CC:DD:EE:02",
                "src_ip": "192.168.1.60",
                "dst_ip": "192.168.1.20",
                "dst_port": 443,
                "protocol": "TCP",
                "evidence_json": json.dumps({
                    "fc_subtype": 8,
                    "is_deauth": 0,
                    "level_b_score": -0.250,  # quiet channel (< -0.112306)
                    "channel_state": "NORMAL",
                    "threshold": -0.089914
                }),
                "metadata_json": json.dumps({}),
                "is_suppressed": 0
            },
            # 4. Ineligible: NORMAL event
            {
                "event_id": "EVT-NORM-004",
                "session_id": "SESS-01",
                "timestamp": now - 40.0,
                "capture_source": "LIVE",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.150,  # nominal (< -0.089914)
                "decision": "NORMAL",
                "severity": "INFORMATIONAL",
                "confidence": 0.99,
                "forensic_reason": "Nominal traffic flow.",
                "transmitter": "AA:BB:CC:DD:EE:03",
                "src_ip": "192.168.1.70",
                "dst_ip": "192.168.1.1",
                "dst_port": 53,
                "protocol": "UDP",
                "evidence_json": json.dumps({"channel_state": "NORMAL"}),
                "metadata_json": json.dumps({}),
                "is_suppressed": 0
            },
            # 5. Ineligible: VICTIM_DEGRADED event
            {
                "event_id": "EVT-VICT-005",
                "session_id": "SESS-01",
                "timestamp": now - 20.0,
                "capture_source": "LIVE",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.040,
                "decision": "VICTIM_DEGRADED",
                "severity": "LOW",
                "confidence": 0.70,
                "forensic_reason": "Performance degradation observed on victim receiver.",
                "transmitter": "AA:BB:CC:DD:EE:04",
                "src_ip": "192.168.1.80",
                "dst_ip": "192.168.1.1",
                "dst_port": 80,
                "protocol": "802.11",
                "evidence_json": json.dumps({"channel_state": "DEAUTH_FLOOD"}),
                "metadata_json": json.dumps({}),
                "is_suppressed": 0
            },
            # 6. Ineligible: UNCERTAIN event
            {
                "event_id": "EVT-UNCERT-006",
                "session_id": "SESS-01",
                "timestamp": now - 10.0,
                "capture_source": "LIVE",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.088,
                "decision": "UNCERTAIN",
                "severity": "LOW",
                "confidence": 0.40,
                "forensic_reason": "Marginal boundary deviation.",
                "transmitter": "AA:BB:CC:DD:EE:05",
                "src_ip": "192.168.1.90",
                "dst_ip": "192.168.1.1",
                "dst_port": 80,
                "protocol": "802.11",
                "evidence_json": json.dumps({}),
                "metadata_json": json.dumps({}),
                "is_suppressed": 0
            },
            # 7. Ineligible: Suppressed ATTACK_ALERT
            {
                "event_id": "EVT-SUPP-007",
                "session_id": "SESS-01",
                "timestamp": now - 5.0,
                "capture_source": "LIVE",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.040,
                "decision": "ATTACK_ALERT",
                "severity": "CRITICAL",
                "confidence": 0.95,
                "forensic_reason": "Suppressed duplicate anomaly.",
                "transmitter": "AA:BB:CC:DD:EE:06",
                "src_ip": "192.168.1.95",
                "dst_ip": "192.168.1.1",
                "dst_port": 80,
                "protocol": "802.11",
                "evidence_json": json.dumps({}),
                "metadata_json": json.dumps({}),
                "is_suppressed": 1
            },
            # 8. Eligible ATTACK_ALERT for immutability testing
            {
                "event_id": "EVT-IMMUTABLE-001",
                "session_id": "SESS-01",
                "timestamp": now - 2.0,
                "capture_source": "LIVE",
                "detector_name": "WiFiIsolationForest",
                "anomaly_score": -0.050,
                "decision": "ATTACK_ALERT",
                "severity": "HIGH",
                "confidence": 0.90,
                "forensic_reason": "Dedicated event for immutability and trigger tests.",
                "transmitter": "AA:BB:CC:DD:EE:08",
                "src_ip": "192.168.1.99",
                "dst_ip": "192.168.1.1",
                "dst_port": 80,
                "protocol": "802.11",
                "evidence_json": json.dumps({"fc_subtype": 12, "is_deauth": 1, "level_b_score": -0.05, "channel_state": "DISRUPTED"}),
                "metadata_json": json.dumps({}),
                "is_suppressed": 0
            }
        ]
        cls.db.bulk_insert_events(events)

    # =========================================================================
    # 1. SCHEMA INTEGRITY & TABLE VERIFICATION
    # =========================================================================

    def test_01_schema_integrity_and_table_count(self):
        """Verifies exactly 6 new alert tables exist, totaling 24 tables."""
        chk = self.db.check_integrity()
        self.assertEqual(chk["status"], "PASS")
        self.assertTrue(chk["is_intact"])
        self.assertTrue(chk["foreign_keys_ok"])

        with self.db.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name;")
            tables = [r[0] for r in cur.fetchall()]

            expected_tables = {
                # 18 existing tables
                "sessions", "datasets", "evaluations", "investigation_events", "system_settings",
                "investigations", "investigation_event_associations", "investigation_timeline",
                "evidence_items", "evidence_versions", "chain_of_custody", "investigation_hypotheses",
                "hypothesis_evidence_links", "analyst_notes", "analyst_note_versions",
                "investigation_audit_log", "forensic_reports", "shadow_evaluations",
                # 6 new Phase 5.9.1 alert tables
                "alert_management", "alert_status_history", "alert_severity_history",
                "alert_assignment_history", "alert_notes", "alert_note_versions"
            }
            self.assertEqual(len(tables), 24)
            self.assertEqual(set(tables), expected_tables)

    def test_01b_exact_schema_column_counts(self):
        """Verifies exact column counts for all 6 alert management tables."""
        expected_counts = {
            "alert_management": 28,
            "alert_status_history": 7,
            "alert_severity_history": 7,
            "alert_assignment_history": 7,
            "alert_notes": 8,
            "alert_note_versions": 7
        }
        with self.db.get_connection() as conn:
            cur = conn.cursor()
            for tbl, expected_cnt in expected_counts.items():
                cur.execute(f"PRAGMA table_info({tbl});")
                cols = cur.fetchall()
                self.assertEqual(
                    len(cols),
                    expected_cnt,
                    f"Table '{tbl}' column count mismatch: expected {expected_cnt}, found {len(cols)}"
                )

    def test_02_check_constraints_status_and_severity(self):
        """Verifies SQLite CHECK constraints on alert status and severity."""
        with self.db.get_connection() as conn:
            # Invalid status rejected
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO alert_management (
                        alert_id, event_id, status, severity, original_severity,
                        explanation, anomaly_score, threshold, created_at, updated_at
                    ) VALUES ('ALT-BAD-01', 'EVT-CRIT-001', 'INVALID_STATUS', 'HIGH', 'HIGH', 'exp', 0.1, -0.08, 1.0, 1.0);
                    """
                )

            # Invalid severity rejected
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    """
                    INSERT INTO alert_management (
                        alert_id, event_id, status, severity, original_severity,
                        explanation, anomaly_score, threshold, created_at, updated_at
                    ) VALUES ('ALT-BAD-02', 'EVT-CRIT-001', 'NEW', 'EXTREME', 'EXTREME', 'exp', 0.1, -0.08, 1.0, 1.0);
                    """
                )

    def test_03_foreign_key_deletion_restriction(self):
        """
        MANDATORY REQUIREMENT: Proves that an investigation event referenced
        by an operational alert cannot be deleted (ON DELETE RESTRICT).
        """
        # Ingest eligible event EVT-CRIT-001 as an alert
        alert = self.alert_mgr.ingest_event_as_alert("EVT-CRIT-001")
        self.assertIsNotNone(alert)
        self.assertEqual(alert["event_id"], "EVT-CRIT-001")

        # Attempt to delete referenced event from investigation_events
        with self.assertRaises(sqlite3.IntegrityError) as ctx:
            with self.db.get_connection() as conn:
                conn.execute("DELETE FROM investigation_events WHERE event_id = 'EVT-CRIT-001';")

        self.assertIn("FOREIGN KEY constraint failed", str(ctx.exception))

    def test_03b_audit_history_and_note_versions_immutability_triggers(self):
        """
        MANDATORY REQUIREMENT: Proves that direct SQL UPDATE and DELETE operations
        against operational alerts, audit histories, and note versions are strictly
        rejected by database triggers.
        """
        alert = self.alert_mgr.ingest_event_as_alert("EVT-IMMUTABLE-001")
        aid = alert["alert_id"]

        # Ensure we have notes, versions, severity history, and assignment history
        note = self.alert_mgr.add_note(aid, "Analyst Alice", "Test immutability note")
        nid = note["note_id"]
        self.alert_mgr.override_severity(aid, "HIGH", changed_by="Lead", reason="Initial triage override")
        self.alert_mgr.assign_alert(aid, "Analyst Alice", assigned_by="Lead")

        with self.db.get_connection() as conn:
            # 1. Direct DELETE on alert_management must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx1:
                conn.execute("DELETE FROM alert_management WHERE alert_id = ?;", (aid,))
            self.assertIn("Operational alerts cannot be deleted", str(ctx1.exception))

            # 2. Direct DELETE on alert_status_history must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx2:
                conn.execute("DELETE FROM alert_status_history WHERE alert_id = ?;", (aid,))
            self.assertIn("Status audit history is append-only", str(ctx2.exception))

            # 3. Direct UPDATE on alert_status_history must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx3:
                conn.execute("UPDATE alert_status_history SET to_status = 'TAMPERED' WHERE alert_id = ?;", (aid,))
            self.assertIn("Status audit history is immutable", str(ctx3.exception))

            # 4. Direct DELETE on alert_severity_history must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx4:
                conn.execute("DELETE FROM alert_severity_history WHERE alert_id = ?;", (aid,))
            self.assertIn("Severity audit history is append-only", str(ctx4.exception))

            # 5. Direct UPDATE on alert_severity_history must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx5:
                conn.execute("UPDATE alert_severity_history SET to_severity = 'TAMPERED' WHERE alert_id = ?;", (aid,))
            self.assertIn("Severity audit history is immutable", str(ctx5.exception))

            # 6. Direct DELETE on alert_assignment_history must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx6:
                conn.execute("DELETE FROM alert_assignment_history WHERE alert_id = ?;", (aid,))
            self.assertIn("Assignment audit history is append-only", str(ctx6.exception))

            # 7. Direct UPDATE on alert_assignment_history must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx7:
                conn.execute("UPDATE alert_assignment_history SET to_analyst = 'TAMPERED' WHERE alert_id = ?;", (aid,))
            self.assertIn("Assignment audit history is immutable", str(ctx7.exception))

            # 8. Direct DELETE on alert_notes must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx8:
                conn.execute("DELETE FROM alert_notes WHERE note_id = ?;", (nid,))
            self.assertIn("Analyst notes with version history cannot be deleted", str(ctx8.exception))

            # 9. Direct DELETE on alert_note_versions must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx9:
                conn.execute("DELETE FROM alert_note_versions WHERE note_id = ?;", (nid,))
            self.assertIn("Note version history is immutable", str(ctx9.exception))

            # 10. Direct UPDATE on alert_note_versions must fail
            with self.assertRaises(sqlite3.IntegrityError) as ctx10:
                conn.execute("UPDATE alert_note_versions SET content = 'TAMPERED' WHERE note_id = ?;", (nid,))
            self.assertIn("Note version history is immutable", str(ctx10.exception))

    def test_04_unique_event_id_and_idempotent_ingestion(self):
        """Verifies UNIQUE(event_id) prevents duplicate alerts and ingestion is idempotent."""
        alert1 = self.alert_mgr.ingest_event_as_alert("EVT-HIGH-002")
        self.assertIsNotNone(alert1)

        # Ingest again
        alert2 = self.alert_mgr.ingest_event_as_alert("EVT-HIGH-002")
        self.assertIsNotNone(alert2)
        self.assertEqual(alert1["alert_id"], alert2["alert_id"])

    # =========================================================================
    # 2. STRICT ALERT ELIGIBILITY & EXCLUSION RULES
    # =========================================================================

    def test_05_strict_eligibility_exclusions(self):
        """Verifies non-ATTACK_ALERT decisions and suppressed events are strictly excluded."""
        # NORMAL excluded
        res_norm = self.alert_mgr.ingest_event_as_alert("EVT-NORM-004")
        self.assertIsNone(res_norm)

        # VICTIM_DEGRADED excluded
        res_vict = self.alert_mgr.ingest_event_as_alert("EVT-VICT-005")
        self.assertIsNone(res_vict)

        # UNCERTAIN excluded
        res_uncert = self.alert_mgr.ingest_event_as_alert("EVT-UNCERT-006")
        self.assertIsNone(res_uncert)

        # Suppressed ATTACK_ALERT excluded
        res_supp = self.alert_mgr.ingest_event_as_alert("EVT-SUPP-007")
        self.assertIsNone(res_supp)

        # Non-existent event excluded
        res_none = self.alert_mgr.ingest_event_as_alert("EVT-NONEXISTENT")
        self.assertIsNone(res_none)

    # =========================================================================
    # 3. SCORE MATHEMATICS & EXPLAINABLE SEVERITY POLICY
    # =========================================================================

    def test_06_score_direction_and_threshold_boundaries(self):
        """
        Confirms higher score = greater anomaly.
        Score >= Threshold indicates anomalous condition.
        Threshold A: -0.089914, Threshold B: -0.112306.
        """
        # Exactly at threshold -> anomalous
        ev_boundary = {
            "anomaly_score": LEVEL_A_THRESHOLD,
            "evidence": {
                "level_b_score": LEVEL_B_THRESHOLD,
                "channel_state": "DEAUTH_FLOOD",
                "fc_subtype": 12,
                "is_deauth": 1
            }
        }
        sev, expl, _ = SeverityPolicyEngine.evaluate_severity(ev_boundary)
        self.assertEqual(sev, AlertSeverity.CRITICAL.value)

        # Uncorroborated anomaly in quiet channel -> evaluates to MEDIUM
        ev_quiet = {
            "anomaly_score": LEVEL_A_THRESHOLD + 0.01,
            "evidence": {
                "level_b_score": LEVEL_B_THRESHOLD - 0.05,
                "channel_state": "NORMAL"
            }
        }
        sev_quiet, expl_quiet, _ = SeverityPolicyEngine.evaluate_severity(ev_quiet)
        self.assertEqual(sev_quiet, AlertSeverity.MEDIUM.value)
        self.assertIn("MEDIUM — Uncorroborated Framing Anomaly", expl_quiet)

    def test_07_multi_factor_severity_hierarchy(self):
        """
        Verifies multi-factor severity hierarchy (CRITICAL, HIGH, MEDIUM)
        and proves that automatic LOW is removed while HIGH requires strict corroboration.
        """
        # 1. CRITICAL: Dual pipeline corroboration + deauth vector + DEAUTH_FLOOD
        ev_crit = {
            "anomaly_score": -0.05,
            "evidence": {
                "level_b_score": -0.01,
                "channel_state": "DEAUTH_FLOOD",
                "fc_subtype": 12,
                "is_deauth": 1
            }
        }
        sev, expl, _ = SeverityPolicyEngine.evaluate_severity(ev_crit)
        self.assertEqual(sev, AlertSeverity.CRITICAL.value)
        self.assertIn("Active Wireless DoS", expl)

        # 2. HIGH (Positive): Corroborated channel disruption + framing vector + Level A anomaly
        ev_high_pos = {
            "anomaly_score": -0.07,
            "evidence": {
                "level_b_score": -0.08,  # > -0.112306 (disrupted)
                "channel_state": "DISRUPTED",
                "fc_subtype": 10,  # Disassociation framing vector
                "is_disas": 1
            }
        }
        sev_hp, expl_hp, _ = SeverityPolicyEngine.evaluate_severity(ev_high_pos)
        self.assertEqual(sev_hp, AlertSeverity.HIGH.value)
        self.assertIn("HIGH — Corroborated Wireless Anomaly", expl_hp)

        # 3. HIGH (Negative 1): Level A score alone in quiet channel cannot produce HIGH
        ev_high_neg_level_a_alone = {
            "anomaly_score": -0.01,  # Extreme Level A score
            "evidence": {
                "level_b_score": -0.25,  # Quiet channel
                "channel_state": "NORMAL",
                "fc_subtype": 12,
                "is_deauth": 1
            }
        }
        sev_n1, expl_n1, _ = SeverityPolicyEngine.evaluate_severity(ev_high_neg_level_a_alone)
        self.assertNotEqual(sev_n1, AlertSeverity.HIGH.value)
        self.assertEqual(sev_n1, AlertSeverity.MEDIUM.value)

        # 4. HIGH (Negative 2): Channel disruption alone without framing vector cannot produce HIGH
        ev_high_neg_chan_alone = {
            "anomaly_score": -0.07,  # Level A anomaly
            "evidence": {
                "level_b_score": -0.05,  # Disrupted channel
                "channel_state": "DISRUPTED",
                "fc_subtype": 8,  # Standard beacon/data, no vector flag
                "is_deauth": 0,
                "is_disas": 0
            }
        }
        sev_n2, expl_n2, _ = SeverityPolicyEngine.evaluate_severity(ev_high_neg_chan_alone)
        self.assertNotEqual(sev_n2, AlertSeverity.HIGH.value)
        self.assertEqual(sev_n2, AlertSeverity.MEDIUM.value)

        # 5. HIGH (Negative 3): Protocol flag alone without channel disruption cannot produce HIGH
        ev_high_neg_flag_alone = {
            "anomaly_score": -0.08,
            "evidence": {
                "level_b_score": -0.20,  # Quiet channel
                "channel_state": "NORMAL",
                "fc_subtype": 10,  # Disassociation flag
                "is_disas": 1
            }
        }
        sev_n3, expl_n3, _ = SeverityPolicyEngine.evaluate_severity(ev_high_neg_flag_alone)
        self.assertNotEqual(sev_n3, AlertSeverity.HIGH.value)
        self.assertEqual(sev_n3, AlertSeverity.MEDIUM.value)

        # 6. HIGH (Negative 4): Channel disruption + vector without Level A corroboration cannot produce HIGH
        ev_high_neg_no_level_a = {
            "anomaly_score": -0.15,  # Below Level A threshold (-0.089914)
            "evidence": {
                "level_b_score": -0.05,
                "channel_state": "DISRUPTED",
                "fc_subtype": 12,
                "is_deauth": 1
            }
        }
        sev_n4, _, _ = SeverityPolicyEngine.evaluate_severity(ev_high_neg_no_level_a)
        self.assertNotEqual(sev_n4, AlertSeverity.HIGH.value)

        # 7. LOW policy: Automatic evaluation NEVER returns LOW
        ev_marginal = {
            "anomaly_score": -0.089913,
            "evidence": {"level_b_score": -0.30, "channel_state": "NORMAL"}
        }
        sev_m, _, _ = SeverityPolicyEngine.evaluate_severity(ev_marginal)
        self.assertNotEqual(sev_m, AlertSeverity.LOW.value)
        self.assertEqual(sev_m, AlertSeverity.MEDIUM.value)

        # 8. LOW policy: LOW is permitted exclusively via documented manual analyst override
        SeverityPolicyEngine.validate_override("LOW", "Analyst confirmed benign framing variation in local lab test")
        with self.assertRaises(ValueError):
            SeverityPolicyEngine.validate_override("LOW", "")

    def test_08_uncalibrated_confidence_handling(self):
        """Verifies uncalibrated confidence remains None / rendered as N/A."""
        ev_no_conf = {
            "anomaly_score": -0.05,
            "confidence": None,
            "evidence": {"channel_state": "NORMAL"}
        }
        _, _, conf = SeverityPolicyEngine.evaluate_severity(ev_no_conf)
        self.assertIsNone(conf)

    # =========================================================================
    # 4. DETERMINISTIC STATE MACHINE & LIFECYCLE AUDITING
    # =========================================================================

    def test_09_lifecycle_allowed_and_disallowed_transitions(self):
        """Verifies state machine allows permitted transitions and rejects illegal ones."""
        # Create alert for EVT-MED-003
        alert = self.alert_mgr.ingest_event_as_alert("EVT-MED-003")
        aid = alert["alert_id"]
        self.assertEqual(alert["status"], "NEW")

        # Disallowed: NEW -> RESOLVED
        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "RESOLVED", changed_by="Analyst")

        # Allowed: NEW -> ACKNOWLEDGED
        ack = self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Analyst", reason="Seen")
        self.assertEqual(ack["status"], "ACKNOWLEDGED")
        self.assertIsNotNone(ack["acknowledged_at"])
        self.assertEqual(ack["acknowledged_by"], "Analyst")

        # Allowed: ACKNOWLEDGED -> INVESTIGATING
        inv = self.alert_mgr.update_status(aid, "INVESTIGATING", changed_by="Analyst", reason="Digging")
        self.assertEqual(inv["status"], "INVESTIGATING")

        # Disallowed: INVESTIGATING -> NEW
        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "NEW", changed_by="Analyst")

        # Allowed: INVESTIGATING -> RESOLVED
        res = self.alert_mgr.update_status(aid, "RESOLVED", changed_by="Analyst", resolution_notes="False positive confirmed")
        self.assertEqual(res["status"], "RESOLVED")
        self.assertIsNotNone(res["resolved_at"])
        self.assertEqual(res["resolved_by"], "Analyst")

        # Disallowed: RESOLVED -> ACKNOWLEDGED
        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "ACKNOWLEDGED", changed_by="Analyst")

        # Allowed: RESOLVED -> INVESTIGATING (Reopening)
        reopened = self.alert_mgr.update_status(aid, "INVESTIGATING", changed_by="Lead", reason="New pcaps received")
        self.assertEqual(reopened["status"], "INVESTIGATING")

        # Allowed: INVESTIGATING -> DISMISSED
        dism = self.alert_mgr.update_status(aid, "DISMISSED", changed_by="Lead", dismissal_reason="Benign hardware vendor flaw")
        self.assertEqual(dism["status"], "DISMISSED")
        self.assertIsNotNone(dism["dismissed_at"])
        self.assertEqual(dism["dismissed_by"], "Lead")

        # Disallowed: DISMISSED -> RESOLVED
        with self.assertRaises(InvalidLifecycleTransitionError):
            self.alert_mgr.update_status(aid, "RESOLVED", changed_by="Lead")

    def test_10_idempotent_status_transitions(self):
        """Verifies transitioning to current state is an idempotent no-op without duplicate history."""
        alert = self.alert_mgr.get_alert_by_event("EVT-HIGH-002")
        aid = alert["alert_id"]

        hist_before = len(self.alert_mgr.get_timeline(aid))
        same = self.alert_mgr.update_status(aid, alert["status"], changed_by="Analyst")
        self.assertEqual(same["status"], alert["status"])
        hist_after = len(self.alert_mgr.get_timeline(aid))
        self.assertEqual(hist_before, hist_after)

    def test_11_status_audit_history_completeness(self):
        """Verifies all status changes are captured in alert_status_history."""
        alert = self.alert_mgr.get_alert_by_event("EVT-MED-003")
        aid = alert["alert_id"]
        history = self.alert_mgr.get_timeline(aid)
        status_entries = [h for h in history if h["history_type"] == "STATUS_CHANGE"]
        self.assertGreaterEqual(len(status_entries), 5)
        for entry in status_entries:
            self.assertIn("from", entry)
            self.assertIn("to", entry)
            self.assertIn("changed_at", entry)
            self.assertIn("changed_by", entry)

    # =========================================================================
    # 5. SEVERITY OVERRIDE & JUSTIFICATION VALIDATION
    # =========================================================================

    def test_12_manual_severity_override_and_audit(self):
        """Verifies manual severity override requires non-empty reason and records history."""
        alert = self.alert_mgr.get_alert_by_event("EVT-HIGH-002")
        aid = alert["alert_id"]

        # Reject empty reason
        with self.assertRaises(ValueError):
            self.alert_mgr.override_severity(aid, "CRITICAL", changed_by="Lead", reason="")

        with self.assertRaises(ValueError):
            self.alert_mgr.override_severity(aid, "CRITICAL", changed_by="Lead", reason="   ")

        # Reject invalid severity
        with self.assertRaises(ValueError):
            self.alert_mgr.override_severity(aid, "EXTREME", changed_by="Lead", reason="Valid reason")

        # Successful override
        updated = self.alert_mgr.override_severity(
            aid,
            "CRITICAL",
            changed_by="Tier 2 Lead",
            reason="Corroborated by external spectrum analyzer trace."
        )
        self.assertEqual(updated["severity"], "CRITICAL")
        self.assertEqual(updated["severity_overridden_by"], "Tier 2 Lead")
        self.assertIsNotNone(updated["severity_overridden_at"])

        # Verify audit history
        timeline = self.alert_mgr.get_timeline(aid)
        sev_entries = [h for h in timeline if h["history_type"] == "SEVERITY_OVERRIDE"]
        self.assertEqual(len(sev_entries), 1)
        self.assertEqual(sev_entries[0]["from"], "HIGH")
        self.assertEqual(sev_entries[0]["to"], "CRITICAL")
        self.assertEqual(sev_entries[0]["changed_by"], "Tier 2 Lead")

    # =========================================================================
    # 6. ANALYST ASSIGNMENT & ROSTER VALIDATION
    # =========================================================================

    def test_13_analyst_assignment_and_unassignment(self):
        """Verifies assignment requires registered analyst and records history."""
        alert = self.alert_mgr.get_alert_by_event("EVT-CRIT-001")
        aid = alert["alert_id"]

        # Reject unregistered analyst
        with self.assertRaises(ValueError):
            self.alert_mgr.assign_alert(aid, "Unknown Hacker", assigned_by="Lead")

        # Successful assignment to registered analyst
        assigned = self.alert_mgr.assign_alert(
            aid,
            "Analyst Alice",
            assigned_by="Tier 2 Lead",
            notes="Assigned for active triage"
        )
        self.assertEqual(assigned["assigned_to"], "Analyst Alice")
        self.assertEqual(assigned["assigned_by"], "Tier 2 Lead")
        self.assertIsNotNone(assigned["assigned_at"])

        # Unassign
        unassigned = self.alert_mgr.assign_alert(aid, None, assigned_by="Tier 2 Lead")
        self.assertIsNone(unassigned["assigned_to"])

        # Audit history verification
        timeline = self.alert_mgr.get_timeline(aid)
        assign_entries = [h for h in timeline if h["history_type"] == "ASSIGNMENT_CHANGE"]
        self.assertEqual(len(assign_entries), 2)
        self.assertEqual(assign_entries[0]["to"], "Analyst Alice")
        self.assertEqual(assign_entries[1]["to"], "UNASSIGNED")

    # =========================================================================
    # 7. VERSION-CONTROLLED ALERT NOTES
    # =========================================================================

    def test_14_alert_notes_and_version_control(self):
        """Verifies note creation, pinning, editing, and immutable version snapshots."""
        alert = self.alert_mgr.get_alert_by_event("EVT-CRIT-001")
        aid = alert["alert_id"]

        # Reject empty note
        with self.assertRaises(ValueError):
            self.alert_mgr.add_note(aid, "Analyst Alice", "   ")

        # Create note
        note = self.alert_mgr.add_note(
            aid,
            author="Analyst Alice",
            content="Initial triage indicates consistent sequence numbering.",
            is_pinned=True
        )
        nid = note["note_id"]
        self.assertEqual(note["version"], 1)
        self.assertTrue(note["is_pinned"])

        # Edit note -> version 2
        updated_note = self.alert_mgr.edit_note(
            nid,
            author="Analyst Alice",
            new_content="Updated: Discovered duplicate frames from 00:11:22:33:44:55.",
            change_summary="Appended MAC discovery"
        )
        self.assertEqual(updated_note["version"], 2)
        self.assertIn("duplicate frames", updated_note["content"])

        # Check version history
        versions = self.alert_mgr.get_note_history(nid)
        self.assertEqual(len(versions), 2)
        self.assertEqual(versions[0]["version_number"], 2)
        self.assertEqual(versions[1]["version_number"], 1)

    def test_15_dynamic_notes_count_no_drift(self):
        """Verifies notes_count is computed dynamically with zero counter drift."""
        alert = self.alert_mgr.get_alert_by_event("EVT-HIGH-002")
        aid = alert["alert_id"]
        self.assertEqual(alert["notes_count"], 0)

        # Add 2 notes
        self.alert_mgr.add_note(aid, "Analyst Bob", "Note 1")
        self.alert_mgr.add_note(aid, "Analyst Bob", "Note 2")

        updated_alert = self.alert_mgr.get_alert(aid)
        self.assertEqual(updated_alert["notes_count"], 2)

    # =========================================================================
    # 8. ESCALATION TO PHASE 5.6 INVESTIGATION
    # =========================================================================

    def test_16_escalation_to_phase5_6_investigation(self):
        """Verifies alert escalation creates investigation, links event, and sets status."""
        alert = self.alert_mgr.get_alert_by_event("EVT-CRIT-001")
        aid = alert["alert_id"]

        esc = self.alert_mgr.escalate_to_investigation(
            alert_id=aid,
            analyst="Analyst Alice",
            title="Escalated Deauth Campaign",
            description="High priority investigation escalated from critical alert."
        )
        self.assertFalse(esc["already_existed"])
        inv_id = esc["investigation_id"]
        self.assertTrue(inv_id.startswith("INV-"))

        # Verify alert updated
        refreshed_alert = self.alert_mgr.get_alert(aid)
        self.assertEqual(refreshed_alert["investigation_id"], inv_id)
        self.assertEqual(refreshed_alert["status"], "INVESTIGATING")

        # Verify idempotency
        esc2 = self.alert_mgr.escalate_to_investigation(alert_id=aid, analyst="Analyst Alice")
        self.assertTrue(esc2["already_existed"])
        self.assertEqual(esc2["investigation_id"], inv_id)

    # =========================================================================
    # 9. BOUNDED IDEMPOTENT BACKFILL
    # =========================================================================

    def test_17_bounded_idempotent_backfill(self):
        """Verifies backfill ingests only unmanaged eligible events and is idempotent."""
        # Current seeded eligible events: EVT-CRIT-001, EVT-HIGH-002, EVT-MED-003 are already ingested.
        # Add a fresh eligible event to test backfill
        now = time.time()
        fresh_event = {
            "event_id": "EVT-BACKFILL-001",
            "session_id": "SESS-02",
            "timestamp": now,
            "capture_source": "LIVE",
            "detector_name": "WiFiIsolationForest",
            "anomaly_score": -0.06,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.85,
            "forensic_reason": "Fresh backfill candidate.",
            "is_suppressed": 0
        }
        self.db.bulk_insert_events([fresh_event])

        # Run backfill
        count = self.alert_mgr.backfill(limit=500)
        self.assertEqual(count, 1)

        # Run backfill again -> should be 0 (idempotent)
        count_repeat = self.alert_mgr.backfill(limit=500)
        self.assertEqual(count_repeat, 0)

        # Verify fresh alert exists
        alert = self.alert_mgr.get_alert_by_event("EVT-BACKFILL-001")
        self.assertIsNotNone(alert)
        self.assertEqual(alert["status"], "NEW")

    # =========================================================================
    # 10. REST API ENDPOINTS END-TO-END
    # =========================================================================

    def test_18_rest_api_overview_and_listing(self):
        """Verifies /api/alerts and /api/alerts/overview endpoints."""
        ov_res = self.client.get("/api/alerts/overview")
        self.assertEqual(ov_res.status_code, 200)
        ov_data = ov_res.get_json()
        self.assertTrue(ov_data["success"])
        self.assertGreaterEqual(ov_data["data"]["total_alerts"], 3)

        list_res = self.client.get("/api/alerts?limit=10&offset=0")
        self.assertEqual(list_res.status_code, 200)
        list_data = list_res.get_json()
        self.assertTrue(list_data["success"])
        self.assertIn("total", list_data)
        self.assertGreaterEqual(len(list_data["data"]), 3)

    def test_19_rest_api_status_transition_and_validation(self):
        """Verifies /api/alerts/<id>/status transitions and error responses."""
        alert = self.alert_mgr.get_alert_by_event("EVT-BACKFILL-001")
        aid = alert["alert_id"]

        # Illegal transition: NEW -> RESOLVED returns 400
        bad_res = self.client.post(f"/api/alerts/{aid}/status", json={"status": "RESOLVED"})
        self.assertEqual(bad_res.status_code, 400)
        bad_data = bad_res.get_json()
        self.assertFalse(bad_data["success"])
        self.assertIn("allowed_transitions", bad_data)

        # Legal transition: NEW -> ACKNOWLEDGED
        good_res = self.client.post(f"/api/alerts/{aid}/status", json={
            "status": "ACKNOWLEDGED",
            "changed_by": "API Analyst",
            "reason": "Acknowledged via REST API"
        })
        self.assertEqual(good_res.status_code, 200)
        self.assertEqual(good_res.get_json()["data"]["status"], "ACKNOWLEDGED")

    def test_20_rest_api_severity_override(self):
        """Verifies /api/alerts/<id>/severity endpoint and reason requirement."""
        alert = self.alert_mgr.get_alert_by_event("EVT-BACKFILL-001")
        aid = alert["alert_id"]

        # Missing reason returns 400
        bad_res = self.client.post(f"/api/alerts/{aid}/severity", json={"severity": "CRITICAL"})
        self.assertEqual(bad_res.status_code, 400)

        # Valid override
        good_res = self.client.post(f"/api/alerts/{aid}/severity", json={
            "severity": "CRITICAL",
            "reason": "Corroborated by SOC incident report",
            "changed_by": "Lead"
        })
        self.assertEqual(good_res.status_code, 200)
        self.assertEqual(good_res.get_json()["data"]["severity"], "CRITICAL")

    def test_21_rest_api_assignment_and_notes(self):
        """Verifies assignment and note creation/editing via REST API."""
        alert = self.alert_mgr.get_alert_by_event("EVT-BACKFILL-001")
        aid = alert["alert_id"]

        # Assign
        assign_res = self.client.post(f"/api/alerts/{aid}/assign", json={
            "assigned_to": "Analyst Bob",
            "assigned_by": "Lead"
        })
        self.assertEqual(assign_res.status_code, 200)
        self.assertEqual(assign_res.get_json()["data"]["assigned_to"], "Analyst Bob")

        # Add note
        note_res = self.client.post(f"/api/alerts/{aid}/notes", json={
            "author": "Analyst Bob",
            "content": "API created note content",
            "is_pinned": True
        })
        self.assertEqual(note_res.status_code, 201)
        nid = note_res.get_json()["data"]["note_id"]

        # Patch note
        edit_res = self.client.patch(f"/api/alerts/notes/{nid}", json={
            "author": "Analyst Bob",
            "content": "API updated note content"
        })
        self.assertEqual(edit_res.status_code, 200)
        self.assertEqual(edit_res.get_json()["data"]["version"], 2)

        # Get versions
        ver_res = self.client.get(f"/api/alerts/notes/{nid}/versions")
        self.assertEqual(ver_res.status_code, 200)
        self.assertEqual(len(ver_res.get_json()["data"]), 2)

    def test_22_rest_api_backfill_and_security_disclaimer(self):
        """Verifies dev-mode backfill endpoint and security limitation disclaimer."""
        res = self.client.post("/api/alerts/backfill", json={"limit": 50})
        self.assertEqual(res.status_code, 200)
        data = res.get_json()
        self.assertTrue(data["success"])
        self.assertIn("security_disclaimer", data)
        self.assertIn("Dev-mode", data["security_disclaimer"])

    def test_23_rest_api_detail_history_notes_analysts(self):
        """Verifies GET /api/alerts/<id>, /history, /notes, and /analysts endpoints."""
        alert = self.alert_mgr.get_alert_by_event("EVT-CRIT-001")
        aid = alert["alert_id"]

        # Detail endpoint
        det_res = self.client.get(f"/api/alerts/{aid}")
        self.assertEqual(det_res.status_code, 200)
        det_data = det_res.get_json()
        self.assertTrue(det_data["success"])
        self.assertEqual(det_data["data"]["alert_id"], aid)

        # 404 for nonexistent
        not_found_res = self.client.get("/api/alerts/ALT-NONEXISTENT")
        self.assertEqual(not_found_res.status_code, 404)

        # History endpoint
        hist_res = self.client.get(f"/api/alerts/{aid}/history")
        self.assertEqual(hist_res.status_code, 200)
        self.assertTrue(hist_res.get_json()["success"])
        self.assertIsInstance(hist_res.get_json()["data"], list)

        # Notes list endpoint
        notes_res = self.client.get(f"/api/alerts/{aid}/notes")
        self.assertEqual(notes_res.status_code, 200)
        self.assertTrue(notes_res.get_json()["success"])
        self.assertIsInstance(notes_res.get_json()["data"], list)

        # Analysts roster endpoint
        analysts_res = self.client.get("/api/alerts/analysts")
        self.assertEqual(analysts_res.status_code, 200)
        self.assertTrue(analysts_res.get_json()["success"])
        self.assertIn("SOC Analyst", analysts_res.get_json()["data"])

    def test_24_rest_api_investigate_escalation(self):
        """Verifies POST /api/alerts/<id>/investigate escalates alert to investigation."""
        alert = self.alert_mgr.get_alert_by_event("EVT-HIGH-002")
        aid = alert["alert_id"]

        esc_res = self.client.post(f"/api/alerts/{aid}/investigate", json={
            "analyst": "Analyst Bob",
            "title": "API Escalated Investigation",
            "description": "Triggered via REST API escalation"
        })
        self.assertEqual(esc_res.status_code, 200)
        esc_data = esc_res.get_json()
        self.assertTrue(esc_data["success"])
        self.assertIn("investigation_id", esc_data["data"])
        self.assertTrue(esc_data["data"]["investigation_id"].startswith("INV-"))

    def test_25_cli_manage_alerts_execution(self):
        """Verifies scripts/manage_alerts.py CLI commands (status, list, backfill)."""
        import subprocess
        python_exe = sys.executable

        # Status command
        res_status = subprocess.run(
            [python_exe, "scripts/manage_alerts.py", "status"],
            capture_output=True,
            text=True
        )
        self.assertEqual(res_status.returncode, 0)
        self.assertIn("WI-FI SOC PLATFORM", res_status.stdout)

        # List command
        res_list = subprocess.run(
            [python_exe, "scripts/manage_alerts.py", "list", "--limit", "5"],
            capture_output=True,
            text=True
        )
        self.assertEqual(res_list.returncode, 0)
        self.assertIn("ALERTS LISTING", res_list.stdout)

        # Backfill command
        res_bf = subprocess.run(
            [python_exe, "scripts/manage_alerts.py", "backfill", "--limit", "10"],
            capture_output=True,
            text=True
        )
        self.assertEqual(res_bf.returncode, 0)
        self.assertIn("OPERATIONAL ALERT BACKFILL", res_bf.stdout)


if __name__ == "__main__":
    unittest.main()
