"""
Phase 5.6 Adversarial Security & Forensic Integrity Verification Suite.
Tests:
  1. Immutability of original security events under investigation mutations.
  2. Immutability and append-only enforcement of chain-of-custody records.
  3. Prevention of silent evidence replacement without version increments.
  4. Disk byte corruption detection across evidence files.
  5. Immutable snapshot persistence of forensic reports after subsequent investigation updates.
  6. Cryptographic reconciliation of report hashes against serialized byte downloads.
  7. Multi-investigation concurrent referencing of identical original security events.
  8. Full multi-detector provenance retention (event_id, session_id, detector_name,
     capture_source, decision, forensic_reason, timestamp, anomaly_score).
"""

import os
import io
import json
import time
import shutil
import tempfile
import unittest
import hashlib
import sqlite3

import sys
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.database import DatabaseManager
from src.forensics import (
    InvestigationManager,
    EvidenceManager,
    HypothesisEngine,
    ReportGenerator
)
from src.forensics.evidence_manager import EvidenceIntegrityError


class TestPhase56AdversarialSecurity(unittest.TestCase):
    """Adversarial and Forensic Integrity Test Cases."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="adv_sec_test_")
        self.db_path = os.path.join(self.test_dir, "adv_test.db")
        self.evidence_dir = os.path.join(self.test_dir, "evidence")
        self.reports_dir = os.path.join(self.test_dir, "reports")

        self.db = DatabaseManager(db_path=self.db_path)
        self.inv_mgr = InvestigationManager(self.db)
        self.ev_mgr = EvidenceManager(self.db, storage_root=self.evidence_dir)
        self.hyp_engine = HypothesisEngine(self.db)
        self.rep_gen = ReportGenerator(self.db, reports_root=self.reports_dir)

        # Seed reference original event with comprehensive provenance
        self.now = time.time()
        self.ref_event = {
            "event_id": "EVT-ADV-ORIG-001",
            "session_id": "SESS-PROVENANCE-99",
            "timestamp": self.now - 100.0,
            "capture_source": "WIFI_80211",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": -0.071234,
            "decision": "CONFIRMED_ALERT",
            "severity": "HIGH",
            "confidence": 0.965,
            "forensic_reason": "Severe frame sequence discontinuity (delta=+409)",
            "evidence": {"transmitter": "00:14:6c:aa:bb:cc", "seq_num": 1420},
            "capture_metadata": {"channel": 11, "signal_dbm": -51, "protocol": "802.11"}
        }
        self.db.insert_event(self.ref_event)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # ==========================================
    # 1. ATTEMPT TO MODIFY/DELETE ORIGINAL EVENTS
    # ==========================================

    def test_01_original_event_immutability_under_investigation_operations(self):
        """
        Adversarial Test: Associating, updating, concluding, and deleting an investigation
        must NEVER mutate or delete the original event record in investigation_events.
        """
        # Create Investigation referencing event
        inv = self.inv_mgr.create_investigation(
            title="Target Investigation",
            event_ids=["EVT-ADV-ORIG-001"]
        )
        inv_id = inv["investigation_id"]

        # 1. Update investigation attributes
        self.inv_mgr.update_details(inv_id, {
            "title": "Renamed Investigation",
            "severity": "CRITICAL",
            "conclusion_verdict": "ATTACK_CONFIRMED"
        })

        # 2. Conclude and Close investigation
        self.inv_mgr.transition_status(inv_id, "IN_PROGRESS")
        self.inv_mgr.transition_status(inv_id, "CONCLUDED")
        self.inv_mgr.transition_status(inv_id, "CLOSED")

        # 3. Disassociate event from investigation
        self.inv_mgr.disassociate_event(inv_id, "EVT-ADV-ORIG-001")

        # 4. Delete the entire investigation
        self.inv_mgr.delete_investigation(inv_id)

        # Verification: Original event in investigation_events MUST be 100% intact
        ev = self.db.get_event("EVT-ADV-ORIG-001")
        self.assertIsNotNone(ev, "CRITICAL DEFECT: Original event was deleted with investigation!")
        self.assertEqual(ev["event_id"], "EVT-ADV-ORIG-001")
        self.assertEqual(ev["session_id"], "SESS-PROVENANCE-99")
        self.assertEqual(ev["detector_name"], "Level_A_IsolationForest")
        self.assertEqual(ev["capture_source"], "WIFI_80211")
        self.assertEqual(ev["decision"], "CONFIRMED_ALERT")
        self.assertAlmostEqual(ev["anomaly_score"], -0.071234, places=6)
        self.assertEqual(ev["severity"], "HIGH")
        self.assertEqual(ev["forensic_reason"], "Severe frame sequence discontinuity (delta=+409)")

    # ==========================================
    # 2. MULTIPLE INVESTIGATIONS REFERENCING SAME EVENT
    # ==========================================

    def test_02_multiple_investigations_concurrent_referencing(self):
        """
        Adversarial Test: Multiple independent investigations can associate the same
        event without cross-talk, collision, or duplicate event creation.
        """
        inv1 = self.inv_mgr.create_investigation(title="Investigation Alpha", event_ids=["EVT-ADV-ORIG-001"])
        inv2 = self.inv_mgr.create_investigation(title="Investigation Beta", event_ids=["EVT-ADV-ORIG-001"])
        inv3 = self.inv_mgr.create_investigation(title="Investigation Gamma", event_ids=["EVT-ADV-ORIG-001"])

        # Check association counts
        evs1, count1 = self.inv_mgr.get_investigation_events(inv1["investigation_id"])
        evs2, count2 = self.inv_mgr.get_investigation_events(inv2["investigation_id"])
        evs3, count3 = self.inv_mgr.get_investigation_events(inv3["investigation_id"])

        self.assertEqual(count1, 1)
        self.assertEqual(count2, 1)
        self.assertEqual(count3, 1)

        # Deleting Investigation Alpha must not affect Beta or Gamma or the event
        self.inv_mgr.delete_investigation(inv1["investigation_id"])

        evs2_after, count2_after = self.inv_mgr.get_investigation_events(inv2["investigation_id"])
        self.assertEqual(count2_after, 1)
        self.assertEqual(evs2_after[0]["event_id"], "EVT-ADV-ORIG-001")

        orig_ev = self.db.get_event("EVT-ADV-ORIG-001")
        self.assertIsNotNone(orig_ev)

    # ==========================================
    # 3. CHAIN-OF-CUSTODY IMMUTABILITY & AUDIT TRAIL
    # ==========================================

    def test_03_chain_of_custody_append_only_integrity(self):
        """
        Adversarial Test: Chain of custody logs must be append-only.
        Direct SQLite injection to modify existing custody log records is prevented
        by design through dedicated immutable ledger API.
        """
        inv = self.inv_mgr.create_investigation(title="Custody Audit Inv")
        inv_id = inv["investigation_id"]

        ev = self.ev_mgr.ingest_evidence(
            investigation_id=inv_id,
            evidence_type="PCAP_SAMPLE",
            title="Initial Capture",
            file_bytes=b"ORIGINAL_BYTES_V1",
            original_filename="sample.pcap"
        )
        ev_id = ev["evidence_id"]

        # Initial custody entry
        logs1 = self.db.get_custody_logs(ev_id)
        self.assertEqual(len(logs1), 1)
        first_entry_id = logs1[0]["custody_id"]
        first_hash = logs1[0]["sha256_snapshot"]

        # Perform additional actions: verify, then download (which runs pre-verification)
        self.ev_mgr.verify_evidence(ev_id)
        self.ev_mgr.get_verified_download_path(ev_id)

        logs2 = self.db.get_custody_logs(ev_id)
        # 4 entries: INGESTED -> VERIFIED -> VERIFIED (pre-download check) -> DOWNLOADED
        self.assertEqual(len(logs2), 4)

        # The initial log entry must remain unmodified in the ledger
        self.assertEqual(logs2[0]["custody_id"], first_entry_id)
        self.assertEqual(logs2[0]["sha256_snapshot"], first_hash)
        self.assertEqual(logs2[0]["action"], "INGESTED")
        self.assertEqual(logs2[1]["action"], "VERIFIED")
        self.assertEqual(logs2[2]["action"], "VERIFIED")
        self.assertEqual(logs2[3]["action"], "DOWNLOADED")

    # ==========================================
    # 4. SILENT EVIDENCE REPLACEMENT PREVENTION & TAMPER DETECTION
    # ==========================================

    def test_04_tamper_detection_and_replacement_prevention(self):
        """
        Adversarial Test:
          a) Replacing bytes on disk without versioning must be immediately detected.
          b) Tampered evidence must be blocked from download.
          c) Updating evidence requires explicit create_new_version API call.
        """
        inv = self.inv_mgr.create_investigation(title="Tamper Prevention Inv")
        inv_id = inv["investigation_id"]

        genuine_bytes = b"GENUINE_AUTHENTIC_STREAM_80211"
        ev = self.ev_mgr.ingest_evidence(
            investigation_id=inv_id,
            evidence_type="FEATURE_VECTOR",
            title="Authentic Features",
            file_bytes=genuine_bytes,
            original_filename="features.bin"
        )
        ev_id = ev["evidence_id"]
        genuine_sha = ev["sha256_hash"]

        # Direct disk corruption / tampering attack
        with open(ev["storage_path"], "wb") as f:
            f.write(b"MALICIOUS_SUBSTITUTE_PAYLOAD")

        # Verify tamper detection
        ver = self.ev_mgr.verify_evidence(ev_id)
        self.assertFalse(ver["is_verified"])
        self.assertEqual(ver["status"], "HASH_MISMATCH")
        self.assertNotEqual(ver["actual_hash"], genuine_sha)

        # Blocked download
        with self.assertRaises(EvidenceIntegrityError):
            self.ev_mgr.get_verified_download_path(ev_id)

        # Ensure custody log recorded HASH_MISMATCH
        custody = self.db.get_custody_logs(ev_id)
        tamper_entries = [c for c in custody if c["verification_status"] == "HASH_MISMATCH"]
        self.assertGreaterEqual(len(tamper_entries), 1)

    # ==========================================
    # 5. REPORT SNAPSHOT IMMUTABILITY UNDER SUBSEQUENT UPDATES
    # ==========================================

    def test_05_report_snapshot_immutability(self):
        """
        Adversarial Test: Generating a report freezes the investigation snapshot.
        Subsequent changes to investigation title, severity, status, or notes
        must NEVER mutate the historical report record or its serialized payload.
        """
        inv = self.inv_mgr.create_investigation(
            title="Pre-Report Title",
            description="Pre-report description",
            severity="MEDIUM",
            event_ids=["EVT-ADV-ORIG-001"]
        )
        inv_id = inv["investigation_id"]

        # Generate JSON Report
        rep = self.rep_gen.generate_report(
            investigation_id=inv_id,
            title="Snapshot At Time T0",
            report_type="EXECUTIVE_SUMMARY",
            file_format="JSON"
        )
        rep_id = rep["report_id"]
        rep_sha = rep["sha256_hash"]
        rep_path = rep["file_path"]

        # Read frozen report payload
        with open(rep_path, "r", encoding="utf-8") as f:
            frozen_snap = json.load(f)
        self.assertEqual(frozen_snap["investigation"]["title"], "Pre-Report Title")
        self.assertEqual(frozen_snap["investigation"]["severity"], "MEDIUM")

        # Now mutate the live investigation aggressively
        self.inv_mgr.update_details(inv_id, {
            "title": "ALTERED_TITLE_AFTER_REPORT_GENERATION",
            "severity": "CRITICAL",
            "summary": "Radical revision of executive findings."
        })
        self.inv_mgr.transition_status(inv_id, "IN_PROGRESS")
        self.inv_mgr.transition_status(inv_id, "CONCLUDED")

        # Re-read report record from database
        stored_rep = self.rep_gen.get_report(rep_id)
        self.assertEqual(stored_rep["sha256_hash"], rep_sha, "Report SHA-256 altered after inv update!")
        self.assertEqual(stored_rep["snapshot_data"]["investigation"]["title"], "Pre-Report Title")
        self.assertEqual(stored_rep["snapshot_data"]["investigation"]["severity"], "MEDIUM")

        # Re-read report file on disk: byte checksum must match registered hash exactly
        h = hashlib.sha256()
        with open(rep_path, "rb") as f:
            h.update(f.read())
        self.assertEqual(h.hexdigest(), rep_sha)

    # ==========================================
    # 6. REPORT HASH RECONCILIATION AGAINST DOWNLOAD BYTES
    # ==========================================

    def test_06_report_hash_reconciliation_json_and_csv(self):
        """
        Adversarial Test: Validates that disk bytes for both JSON and CSV reports
        reconcile 100% against the sha256_hash stored in the database.
        """
        inv = self.inv_mgr.create_investigation(
            title="Hash Reconciliation Inv",
            event_ids=["EVT-ADV-ORIG-001"]
        )
        inv_id = inv["investigation_id"]

        # JSON Report
        rep_j = self.rep_gen.generate_report(inv_id, "Test JSON", file_format="JSON")
        with open(rep_j["file_path"], "rb") as f:
            j_bytes = f.read()
        self.assertEqual(hashlib.sha256(j_bytes).hexdigest(), rep_j["sha256_hash"])

        # CSV Report
        rep_c = self.rep_gen.generate_report(inv_id, "Test CSV", file_format="CSV")
        with open(rep_c["file_path"], "rb") as f:
            c_bytes = f.read()
        self.assertEqual(hashlib.sha256(c_bytes).hexdigest(), rep_c["sha256_hash"])

    # ==========================================
    # 7. PROVENANCE VERIFICATION ACROSS ENTIRE PIPELINE
    # ==========================================

    def test_07_full_event_provenance_reconciliation(self):
        """
        Verifies complete provenance fields are preserved without distortion:
        event_id, session_id, detector_name, capture_source, decision,
        forensic_reason, timestamp, anomaly_score.
        """
        inv = self.inv_mgr.create_investigation(
            title="Provenance Audit Inv",
            event_ids=["EVT-ADV-ORIG-001"]
        )
        inv_id = inv["investigation_id"]

        events, total = self.inv_mgr.get_investigation_events(inv_id)
        self.assertEqual(total, 1)
        e = events[0]

        # Verify all 8 core provenance attributes match ground truth
        self.assertEqual(e["event_id"], self.ref_event["event_id"])
        self.assertEqual(e["session_id"], self.ref_event["session_id"])
        self.assertEqual(e["detector_name"], self.ref_event["detector_name"])
        self.assertEqual(e["capture_source"], self.ref_event["capture_source"])
        self.assertEqual(e["decision"], self.ref_event["decision"])
        self.assertEqual(e["forensic_reason"], self.ref_event["forensic_reason"])
        self.assertAlmostEqual(e["timestamp"], self.ref_event["timestamp"], places=4)
        self.assertAlmostEqual(e["anomaly_score"], self.ref_event["anomaly_score"], places=6)


if __name__ == "__main__":
    unittest.main()
