"""
Comprehensive Automated Test Suite for Phase 5.6:
Security Investigation & Forensic Reporting Centre.
Validates:
  1. Investigation Lifecycle State Machine
  2. Non-Destructive Event Association & Provenance Preservation (Principle 1)
  3. Multi-Dimensional Event Correlation Engine
  4. Evidence Ingestion, SHA-256 Verification & Tamper Detection (Principle 3)
  5. Evidence Versioning & Append-Only Chain of Custody
  6. Hypotheses & Conservative Attack Attribution (Principle 2)
  7. Version-Controlled Analyst Notes
  8. Chronological Timeline & Governance Audit Ledger
  9. Forensic Report Snapshots (JSON & CSV, strictly Zero PDF)
  10. REST API Endpoints End-to-End
"""

import os
import io
import json
import time
import shutil
import tempfile
import unittest
import hashlib

import sys
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.app import create_app
from src.dashboard.database import DatabaseManager
from src.forensics import (
    InvestigationManager,
    CorrelationEngine,
    EvidenceManager,
    HypothesisEngine,
    ReportGenerator
)
from src.forensics.evidence_manager import EvidenceIntegrityError


class TestPhase56Forensics(unittest.TestCase):
    """Unit and Integration tests for the Phase 5.6 Forensic Subsystem."""

    @classmethod
    def setUpClass(cls):
        cls.test_dir = tempfile.mkdtemp(prefix="test_phase5_6_")
        cls.db_path = os.path.join(cls.test_dir, "forensics_test.db")
        cls.evidence_dir = os.path.join(cls.test_dir, "evidence")
        cls.reports_dir = os.path.join(cls.test_dir, "reports")

        cls.db = DatabaseManager(db_path=cls.db_path)
        cls.inv_mgr = InvestigationManager(cls.db)
        cls.corr_engine = CorrelationEngine(cls.db)
        cls.ev_mgr = EvidenceManager(cls.db, storage_root=cls.evidence_dir)
        cls.hyp_engine = HypothesisEngine(cls.db)
        cls.rep_gen = ReportGenerator(cls.db, reports_root=cls.reports_dir)

        # Seed realistic multi-detector security events
        cls._seed_test_events()

        # Set up Flask test client
        cls.app = create_app({
            "TESTING": True,
            "DATABASE_PATH": cls.db_path
        })
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.test_dir, ignore_errors=True)

    @classmethod
    def _seed_test_events(cls):
        """Seeds multi-source raw events preserving exact original schema."""
        now = time.time()
        events = [
            # Event 1: Level A single frame anomaly
            {
                "event_id": "EVT-TEST-001",
                "session_id": "SESS-LIVE-01",
                "timestamp": now - 30.0,
                "capture_source": "LIVE",
                "detector_name": "Level_A_IsolationForest",
                "anomaly_score": -0.052,
                "decision": "CONFIRMED_ALERT",
                "severity": "HIGH",
                "confidence": 0.95,
                "forensic_reason": "High framing distortion in sequence numbers",
                "evidence": {"transmitter": "00:14:6c:7e:40:80", "top_feature": "seq_delta"},
                "capture_metadata": {"channel": 6, "signal_dbm": -42}
            },
            # Event 2: Level B macro channel deauth flood
            {
                "event_id": "EVT-TEST-002",
                "session_id": "SESS-LIVE-01",
                "timestamp": now - 25.0,
                "capture_source": "LIVE",
                "detector_name": "Level_B_ChannelDetector",
                "anomaly_score": -0.038,
                "decision": "CONFIRMED_ALERT",
                "severity": "CRITICAL",
                "confidence": 0.98,
                "forensic_reason": "Channel deauthentication burst detected",
                "evidence": {"transmitter": "00:14:6c:7e:40:80", "channel_state": "DEAUTH_FLOOD"},
                "capture_metadata": {"channel": 6}
            },
            # Event 3: Contextual Arbitrator Suppressed False Alarm (Victim Degraded)
            {
                "event_id": "EVT-TEST-003",
                "session_id": "SESS-LIVE-01",
                "timestamp": now - 20.0,
                "capture_source": "LIVE",
                "detector_name": "ContextualArbitrator",
                "anomaly_score": -0.088,
                "decision": "VICTIM_DEGRADED",
                "severity": "LOW",
                "confidence": 0.85,
                "forensic_reason": "Victim frame degraded during macro channel disruption",
                "evidence": {"transmitter": "aa:bb:cc:dd:ee:01", "is_suppressed": True},
                "capture_metadata": {"channel": 6}
            },
            # Event 4: Host-IP Layer 4 Syn Flood
            {
                "event_id": "EVT-TEST-004",
                "session_id": "SESS-HOST-01",
                "timestamp": now - 15.0,
                "capture_source": "HOST_IP",
                "detector_name": "Host_Anomaly_Detector",
                "anomaly_score": -0.045,
                "decision": "CONFIRMED_ALERT",
                "severity": "HIGH",
                "confidence": 0.92,
                "forensic_reason": "Excessive half-open SYN packets from single host",
                "evidence": {"src_ip": "192.168.1.105", "dst_port": 80},
                "capture_metadata": {"src_ip": "192.168.1.105", "protocol": "TCP"}
            }
        ]
        cls.db.bulk_insert_events(events)

    # ==========================================
    # 1. INVESTIGATION LIFECYCLE & STATE MACHINE
    # ==========================================

    def test_01_investigation_lifecycle_state_machine(self):
        """Verifies state machine: OPEN -> IN_PROGRESS -> UNDER_REVIEW -> CONCLUDED -> CLOSED -> REOPENED."""
        inv = self.inv_mgr.create_investigation(
            title="State Machine Lifecycle Verification",
            description="Testing strictly enforced state transitions.",
            severity="HIGH",
            priority="URGENT",
            actor="Lead Architect"
        )
        inv_id = inv["investigation_id"]
        self.assertEqual(inv["status"], "OPEN")
        self.assertIsNone(inv["closed_at"])

        # Invalid transition: OPEN cannot jump directly to CONCLUDED
        with self.assertRaises(ValueError):
            self.inv_mgr.transition_status(inv_id, "CONCLUDED")

        # Valid transition: OPEN -> IN_PROGRESS
        res1 = self.inv_mgr.transition_status(inv_id, "IN_PROGRESS", actor="Tier 2 Analyst")
        self.assertEqual(res1["status"], "IN_PROGRESS")

        # Valid transition: IN_PROGRESS -> UNDER_REVIEW
        res2 = self.inv_mgr.transition_status(inv_id, "UNDER_REVIEW")
        self.assertEqual(res2["status"], "UNDER_REVIEW")

        # Valid transition: UNDER_REVIEW -> CONCLUDED
        res3 = self.inv_mgr.transition_status(inv_id, "CONCLUDED")
        self.assertEqual(res3["status"], "CONCLUDED")

        # Valid transition: CONCLUDED -> CLOSED (sets closed_at)
        res4 = self.inv_mgr.transition_status(inv_id, "CLOSED")
        self.assertEqual(res4["status"], "CLOSED")
        self.assertIsNotNone(res4["closed_at"])

        # Valid transition: CLOSED -> REOPENED (clears closed_at)
        res5 = self.inv_mgr.transition_status(inv_id, "REOPENED")
        self.assertEqual(res5["status"], "REOPENED")
        self.assertIsNone(res5["closed_at"])

    # ==========================================
    # 2. EVENT PRESERVATION LAYER (PRINCIPLE 1)
    # ==========================================

    def test_02_event_preservation_and_immutability(self):
        """Verifies event association does NOT alter, overwrite, or mutate original events."""
        # Query pre-association event record
        original_ev = self.db.get_event("EVT-TEST-001")
        self.assertIsNotNone(original_ev)
        orig_score = original_ev["anomaly_score"]
        orig_detector = original_ev["detector_name"]
        orig_decision = original_ev["decision"]

        # Create investigation and associate event
        inv = self.inv_mgr.create_investigation(
            title="Preservation Audit Inv",
            event_ids=["EVT-TEST-001", "EVT-TEST-002"]
        )
        inv_id = inv["investigation_id"]

        # Query post-association event record
        post_ev = self.db.get_event("EVT-TEST-001")
        self.assertEqual(post_ev["anomaly_score"], orig_score)
        self.assertEqual(post_ev["detector_name"], orig_detector)
        self.assertEqual(post_ev["decision"], orig_decision)

        # Retrieve through investigation associations
        inv_events, total = self.inv_mgr.get_investigation_events(inv_id)
        self.assertEqual(total, 2)
        event_ids = [e["event_id"] for e in inv_events]
        self.assertIn("EVT-TEST-001", event_ids)
        self.assertIn("EVT-TEST-002", event_ids)

        # Disassociate event
        self.inv_mgr.disassociate_event(inv_id, "EVT-TEST-001")
        inv_events_after, total_after = self.inv_mgr.get_investigation_events(inv_id)
        self.assertEqual(total_after, 1)

        # Confirm original event record STILL exists in investigation_events table
        still_exists = self.db.get_event("EVT-TEST-001")
        self.assertIsNotNone(still_exists)

    def test_03_multi_detector_and_suppression_distinction(self):
        """Verifies strict distinction between Level A, Level B, suppressed, and Host-IP events."""
        ev_suppressed = self.db.get_event("EVT-TEST-003")
        self.assertTrue(ev_suppressed["is_suppressed"])
        self.assertEqual(ev_suppressed["decision"], "VICTIM_DEGRADED")

        ev_host = self.db.get_event("EVT-TEST-004")
        self.assertEqual(ev_host["detector_name"], "Host_Anomaly_Detector")
        self.assertEqual(ev_host["capture_source"], "HOST_IP")

    # ==========================================
    # 3. CORRELATION ENGINE
    # ==========================================

    def test_04_multi_dimensional_correlation_engine(self):
        """Verifies temporal and entity clustering across multi-detector events."""
        clusters = self.corr_engine.correlate_events(
            time_window_sec=60.0,
            transmitter="00:14:6c:7e:40:80",
            include_suppressed=True
        )
        self.assertGreaterEqual(len(clusters), 1)
        cluster = clusters[0]
        self.assertEqual(cluster["entity"], "00:14:6c:7e:40:80")
        self.assertIn("Level_A_IsolationForest", cluster["detectors_involved"])
        self.assertIn("Level_B_ChannelDetector", cluster["detectors_involved"])
        self.assertEqual(cluster["recommended_severity"], "CRITICAL")
        self.assertIn("EVT-TEST-001", cluster["event_ids"])
        self.assertIn("EVT-TEST-002", cluster["event_ids"])

    # ==========================================
    # 4. EVIDENCE MANAGEMENT & CHAIN OF CUSTODY (PRINCIPLE 3)
    # ==========================================

    def test_05_evidence_ingestion_and_post_storage_verification(self):
        """Verifies transactional write with immediate disk SHA-256 validation."""
        inv = self.inv_mgr.create_investigation(title="Evidence Ingestion Test")
        inv_id = inv["investigation_id"]

        test_bytes = b"\x00\x00\x00\x20PCAP_RECORD_MOCK_PAYLOAD_FORENSIC_12345"
        expected_sha = hashlib.sha256(test_bytes).hexdigest()

        ev = self.ev_mgr.ingest_evidence(
            investigation_id=inv_id,
            evidence_type="PCAP_SAMPLE",
            title="Beacon Stream Extract",
            file_bytes=test_bytes,
            original_filename="sample_beacons.pcap",
            uploaded_by="Lead Forensics Specialist"
        )
        self.assertEqual(ev["sha256_hash"], expected_sha)
        self.assertTrue(ev["is_verified"])
        self.assertTrue(os.path.exists(ev["storage_path"]))

        # Verify initial INGESTED chain of custody entry
        custody = self.db.get_custody_logs(ev["evidence_id"])
        self.assertGreaterEqual(len(custody), 1)
        self.assertEqual(custody[0]["action"], "INGESTED")
        self.assertEqual(custody[0]["verification_status"], "VERIFIED_MATCH")
        self.assertEqual(custody[0]["sha256_snapshot"], expected_sha)

    def test_06_tamper_detection_and_download_safeguard(self):
        """Verifies tamper detection triggers HASH_MISMATCH and download abort."""
        inv = self.inv_mgr.create_investigation(title="Tamper Audit Inv")
        inv_id = inv["investigation_id"]

        original_bytes = b"GENUINE_EVIDENCE_STREAM_DATA"
        ev = self.ev_mgr.ingest_evidence(
            investigation_id=inv_id,
            evidence_type="CSV_FRAME_LOG",
            title="Frame Log",
            file_bytes=original_bytes,
            original_filename="frames.csv"
        )
        ev_id = ev["evidence_id"]

        # Tamper with file on disk directly
        with open(ev["storage_path"], "wb") as f:
            f.write(b"CORRUPTED_TAMPERED_DATA_BYTES")

        # Run verification: must catch mismatch
        ver_res = self.ev_mgr.verify_evidence(ev_id)
        self.assertFalse(ver_res["is_verified"])
        self.assertEqual(ver_res["status"], "HASH_MISMATCH")

        # Attempting download must fail with EvidenceIntegrityError
        with self.assertRaises(EvidenceIntegrityError):
            self.ev_mgr.get_verified_download_path(ev_id)

    def test_07_evidence_versioning(self):
        """Verifies immutable historical version creation."""
        inv = self.inv_mgr.create_investigation(title="Versioning Inv")
        inv_id = inv["investigation_id"]

        v1_bytes = b"VERSION_1_METRIC_DATA"
        ev = self.ev_mgr.ingest_evidence(
            investigation_id=inv_id,
            evidence_type="METRIC_EXPORT",
            title="Metrics",
            file_bytes=v1_bytes,
            original_filename="metrics.json"
        )
        ev_id = ev["evidence_id"]

        # Create Version 2
        v2_bytes = b"VERSION_2_METRIC_DATA_ANNOTATED"
        v2_res = self.ev_mgr.create_new_version(
            evidence_id=ev_id,
            new_file_bytes=v2_bytes,
            change_summary="Appended entropy calculation",
            created_by="Analyst Bob"
        )
        self.assertEqual(v2_res["version_number"], 2)

        # Check versions list
        versions = self.db.get_evidence_versions(ev_id)
        self.assertEqual(len(versions), 2)
        self.assertEqual(versions[0]["version_number"], 1)
        self.assertEqual(versions[1]["version_number"], 2)

    # ==========================================
    # 5. HYPOTHESES & CONSERVATIVE ATTRIBUTION (PRINCIPLE 2)
    # ==========================================

    def test_08_conservative_attribution_safeguards(self):
        """Verifies default to INSUFFICIENT EVIDENCE FOR ATTRIBUTION when lacking proof."""
        inv = self.inv_mgr.create_investigation(title="Attribution Safeguard Inv")
        inv_id = inv["investigation_id"]

        # Propose hypothesis with zero corroborating evidence
        hyp = self.hyp_engine.create_hypothesis(
            investigation_id=inv_id,
            title="Suspected Deauth Flood",
            attack_family="DEAUTH_FLOOD",
            statement="Speculative attack theory."
        )
        hyp_id = hyp["hypothesis_id"]

        # Evaluating attribution without corroborating evidence defaults to INSUFFICIENT_EVIDENCE
        eval_res = self.hyp_engine.evaluate_attribution(hyp_id)
        self.assertEqual(eval_res["confidence_level"], "INSUFFICIENT_EVIDENCE")

        # Link an anomaly event without frame captures: should yield LOW confidence
        self.hyp_engine.link_evidence(
            hypothesis_id=hyp_id,
            event_id="EVT-TEST-001",
            relation_type="SUPPORTS",
            reasoning="Single frame statistical anomaly observed"
        )
        eval_low = self.hyp_engine.evaluate_attribution(hyp_id)
        self.assertEqual(eval_low["confidence_level"], "LOW")

        # Finalize verdict
        verdict = self.hyp_engine.set_verdict(
            hypothesis_id=hyp_id,
            status="INCONCLUSIVE",
            verdict_rationale="Insufficient protocol framing captures to prove adversary deauth injection.",
            actor="SOC Lead"
        )
        self.assertEqual(verdict["status"], "INCONCLUSIVE")

    # ==========================================
    # 6. VERSION-CONTROLLED ANALYST NOTES
    # ==========================================

    def test_09_analyst_notes_version_history(self):
        """Verifies revision tracking on analyst note edits."""
        inv = self.inv_mgr.create_investigation(title="Analyst Notes Test")
        inv_id = inv["investigation_id"]

        note = self.db.create_note({
            "investigation_id": inv_id,
            "author": "Analyst Alice",
            "title": "Triage Observation",
            "content": "Initial note content: beacon anomaly observed.",
            "is_pinned": True
        })
        note_id = note["note_id"]
        self.assertTrue(note["is_pinned"])

        # Edit note content
        self.db.update_note(note_id, "Revised content: confirmed spoofed BSSID.", edited_by="Analyst Bob")

        versions = self.db.get_note_versions(note_id)
        self.assertEqual(len(versions), 2)
        self.assertEqual(versions[0]["version_number"], 1)
        self.assertEqual(versions[0]["content"], "Initial note content: beacon anomaly observed.")
        self.assertEqual(versions[1]["version_number"], 2)
        self.assertEqual(versions[1]["content"], "Revised content: confirmed spoofed BSSID.")

    # ==========================================
    # 7. FORENSIC REPORT GENERATOR (JSON & CSV, STRICTLY ZERO PDF)
    # ==========================================

    def test_10_forensic_reports_json_and_csv(self):
        """Verifies generation of immutable JSON and CSV reports with SHA-256 snapshots."""
        inv = self.inv_mgr.create_investigation(
            title="Forensic Reporting Test",
            event_ids=["EVT-TEST-001", "EVT-TEST-002"]
        )
        inv_id = inv["investigation_id"]

        # Generate JSON Report
        rep_json = self.rep_gen.generate_report(
            investigation_id=inv_id,
            title="Full Incident Investigation Brief",
            report_type="FULL_FORENSIC",
            file_format="JSON",
            generated_by="SOC Forensic Lead",
            notes="Formal investigation closure snapshot."
        )
        self.assertEqual(rep_json["file_format"], "JSON")
        self.assertTrue(os.path.exists(rep_json["file_path"]))

        # Verify JSON snapshot contains required sections
        with open(rep_json["file_path"], "r", encoding="utf-8") as f:
            snap_data = json.load(f)
        self.assertIn("investigation", snap_data)
        self.assertIn("event_summary", snap_data)
        self.assertIn("timeline_snapshot", snap_data)
        self.assertIn("audit_trail_snapshot", snap_data)
        self.assertEqual(snap_data["event_summary"]["total_associated_events"], 2)

        # Generate CSV Report
        rep_csv = self.rep_gen.generate_report(
            investigation_id=inv_id,
            title="Tabular Event & Timeline Export",
            report_type="TECHNICAL_TIMELINE",
            file_format="CSV",
            generated_by="SOC Forensic Lead"
        )
        self.assertEqual(rep_csv["file_format"], "CSV")
        self.assertTrue(os.path.exists(rep_csv["file_path"]))

        # Check CSV content structure
        with open(rep_csv["file_path"], "r", encoding="utf-8") as f:
            csv_text = f.read()
        self.assertIn("=== INVESTIGATION REPORT SUMMARY ===", csv_text)
        self.assertIn("=== ASSOCIATED SECURITY EVENTS ===", csv_text)

        # Verify Report Immutability: neither report modified original investigation
        re_queried_inv = self.db.get_investigation(inv_id)
        self.assertEqual(re_queried_inv["status"], "OPEN")
        self.assertEqual(re_queried_inv["event_count"], 2)

    # ==========================================
    # 8. REST API INTEGRATION TESTS
    # ==========================================

    def test_11_rest_api_investigations_endpoints(self):
        """Verifies GET, POST, PATCH /api/investigations and status transitions."""
        # POST create
        create_res = self.client.post("/api/investigations", json={
            "title": "API Test Investigation",
            "description": "Created via REST test suite",
            "severity": "HIGH",
            "priority": "HIGH"
        })
        self.assertEqual(create_res.status_code, 201)
        data = create_res.get_json()["data"]
        inv_id = data["investigation_id"]

        # GET detail
        get_res = self.client.get(f"/api/investigations/{inv_id}")
        self.assertEqual(get_res.status_code, 200)
        self.assertEqual(get_res.get_json()["data"]["title"], "API Test Investigation")

        # PATCH update
        patch_res = self.client.patch(f"/api/investigations/{inv_id}", json={
            "summary": "Updated executive summary via API",
            "conclusion_verdict": "BENIGN_ENVIRONMENTAL_BURST"
        })
        self.assertEqual(patch_res.status_code, 200)
        self.assertEqual(patch_res.get_json()["data"]["conclusion_verdict"], "BENIGN_ENVIRONMENTAL_BURST")

        # POST status transition
        status_res = self.client.post(f"/api/investigations/{inv_id}/status", json={
            "status": "IN_PROGRESS",
            "actor": "API Tester",
            "reason": "Commencing active investigation"
        })
        self.assertEqual(status_res.status_code, 200)
        self.assertEqual(status_res.get_json()["data"]["status"], "IN_PROGRESS")

    def test_12_rest_api_correlation_and_event_linking(self):
        """Verifies POST /api/investigations/correlate and event linking endpoints."""
        corr_res = self.client.post("/api/investigations/correlate", json={
            "time_window_sec": 60.0,
            "include_suppressed": True
        })
        self.assertEqual(corr_res.status_code, 200)
        clusters = corr_res.get_json()["data"]
        self.assertIsInstance(clusters, list)

        # Create investigation and link events via API
        inv_res = self.client.post("/api/investigations", json={"title": "Event Link API Inv"})
        inv_id = inv_res.get_json()["data"]["investigation_id"]

        link_res = self.client.post(f"/api/investigations/{inv_id}/events", json={
            "event_ids": ["EVT-TEST-001", "EVT-TEST-004"]
        })
        self.assertEqual(link_res.status_code, 200)
        self.assertEqual(link_res.get_json()["associated_count"], 2)

        # Retrieve linked events
        events_res = self.client.get(f"/api/investigations/{inv_id}/events")
        self.assertEqual(events_res.status_code, 200)
        self.assertEqual(events_res.get_json()["total"], 2)

        # Unlink one event
        del_res = self.client.delete(f"/api/investigations/{inv_id}/events/EVT-TEST-001")
        self.assertEqual(del_res.status_code, 200)

    def test_13_rest_api_evidence_and_custody(self):
        """Verifies evidence upload, verification, and download endpoints."""
        inv_res = self.client.post("/api/investigations", json={"title": "Evidence API Inv"})
        inv_id = inv_res.get_json()["data"]["investigation_id"]

        # POST upload evidence
        data = {
            "title": "API Uploaded Evidence",
            "evidence_type": "FEATURE_VECTOR",
            "file": (io.BytesIO(b"MOCK_FEATURE_PAYLOAD_REST_API"), "feature_payload.bin")
        }
        up_res = self.client.post(
            f"/api/investigations/{inv_id}/evidence",
            data=data,
            content_type="multipart/form-data"
        )
        self.assertEqual(up_res.status_code, 201)
        ev_id = up_res.get_json()["data"]["evidence_id"]

        # GET evidence list
        list_res = self.client.get(f"/api/investigations/{inv_id}/evidence")
        self.assertEqual(list_res.status_code, 200)
        self.assertEqual(len(list_res.get_json()["data"]), 1)

        # POST verify
        ver_res = self.client.post(f"/api/evidence/{ev_id}/verify", json={"actor": "API Verifier"})
        self.assertEqual(ver_res.status_code, 200)
        self.assertTrue(ver_res.get_json()["data"]["is_verified"])

        # GET download
        dl_res = self.client.get(f"/api/evidence/{ev_id}/download")
        self.assertEqual(dl_res.status_code, 200)
        self.assertEqual(dl_res.data, b"MOCK_FEATURE_PAYLOAD_REST_API")

    def test_14_rest_api_reports_generation_and_download(self):
        """Verifies report generation (JSON/CSV) and download endpoints."""
        inv_res = self.client.post("/api/investigations", json={"title": "Report API Inv"})
        inv_id = inv_res.get_json()["data"]["investigation_id"]

        # POST generate JSON report
        rep_res = self.client.post(f"/api/investigations/{inv_id}/reports", json={
            "title": "API Snapshot Report",
            "file_format": "JSON"
        })
        self.assertEqual(rep_res.status_code, 201)
        rep_id = rep_res.get_json()["data"]["report_id"]

        # GET download report
        dl_res = self.client.get(f"/api/reports/{rep_id}/download")
        self.assertEqual(dl_res.status_code, 200)
        self.assertIn(b"report_metadata", dl_res.data)


if __name__ == "__main__":
    unittest.main()
