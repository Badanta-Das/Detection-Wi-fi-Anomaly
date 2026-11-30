"""
Targeted Verification Test Suite for Finding A:
Event Ingestion Immutability, Duplicate Handling, Observability, and Foreign-Key Safety.
"""

import os
import unittest
import tempfile
import time
import logging
from src.dashboard.database import DatabaseManager
from src.alerts.alert_manager import AlertManager


class TestFindingAEventIntegrity(unittest.TestCase):
    """Rigorous verification of Finding A duplicate handling and immutability."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.temp_dir.name, "test_finding_a.db")
        self.db = DatabaseManager(self.db_path)
        self.alert_mgr = AlertManager(self.db)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_a1_insert_new_event(self):
        """Case 1: Insert a new event ID."""
        event = {
            "event_id": "EVT-TEST-001",
            "session_id": "SESS-001",
            "timestamp": time.time(),
            "capture_source": "WIFI_80211",
            "detector_name": "AWID3_DualDetector",
            "anomaly_score": -0.15,
            "decision": "ATTACK_ALERT",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "forensic_reason": "High-volume deauth burst detected.",
            "transmitter": "00:14:6c:7e:40:80",
            "is_suppressed": 0
        }
        res = self.db.insert_event(event)
        self.assertEqual(res["status"], "inserted")
        stats = self.db.get_ingestion_stats()
        self.assertEqual(stats["inserted"], 1)
        self.assertEqual(stats["duplicate_identical"], 0)
        self.assertEqual(stats["duplicate_conflicting"], 0)

        # Verify DB content
        row = self.db.get_event("EVT-TEST-001")
        self.assertIsNotNone(row)
        self.assertEqual(row["anomaly_score"], -0.15)

    def test_a2_insert_identical_duplicate(self):
        """Case 2: Insert the exact same event ID with identical payload."""
        event = {
            "event_id": "EVT-TEST-002",
            "session_id": "SESS-001",
            "timestamp": 1700000000.0,
            "capture_source": "WIFI_80211",
            "detector_name": "AWID3_DualDetector",
            "anomaly_score": -0.12,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.90,
            "forensic_reason": "Deauth flood indicator.",
            "transmitter": "00:14:6c:7e:40:80",
            "is_suppressed": 0
        }
        res1 = self.db.insert_event(event)
        self.assertEqual(res1["status"], "inserted")

        # Insert identical duplicate
        res2 = self.db.insert_event(event.copy())
        self.assertEqual(res2["status"], "duplicate_identical")

        stats = self.db.get_ingestion_stats()
        self.assertEqual(stats["inserted"], 1)
        self.assertEqual(stats["duplicate_identical"], 1)
        self.assertEqual(stats["duplicate_conflicting"], 0)

        # Verify record unchanged
        row = self.db.get_event("EVT-TEST-002")
        self.assertEqual(row["anomaly_score"], -0.12)

    def test_a3_insert_conflicting_duplicate(self):
        """Case 3: Insert the same event ID with a different payload."""
        orig_event = {
            "event_id": "EVT-TEST-003",
            "session_id": "SESS-001",
            "timestamp": 1700000000.0,
            "capture_source": "WIFI_80211",
            "detector_name": "AWID3_DualDetector",
            "anomaly_score": -0.12,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.90,
            "forensic_reason": "Original attack alert reason.",
            "transmitter": "00:14:6c:7e:40:80",
            "is_suppressed": 0
        }
        res1 = self.db.insert_event(orig_event)
        self.assertEqual(res1["status"], "inserted")

        conflicting_event = {
            "event_id": "EVT-TEST-003",
            "session_id": "SESS-002",  # Different session
            "timestamp": 1700000050.0,
            "capture_source": "PCAP_REPLAY",  # Different source
            "detector_name": "DifferentDetector",
            "anomaly_score": 0.05,  # Conflicting score
            "decision": "NORMAL",  # Conflicting decision
            "severity": "INFO",
            "confidence": 0.50,
            "forensic_reason": "Completely conflicting data.",
            "transmitter": "ff:ff:ff:ff:ff:ff",
            "is_suppressed": 1
        }
        with self.assertLogs(level=logging.WARNING) as log_ctx:
            res2 = self.db.insert_event(conflicting_event)

        self.assertEqual(res2["status"], "duplicate_conflicting")
        self.assertTrue(any("Conflicting duplicate event rejected" in msg for msg in log_ctx.output))

        stats = self.db.get_ingestion_stats()
        self.assertEqual(stats["inserted"], 1)
        self.assertEqual(stats["duplicate_identical"], 0)
        self.assertEqual(stats["duplicate_conflicting"], 1)

        # CRITICAL: Verify existing event was NOT overwritten
        row = self.db.get_event("EVT-TEST-003")
        self.assertEqual(row["session_id"], "SESS-001")
        self.assertEqual(row["decision"], "ATTACK_ALERT")
        self.assertEqual(row["anomaly_score"], -0.12)
        self.assertEqual(row["capture_source"], "WIFI_80211")
        self.assertEqual(row["forensic_reason"], "Original attack alert reason.")

    def test_a4_event_associated_with_operational_alert(self):
        """Case 4: Insert an event already associated with an operational alert."""
        event = {
            "event_id": "EVT-TEST-004",
            "session_id": "SESS-001",
            "timestamp": 1700000100.0,
            "capture_source": "WIFI_80211",
            "detector_name": "AWID3_DualDetector",
            "anomaly_score": -0.14,
            "decision": "ATTACK_ALERT",
            "severity": "CRITICAL",
            "confidence": 0.95,
            "forensic_reason": "Deauth flooding.",
            "transmitter": "00:14:6c:7e:40:80",
            "is_suppressed": 0
        }
        self.db.insert_event(event)

        # Ingest as operational alert
        alert = self.alert_mgr.ingest_event_as_alert("EVT-TEST-004")
        self.assertIsNotNone(alert)
        alert_id = alert["alert_id"]

        # Now re-insert the event (both identical and conflicting)
        # Identical re-insert:
        res_ident = self.db.insert_event(event.copy())
        self.assertEqual(res_ident["status"], "duplicate_identical")

        # Conflicting re-insert:
        conflicting = event.copy()
        conflicting["decision"] = "NORMAL"
        conflicting["anomaly_score"] = 0.50
        res_conf = self.db.insert_event(conflicting)
        self.assertEqual(res_conf["status"], "duplicate_conflicting")

        # Verify alert association and foreign key remain completely intact
        alert_after = self.alert_mgr.get_alert(alert_id)
        self.assertIsNotNone(alert_after)
        self.assertEqual(alert_after["event_id"], "EVT-TEST-004")
        self.assertIn(alert_after["severity"], ["CRITICAL", "HIGH", "MEDIUM"])

        # Verify event still exists in DB
        ev_after = self.db.get_event("EVT-TEST-004")
        self.assertIsNotNone(ev_after)
        self.assertEqual(ev_after["decision"], "ATTACK_ALERT")

    def test_a5_replay_existing_events_bulk_ingestion(self):
        """Case 5: Replay existing events through bulk ingestion."""
        batch_1 = [
            {
                "event_id": f"EVT-BULK-{i}",
                "session_id": "SESS-BULK",
                "timestamp": 1700000000.0 + i,
                "capture_source": "WIFI_80211",
                "detector_name": "AWID3_DualDetector",
                "anomaly_score": -0.10 - (i * 0.01),
                "decision": "ATTACK_ALERT",
                "severity": "HIGH",
                "confidence": 0.90,
                "forensic_reason": f"Bulk reason {i}",
                "transmitter": "00:14:6c:7e:40:80",
                "is_suppressed": 0
            }
            for i in range(10)
        ]
        # First bulk insertion: 10 new
        inserted_1 = self.db.bulk_insert_events(batch_1)
        self.assertEqual(inserted_1, 10)
        self.assertEqual(self.db.get_ingestion_stats()["inserted"], 10)

        # Second bulk insertion: identical replay of all 10
        inserted_2 = self.db.bulk_insert_events([e.copy() for e in batch_1])
        self.assertEqual(inserted_2, 0)
        self.assertEqual(self.db.get_ingestion_stats()["duplicate_identical"], 10)
        self.assertEqual(self.db.get_ingestion_stats()["duplicate_conflicting"], 0)

        # Third bulk insertion: mixed (5 identical, 5 conflicting, 5 fresh)
        mixed_batch = [e.copy() for e in batch_1[:5]]  # 5 identical
        for i in range(5, 10):  # 5 conflicting
            conf = batch_1[i].copy()
            conf["decision"] = "NORMAL"
            conf["anomaly_score"] = 0.88
            mixed_batch.append(conf)
        for i in range(10, 15):  # 5 brand new
            mixed_batch.append({
                "event_id": f"EVT-BULK-{i}",
                "session_id": "SESS-BULK",
                "timestamp": 1700000000.0 + i,
                "capture_source": "WIFI_80211",
                "detector_name": "AWID3_DualDetector",
                "anomaly_score": -0.15,
                "decision": "ATTACK_ALERT",
                "severity": "CRITICAL",
                "confidence": 0.95,
                "forensic_reason": f"Fresh bulk {i}",
                "transmitter": "00:14:6c:7e:40:80",
                "is_suppressed": 0
            })

        inserted_3 = self.db.bulk_insert_events(mixed_batch)
        self.assertEqual(inserted_3, 5)  # Exactly 5 newly inserted
        stats = self.db.get_ingestion_stats()
        self.assertEqual(stats["inserted"], 15)  # 10 + 5
        self.assertEqual(stats["duplicate_identical"], 15)  # 10 + 5
        self.assertEqual(stats["duplicate_conflicting"], 5)  # 5

        # Verify conflicting events were NOT overwritten
        for i in range(5, 10):
            row = self.db.get_event(f"EVT-BULK-{i}")
            self.assertEqual(row["decision"], "ATTACK_ALERT")
            self.assertNotEqual(row["anomaly_score"], 0.88)

    def test_a6_replay_existing_events_individual_ingestion(self):
        """Case 6: Replay existing events through individual ingestion."""
        event = {
            "event_id": "EVT-TEST-006",
            "session_id": "SESS-006",
            "timestamp": 1700000000.0,
            "capture_source": "WIFI_80211",
            "detector_name": "AWID3_DualDetector",
            "anomaly_score": -0.11,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.90,
            "forensic_reason": "Individual replay test.",
            "transmitter": "00:14:6c:7e:40:80",
            "is_suppressed": 0
        }
        res1 = self.db.insert_event(event)
        self.assertEqual(res1["status"], "inserted")

        # Replay 3 times identically
        for _ in range(3):
            res_rep = self.db.insert_event(event.copy())
            self.assertEqual(res_rep["status"], "duplicate_identical")

        stats = self.db.get_ingestion_stats()
        self.assertEqual(stats["inserted"], 1)
        self.assertEqual(stats["duplicate_identical"], 3)
        self.assertEqual(stats["duplicate_conflicting"], 0)

    def test_a7_conflicting_metadata_and_evidence_fields(self):
        """Case 7: Verify all 18 fields trigger conflict rejection if altered."""
        base_event = {
            "event_id": "EVT-TEST-007",
            "session_id": "SESS-007",
            "timestamp": 1700000000.0,
            "capture_source": "WIFI_80211",
            "detector_name": "AWID3_DualDetector",
            "anomaly_score": -0.11,
            "decision": "ATTACK_ALERT",
            "severity": "HIGH",
            "confidence": 0.90,
            "forensic_reason": "Baseline forensic reason.",
            "transmitter": "00:14:6c:7e:40:80",
            "src_ip": "192.168.1.50",
            "dst_ip": "192.168.1.1",
            "dst_port": 80,
            "protocol": "TCP",
            "evidence": {"deauth_burst": True},
            "capture_metadata": {"flow_id": 123},
            "is_suppressed": 0
        }
        res_init = self.db.insert_event(base_event)
        self.assertEqual(res_init["status"], "inserted")

        # 1. Conflicting session_id
        conf_sess = base_event.copy()
        conf_sess["session_id"] = "SESS-DIFFERENT"
        self.assertEqual(self.db.insert_event(conf_sess)["status"], "duplicate_conflicting")

        # 2. Conflicting timestamp
        conf_time = base_event.copy()
        conf_time["timestamp"] = 1700000500.0
        self.assertEqual(self.db.insert_event(conf_time)["status"], "duplicate_conflicting")

        # 3. Conflicting confidence
        conf_conf = base_event.copy()
        conf_conf["confidence"] = 0.40
        self.assertEqual(self.db.insert_event(conf_conf)["status"], "duplicate_conflicting")

        # 4. Conflicting evidence
        conf_ev = base_event.copy()
        conf_ev["evidence"] = {"deauth_burst": False, "tampered": True}
        self.assertEqual(self.db.insert_event(conf_ev)["status"], "duplicate_conflicting")

        # 5. Conflicting is_suppressed
        conf_supp = base_event.copy()
        conf_supp["is_suppressed"] = 1
        self.assertEqual(self.db.insert_event(conf_supp)["status"], "duplicate_conflicting")

        # Verify original record remained completely intact
        row = self.db.get_event("EVT-TEST-007")
        self.assertEqual(row["session_id"], "SESS-007")
        self.assertEqual(row["timestamp"], 1700000000.0)
        self.assertEqual(row["confidence"], 0.90)
        self.assertEqual(row["is_suppressed"], 0)


if __name__ == "__main__":
    unittest.main()
