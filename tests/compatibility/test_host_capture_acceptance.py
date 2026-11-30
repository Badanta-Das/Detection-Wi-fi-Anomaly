"""
Phase 4.3 Final Acceptance & Stress Test Suite
Tests all Phase 4.3 acceptance criteria:
  - Malformed PCAP & corrupt frame handling
  - Missing Radiotap PHY metadata handling
  - Idle traffic & long inter-arrival gap handling
  - Flood traffic & Level B disruption detection
  - Mixed traffic contextual arbitration
  - Queue overload & overflow registry auditing
  - Capture failure & graceful shutdown
  - Model version & artifact traceability
  - Event source separation (WIFI_80211 vs HOST_IP vs PCAP_REPLAY)
  - Real hardware capability distinction
"""

import os
import sys
import unittest
import tempfile
import shutil
import time
import numpy as np

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.packet_capture import PacketRecord, MetadataQualityTracker, parse_scapy_dot11
from src.capture.windows_wifi_capabilities import WindowsWiFiCapabilityDetector, CaptureCapabilityStatus
from src.capture.windows_host_capture import HostPacketRecord, SimulatedHostTrafficCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.streaming.event_processor import EventProcessor
from src.inference.model_runner import ModelRunner
from src.inference.batch_model_runner import BatchModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.storage.event_logger import EventLogger
from src.storage.unified_event import UnifiedSecurityEvent, UnifiedCaptureSource, UnifiedEventLogger


class TestPhase43Acceptance(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # 1. Malformed PCAP & Corrupt Frame Handling
    def test_01_malformed_pcap_handling(self):
        # Attempt to parse non-802.11 raw object or truncated frame
        class FakeCorruptPacket:
            def haslayer(self, layer):
                raise ValueError("Corrupted layer header")
            def summary(self):
                return "Corrupt"

        record = parse_scapy_dot11(FakeCorruptPacket())
        self.assertIsNone(record, "Corrupt or invalid frames must return None without raising unhandled exception")

    # 2. Missing Metadata Handling
    def test_02_missing_metadata_handling(self):
        engine = StreamingFeatureEngine()
        tracker = MetadataQualityTracker()

        pkt = PacketRecord(
            timestamp=1608300000.0,
            frame_len=64,
            fc_type=2,
            fc_subtype=0,
            signal_dbm=-65.0,  # fallback default
            datarate=24.0      # fallback default
        )
        tracker.record_packet(pkt)
        f42, f7, fdict = engine.process_packet(pkt)

        self.assertFalse(np.isnan(f42).any(), "Tier 1-3 features must contain no NaNs with missing metadata")
        self.assertFalse(np.isnan(f7).any(), "Tier 4 features must contain no NaNs with missing metadata")
        self.assertEqual(tracker.imputed_signal_count, 1)
        self.assertEqual(tracker.imputed_datarate_count, 1)

    # 3. Idle Traffic Handling (Long Inter-Arrival Gaps)
    def test_03_idle_traffic_handling(self):
        engine = StreamingFeatureEngine()
        t0 = 1608300000.0

        # Frame 1
        pkt1 = PacketRecord(timestamp=t0, frame_len=100, fc_type=0, fc_subtype=8)
        engine.process_packet(pkt1)

        # Frame 2 arriving 60 seconds later (idle channel gap)
        pkt2 = PacketRecord(timestamp=t0 + 60.0, frame_len=100, fc_type=0, fc_subtype=8)
        f42, f7, fdict = engine.process_packet(pkt2)

        # Verify time-window counts expired (past 1s, 5s, 10s)
        self.assertEqual(fdict["time_1s_mgmt_cnt"], 1.0, "Only current frame should be within 1s window")
        self.assertEqual(fdict["time_5s_mgmt_cnt"], 1.0, "Only current frame should be within 5s window")
        self.assertEqual(fdict["time_10s_deauth_cnt"], 0.0)
        self.assertGreaterEqual(fdict["time_delta"], 60.0)

    # 4. Flood Traffic Handling (Level B Disruption Trigger)
    def test_04_flood_traffic_handling(self):
        engine = StreamingFeatureEngine()
        runner = BatchModelRunner(batch_size=32)
        runner.initialize()

        t0 = 1608300000.0
        results = []
        # Inject 100 deauth frames at 10,000 pps (0.0001s spacing)
        for i in range(100):
            pkt = PacketRecord(
                timestamp=t0 + (i * 0.0001),
                frame_len=26,
                fc_type=0,
                fc_subtype=12,
                reason_code=7,
                seq=float(i % 4096)
            )
            f42, f7, fdict = engine.process_packet(pkt)
            out = runner.submit(f42, f7, fdict)
            if out:
                results.extend(out)
        results.extend(runner.flush())

        # Verify Level B detected channel disruption
        disrupted_count = sum(1 for r in results if r["is_channel_disrupted"])
        self.assertGreater(disrupted_count, 50, "Deauth flood burst must trigger Level B channel disruption")
        self.assertIn(results[-1]["channel_state"], ["DEAUTH_FLOOD", "FLOOD_OR_JAMMING"])

    # 5. Mixed Traffic Contextual Arbitration
    def test_05_mixed_traffic_arbitration(self):
        arbitrator = ContextualArbitrator()

        # Frame 1: Nominal background data packet during disrupted channel
        nominal_pkt = PacketRecord(timestamp=100.0, frame_len=1200, fc_type=2, fc_subtype=0)
        arb_ev1, raw_ev1 = arbitrator.arbitrate(
            packet_id=1,
            pkt=nominal_pkt,
            feat_dict={"is_data": 1.0, "is_deauth": 0.0, "is_disas": 0.0, "is_mgmt": 0.0},
            inference_out={
                "score_a": -0.075,  # trips Level A (anomalous)
                "is_level_a_anom": True,
                "threshold_a": -0.089914,
                "score_b": 0.15,
                "is_channel_disrupted": True,
                "channel_state": "FLOOD_OR_JAMMING",
                "threshold_b": -0.112306
            }
        )
        # Must be suppressed to VICTIM_DEGRADED
        self.assertEqual(arb_ev1.arbitration_decision, "VICTIM_DEGRADED")
        self.assertEqual(arb_ev1.arbitration_action, "SUPPRESSED_COLLATERAL")
        self.assertFalse(arb_ev1.is_attack_alert)
        self.assertIsNotNone(raw_ev1, "Suppressed alarm must still be captured in raw anomaly stream")

        # Frame 2: Genuine attack vector (Deauth frame) during disrupted channel
        deauth_pkt = PacketRecord(timestamp=100.01, frame_len=26, fc_type=0, fc_subtype=12, reason_code=7)
        arb_ev2, raw_ev2 = arbitrator.arbitrate(
            packet_id=2,
            pkt=deauth_pkt,
            feat_dict={"is_data": 0.0, "is_deauth": 1.0, "is_disas": 0.0, "is_mgmt": 1.0, "is_reason_code_7": 1.0},
            inference_out={
                "score_a": -0.045,
                "is_level_a_anom": True,
                "threshold_a": -0.089914,
                "score_b": 0.15,
                "is_channel_disrupted": True,
                "channel_state": "FLOOD_OR_JAMMING",
                "threshold_b": -0.112306
            }
        )
        self.assertEqual(arb_ev2.arbitration_decision, "ATTACK_VECTOR")
        self.assertEqual(arb_ev2.arbitration_action, "CONFIRMED_ALERT")
        self.assertTrue(arb_ev2.is_attack_alert)

    # 6. Queue Overload & Overflow Registry Auditing
    def test_06_queue_overload_and_overflow(self):
        engine = StreamingFeatureEngine()
        model_runner = ModelRunner()
        model_runner.initialize()
        arbitrator = ContextualArbitrator()
        logger_inst = EventLogger(output_dir=self.tmp_dir)

        # Tiny queue of capacity 10
        processor = EventProcessor(
            feature_engine=engine,
            model_runner=model_runner,
            arbitrator=arbitrator,
            event_logger=logger_inst,
            max_queue_size=10
        )

        pkt = PacketRecord(timestamp=100.0, frame_len=64, fc_type=0, fc_subtype=8)
        # Fill queue to capacity (10)
        for _ in range(10):
            self.assertTrue(processor.submit_packet(pkt))

        # 11th packet must overflow and drop
        self.assertFalse(processor.submit_packet(pkt))
        self.assertEqual(processor.total_dropped, 1)

        # Check overflow report
        report = processor.get_overflow_report()
        self.assertEqual(report["total_dropped"], 1)
        self.assertEqual(report["peak_queue_depth"], 10)
        self.assertEqual(report["peak_queue_fill_pct"], 100.0)
        self.assertEqual(report["overflow_event_count"], 1)
        self.assertEqual(report["overflow_events_sample"][0]["reason"], "BOUNDED_QUEUE_CAPACITY_EXCEEDED")

    # 7. Capture Failure & Graceful Shutdown
    def test_07_graceful_shutdown(self):
        log_path = os.path.join(self.tmp_dir, "u_events.jsonl")
        u_logger = UnifiedEventLogger(log_path=log_path, buffer_size=50)
        u_logger.open()

        # Submit 17 events (< buffer_size)
        for i in range(17):
            ev = UnifiedSecurityEvent(
                event_id=f"id-{i}",
                timestamp=float(i),
                capture_source="PCAP_REPLAY",
                detector_name="AWID3_DUAL_DETECTOR",
                anomaly_score=-0.05,
                decision="NORMAL",
                severity="INFO",
                confidence=0.99,
                forensic_reason="Nominal",
                evidence={}
            )
            u_logger.log_event(ev)

        # Before close: 0 bytes on disk
        self.assertEqual(len(u_logger._buffer), 17)

        # Close must flush cleanly
        u_logger.close()
        self.assertEqual(len(u_logger._buffer), 0)

        with open(log_path, "r") as f:
            lines = [l for l in f if l.strip()]
        self.assertEqual(len(lines), 17)

    # 8. Model Version & Artifact Traceability
    def test_08_model_version_traceability(self):
        artifacts = [
            "models/iforest_42feat.joblib",
            "models/channel_detector_7feat.joblib",
            "models/preprocessor_42feat.joblib",
            "models/preprocessor_7feat.joblib"
        ]
        for art in artifacts:
            self.assertTrue(os.path.isfile(art), f"Artifact missing: {art}")

        runner = ModelRunner()
        runner.initialize()
        self.assertAlmostEqual(runner.level_a_threshold, -0.089914, places=5)
        self.assertAlmostEqual(runner.level_b_threshold, -0.112306, places=5)
        self.assertEqual(len(runner.level_a_prep.feature_names), 42)
        self.assertEqual(len(runner.level_b_prep.feature_names), 7)
        self.assertEqual(runner.level_a_prep.scaler.n_features_in_, 42)
        self.assertEqual(runner.level_b_prep.scaler.n_features_in_, 7)

    # 9. Event Source Separation (Unified Schema)
    def test_09_event_source_separation(self):
        ev_wifi = UnifiedSecurityEvent(
            event_id="w-1", timestamp=1.0, capture_source=UnifiedCaptureSource.WIFI_80211.value,
            detector_name="AWID3_DUAL_DETECTOR", anomaly_score=-0.04, decision="ATTACK_ALERT",
            severity="CRITICAL", confidence=0.95, forensic_reason="Deauth", evidence={"fc_type": 0}
        )
        ev_host = UnifiedSecurityEvent(
            event_id="h-1", timestamp=1.0, capture_source=UnifiedCaptureSource.HOST_IP.value,
            detector_name="HOST_FLOW_DETECTOR", anomaly_score=0.95, decision="ATTACK_ALERT",
            severity="CRITICAL", confidence=0.95, forensic_reason="SYN Flood", evidence={"flow_packets": 50}
        )
        ev_replay = UnifiedSecurityEvent(
            event_id="r-1", timestamp=1.0, capture_source=UnifiedCaptureSource.PCAP_REPLAY.value,
            detector_name="AWID3_DUAL_DETECTOR", anomaly_score=-0.08, decision="NORMAL",
            severity="INFO", confidence=0.99, forensic_reason="Replay", evidence={}
        )

        sources = {ev_wifi.capture_source, ev_host.capture_source, ev_replay.capture_source}
        self.assertEqual(len(sources), 3, "All three capture sources must be strictly distinguishable")

    # 10. Real Hardware Capability Distinction
    def test_10_real_hardware_distinction(self):
        detector = WindowsWiFiCapabilityDetector()
        report = detector.evaluate_capabilities()
        # Verify that Intel AX211 is correctly identified as not supporting monitor mode
        self.assertFalse(report.can_monitor_wireless_live)
        self.assertIn("AX211", report.primary_adapter.description)


if __name__ == "__main__":
    unittest.main()
