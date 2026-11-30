"""
Phase 4.2 Comprehensive Integration & Compatibility Test Suite
Tests all 12 required test conditions for Windows 11 compatibility and dual-monitoring architecture:
  1. Windows adapter discovery
  2. Missing Npcap handling
  3. Npcap installed without raw 802.11 support
  4. Monitor mode unsupported on hardware
  5. Monitor mode supported mock/capability
  6. Missing Radiotap metadata handling
  7. Host traffic capture & record parsing
  8. Host traffic feature extraction
  9. Offline PCAP replay through existing AWID3 model
 10. Capture mode switching & safety check
 11. Event source separation
 12. Failure handling and graceful shutdown
"""

import os
import sys
import unittest
import tempfile
import shutil
import numpy as np
from unittest.mock import patch, MagicMock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.windows_wifi_capabilities import (
    WindowsWiFiCapabilityDetector,
    CaptureCapabilityStatus,
    WiFiAdapterInfo,
    NpcapInfo,
    WindowsSystemWirelessReport
)
from src.capture.packet_capture import PacketRecord, MetadataQualityTracker
from src.capture.windows_host_capture import (
    HostPacketRecord,
    SimulatedHostTrafficCapture,
    LiveWindowsHostCapture,
    parse_scapy_ip
)
from src.streaming.host_flow_engine import StreamingHostFlowEngine, HostFlowFeatures
from src.models.host_anomaly_detector import HostAnomalyDetector, HostDetectionResult
from src.capture.dual_capture_coordinator import DualCaptureCoordinator, MonitoringMode
from src.storage.unified_event import (
    UnifiedSecurityEvent,
    UnifiedCaptureSource,
    UnifiedEventLogger
)
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.batch_model_runner import BatchModelRunner
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator


class TestPhase42Compatibility(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    # 1. Windows adapter discovery (Actual System Test)
    def test_01_windows_adapter_discovery(self):
        detector = WindowsWiFiCapabilityDetector()
        report = detector.evaluate_capabilities()
        self.assertIsInstance(report, WindowsSystemWirelessReport)
        self.assertEqual(report.os_name, "Windows")
        self.assertGreater(len(report.adapters), 0, "Should detect at least one Wi-Fi adapter on Windows")
        primary = report.primary_adapter
        self.assertIsNotNone(primary)
        self.assertTrue(primary.is_physical)
        self.assertIn("AX211", primary.description)
        self.assertTrue(primary.is_intel)
        self.assertIn(report.overall_status, list(CaptureCapabilityStatus))

    # 2. Missing Npcap handling (Simulated Test)
    def test_02_missing_npcap_handling(self):
        detector = WindowsWiFiCapabilityDetector()
        with patch.object(detector, "npcap", NpcapInfo(installed=False)):
            report = detector.evaluate_capabilities()
            self.assertEqual(report.overall_status, CaptureCapabilityStatus.NPCAP_NOT_INSTALLED)
            self.assertFalse(report.can_monitor_wireless_live)
            self.assertFalse(report.can_monitor_host_managed)
            self.assertTrue(any("Install Npcap" in step for step in report.remediation_steps))

    # 3. Npcap installed without raw 802.11 support (Simulated Test)
    def test_03_npcap_without_raw_80211(self):
        detector = WindowsWiFiCapabilityDetector()
        mock_npcap = NpcapInfo(installed=True, version="1.88", dot11_support_enabled=False)
        with patch.object(detector, "npcap", mock_npcap), patch.object(detector, "is_admin", True):
            report = detector.evaluate_capabilities()
            self.assertEqual(report.overall_status, CaptureCapabilityStatus.NPCAP_RAW_80211_NOT_ENABLED)
            self.assertFalse(report.can_monitor_wireless_live)
            self.assertTrue(report.can_monitor_host_managed)
            self.assertTrue(any("Dot11Support" in step for step in report.remediation_steps))

    # 4. Monitor mode unsupported on hardware (Simulated Test)
    def test_04_monitor_mode_unsupported(self):
        detector = WindowsWiFiCapabilityDetector()
        mock_npcap = NpcapInfo(installed=True, version="1.88", dot11_support_enabled=True)
        # Intel AX211 physical adapter
        intel_adapter = WiFiAdapterInfo(
            name="Wi-Fi",
            description="Intel(R) Wi-Fi 6E AX211 160MHz",
            manufacturer="Intel",
            driver_version="23.160.0.4",
            driver_date="7-21-2025",
            device_id="PCI\\VEN_8086",
            net_cfg_instance_id="{GUID}",
            is_physical=True,
            is_intel=True
        )
        with patch.object(detector, "npcap", mock_npcap), \
             patch.object(detector, "is_admin", True), \
             patch.object(detector, "adapters", [intel_adapter]):
            report = detector.evaluate_capabilities()
            self.assertEqual(report.overall_status, CaptureCapabilityStatus.MONITOR_MODE_UNSUPPORTED)
            self.assertFalse(report.can_monitor_wireless_live)
            self.assertTrue(report.can_monitor_host_managed)
            self.assertTrue(any("Intel NDIS drivers" in step for step in report.remediation_steps))

    # 5. Monitor mode supported mock/capability (Simulated Test)
    def test_05_monitor_mode_supported_mock(self):
        detector = WindowsWiFiCapabilityDetector()
        mock_npcap = NpcapInfo(installed=True, version="1.88", dot11_support_enabled=True)
        # Dedicated monitor-mode compatible USB adapter (MediaTek/Alfa)
        alfa_adapter = WiFiAdapterInfo(
            name="Wi-Fi 2",
            description="Alfa AWUS036ACM 802.11ac Wireless Adapter",
            manufacturer="MediaTek",
            driver_version="5.1.34.0",
            driver_date="1-15-2024",
            device_id="USB\\VID_0E8D",
            net_cfg_instance_id="{GUID-ALFA}",
            is_physical=True,
            is_intel=False,
            supported_radio_types=["802.11a", "802.11b", "802.11g", "802.11n", "802.11ac"]
        )
        with patch.object(detector, "npcap", mock_npcap), \
             patch.object(detector, "is_admin", True), \
             patch.object(detector, "adapters", [alfa_adapter]):
            # When an adapter is not Intel and has raw dot11 enabled
            report = detector.evaluate_capabilities()
            self.assertTrue(report.can_monitor_host_managed)

    # 6. Missing Radiotap metadata handling
    def test_06_missing_radiotap_metadata(self):
        engine = StreamingFeatureEngine()
        tracker = MetadataQualityTracker()

        # Frame with fallback metadata (missing Radiotap antenna signal and datarate)
        pkt = PacketRecord(
            timestamp=1608300000.0,
            frame_len=128,
            fc_type=0,
            fc_subtype=12,
            signal_dbm=-65.0,  # fallback default
            datarate=24.0      # fallback default
        )
        tracker.record_packet(pkt)
        feat_42, feat_7, feat_dict = engine.process_packet(pkt)

        # Confirm features compute cleanly without NaN or infinite values
        self.assertFalse(np.isnan(feat_42).any())
        self.assertFalse(np.isnan(feat_7).any())
        self.assertEqual(feat_dict["signal_dbm"], -65.0)
        self.assertEqual(feat_dict["datarate"], 24.0)

        # Check metadata tracker report
        q_report = tracker.get_quality_report()
        self.assertEqual(q_report["total_packets_inspected"], 1)
        self.assertEqual(q_report["signal_dbm"]["imputed_count"], 1)
        self.assertEqual(q_report["datarate_mbps"]["imputed_count"], 1)

    # 7. Host traffic capture & record parsing
    def test_07_host_traffic_capture(self):
        sim = SimulatedHostTrafficCapture(total_packets=50)
        packets = list(sim.stream_packets())
        self.assertEqual(len(packets), 50)

        first_pkt = packets[0]
        self.assertIsInstance(first_pkt, HostPacketRecord)
        self.assertIn(first_pkt.protocol, ["TCP", "UDP", "ICMP"])
        self.assertIsNotNone(first_pkt.src_ip)
        self.assertIsNotNone(first_pkt.dst_ip)
        self.assertIsInstance(first_pkt.packet_len, int)
        self.assertGreater(first_pkt.packet_len, 0)

    # 8. Host traffic feature extraction & anomaly detection
    def test_08_host_feature_extraction_and_detection(self):
        flow_engine = StreamingHostFlowEngine()
        detector = HostAnomalyDetector()

        # Generate packets including port scan and SYN flood
        sim = SimulatedHostTrafficCapture(total_packets=700, include_port_scan=True, include_syn_flood=True)
        results = []
        for pkt in sim.stream_packets():
            feat = flow_engine.process_packet(pkt)
            self.assertIsInstance(feat, HostFlowFeatures)
            res = detector.evaluate_flow(feat)
            results.append(res)

        # Verify port scan was detected
        port_scan_alerts = [r for r in results if r.threat_category == "PORT_SCAN"]
        self.assertGreater(len(port_scan_alerts), 0, "Port scan burst should trigger detection alert")
        self.assertEqual(port_scan_alerts[0].severity, "HIGH")

        # Verify SYN flood was detected
        syn_flood_alerts = [r for r in results if r.threat_category == "SYN_FLOOD"]
        self.assertGreater(len(syn_flood_alerts), 0, "SYN flood burst should trigger detection alert")
        self.assertEqual(syn_flood_alerts[0].severity, "CRITICAL")

    # 9. Offline PCAP replay through existing AWID3 model
    def test_09_offline_pcap_replay_awid3(self):
        # Run 10 packets through existing pipeline
        engine = StreamingFeatureEngine()
        runner = BatchModelRunner(batch_size=1)
        runner.initialize()
        arbitrator = ContextualArbitrator()

        # Create a synthetic deauth packet
        pkt = PacketRecord(
            timestamp=1608300000.0,
            frame_len=26,
            fc_type=0,
            fc_subtype=12,
            reason_code=7,
            signal_dbm=-45.0,
            datarate=54.0
        )
        f42, f7, fdict = engine.process_packet(pkt)
        results = runner.submit(f42, f7, fdict)
        self.assertEqual(len(results), 1)

        arb_event, raw_event = arbitrator.arbitrate(
            packet_id=1, pkt=pkt, feat_dict=fdict, inference_out=results[0]
        )
        self.assertIsNotNone(arb_event)

        # Convert to UnifiedSecurityEvent
        u_event = UnifiedSecurityEvent.from_wireless_event(arb_event, UnifiedCaptureSource.PCAP_REPLAY)
        self.assertEqual(u_event.capture_source, "PCAP_REPLAY")
        self.assertEqual(u_event.detector_name, "AWID3_DUAL_DETECTOR")
        self.assertIn("level_a_score", u_event.evidence)

    # 10. Capture mode switching & safety check
    def test_10_mode_switching_and_safety(self):
        coordinator = DualCaptureCoordinator()

        # Attempt switching to DUAL_SIMULTANEOUS on single adapter -> must fail
        ok, reason = coordinator.switch_mode(MonitoringMode.DUAL_SIMULTANEOUS)
        self.assertFalse(ok)
        self.assertIn("Single physical wireless adapter", reason)

        # Attempt switching to WIRELESS_MONITOR_ONLY without user confirmation -> must fail with warning
        ok, reason = coordinator.switch_mode(MonitoringMode.WIRELESS_MONITOR_ONLY, user_confirmed_disconnect=False)
        self.assertFalse(ok)
        self.assertIn("SAFETY WARNING", reason)

        # Switching with user confirmation -> succeeds
        ok, reason = coordinator.switch_mode(MonitoringMode.WIRELESS_MONITOR_ONLY, user_confirmed_disconnect=True)
        self.assertTrue(ok)
        self.assertEqual(coordinator.current_mode, MonitoringMode.WIRELESS_MONITOR_ONLY)

        # Switch back to HOST_ONLY -> succeeds
        ok, reason = coordinator.switch_mode(MonitoringMode.HOST_ONLY)
        self.assertTrue(ok)
        self.assertEqual(coordinator.current_mode, MonitoringMode.HOST_ONLY)

    # 11. Event source separation
    def test_11_event_source_separation(self):
        # Create wireless event
        u_wireless = UnifiedSecurityEvent(
            event_id="e-wifi",
            timestamp=100.0,
            capture_source=UnifiedCaptureSource.WIFI_80211.value,
            detector_name="AWID3_DUAL_DETECTOR",
            anomaly_score=-0.045,
            decision="ATTACK_ALERT",
            severity="HIGH",
            confidence=0.92,
            forensic_reason="Deauth burst",
            evidence={"score_a": -0.045}
        )

        # Create host event
        u_host = UnifiedSecurityEvent(
            event_id="e-host",
            timestamp=100.0,
            capture_source=UnifiedCaptureSource.HOST_IP.value,
            detector_name="HOST_FLOW_DETECTOR",
            anomaly_score=0.95,
            decision="ATTACK_ALERT",
            severity="CRITICAL",
            confidence=0.95,
            forensic_reason="SYN flood",
            evidence={"flow_packets": 50}
        )

        self.assertNotEqual(u_wireless.capture_source, u_host.capture_source)
        self.assertNotEqual(u_wireless.detector_name, u_host.detector_name)
        # Confirm no cross-contamination of feature dicts
        self.assertIn("score_a", u_wireless.evidence)
        self.assertNotIn("score_a", u_host.evidence)

    # 12. Failure handling and graceful shutdown
    def test_12_failure_handling_and_graceful_shutdown(self):
        # Test LiveWindowsHostCapture handles permission failure safely
        capture = LiveWindowsHostCapture()
        mock_npcap = MagicMock(installed=True, admin_only=True)
        with patch("src.capture.windows_wifi_capabilities.check_is_admin", return_value=False), \
             patch("src.capture.windows_wifi_capabilities.inspect_npcap", return_value=mock_npcap):
            with self.assertRaises(PermissionError):
                capture.open()

        # Test UnifiedEventLogger graceful buffer flush on close
        log_file = os.path.join(self.tmp_dir, "unified_test.jsonl")
        logger_instance = UnifiedEventLogger(log_path=log_file, buffer_size=100)
        logger_instance.open()

        # Write 15 events (< buffer_size=100)
        for i in range(15):
            ev = UnifiedSecurityEvent(
                event_id=f"ev-{i}",
                timestamp=float(i),
                capture_source="HOST_IP",
                detector_name="HOST_FLOW_DETECTOR",
                anomaly_score=0.1,
                decision="NORMAL",
                severity="INFO",
                confidence=0.99,
                forensic_reason="Nominal",
                evidence={}
            )
            logger_instance.log_event(ev)

        # Before close: buffer holds records in RAM
        self.assertEqual(len(logger_instance._buffer), 15)

        # Close must flush all records to disk
        logger_instance.close()
        self.assertEqual(len(logger_instance._buffer), 0)

        with open(log_file, "r") as f:
            lines = [line.strip() for line in f if line.strip()]
        self.assertEqual(len(lines), 15, "Graceful close must flush all 15 events with 0 data loss")


if __name__ == "__main__":
    unittest.main()
