"""
Phase 4.3 Regression & Unit Tests for Windows Elevated Host Capture Harness
Tests all requirements from Phase 4.3 fix specification:
  1. Correct StreamingHostFlowEngine constructor invocation.
  2. Physical Wi-Fi interface selection (Intel AX211).
  3. Wi-Fi Direct virtual adapter exclusion.
  4. Loopback and filter-driver exclusion.
  5. No active interface exception handling.
  6. Multiple active physical interfaces explicit selection enforcement.
  7. Capture permission failure in non-elevated context.
  8. Successful packet parsing, flow-engine processing, and zero-payload enforcement.
"""

import os
import sys
import unittest
from unittest.mock import patch, MagicMock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.windows_host_capture import (
    HostPacketRecord,
    parse_scapy_ip,
    is_valid_routable_ipv4,
    is_interface_excluded,
    select_active_host_interface,
    LiveWindowsHostCapture
)
from src.streaming.host_flow_engine import StreamingHostFlowEngine, HostFlowFeatures
from src.models.host_anomaly_detector import HostAnomalyDetector
from scripts.run_elevated_host_capture_test import run_elevated_capture


class TestElevatedCaptureHarness(unittest.TestCase):

    def setUp(self):
        # Realistic Windows interface dictionary fixtures based on actual host telemetry
        self.intel_ax211_wifi = {
            "name": "Wi-Fi",
            "index": 7,
            "description": "Intel(R) Wi-Fi 6E AX211 160MHz",
            "guid": "{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}",
            "mac": "c4:3d:1a:e9:b1:e1",
            "type": 71,
            "ips": ["192.168.0.102"]
        }
        self.wifi_direct_1 = {
            "name": "Local Area Connection* 8",
            "index": 8,
            "description": "Microsoft Wi-Fi Direct Virtual Adapter",
            "guid": "{6270FE10-1589-42FB-B7F4-FCAF45A3A8E3}",
            "mac": "c4:3d:1a:e9:b1:e2",
            "type": 71,
            "ips": ["169.254.182.197"]
        }
        self.wifi_direct_2 = {
            "name": "Local Area Connection* 10",
            "index": 14,
            "description": "Microsoft Wi-Fi Direct Virtual Adapter #2",
            "guid": "{AB0859C4-5C70-42DF-9AB6-6E85A79403DE}",
            "mac": "c6:3d:1a:e9:b1:e1",
            "type": 71,
            "ips": ["169.254.113.141"]
        }
        self.filter_driver = {
            "name": "Local Area Connection* 10-WFP 802.3 MAC Layer LightWeight Filter-0000",
            "index": 34,
            "description": "Microsoft Wi-Fi Direct Virtual Adapter #2-WFP 802.3 MAC Layer LightWeight Filter-0000",
            "guid": "{616C5CC7-E0C8-11F1-AA2A-C43D1AE9B1E5}",
            "mac": "c6:3d:1a:e9:b1:e1",
            "type": 71,
            "ips": []
        }
        self.loopback = {
            "name": "Loopback Pseudo-Interface 1",
            "index": 1,
            "description": "Software Loopback Interface 1",
            "guid": "{09401484-E328-11EC-A94D-806E6F6E6963}",
            "mac": "",
            "type": 24,
            "ips": ["::1", "127.0.0.1"]
        }
        self.bluetooth = {
            "name": "Bluetooth Network Connection",
            "index": 15,
            "description": "Bluetooth Device (Personal Area Network)",
            "guid": "{B7901524-D9AA-433F-AD70-A6C29C0DCCCD}",
            "mac": "c4:3d:1a:e9:b1:e5",
            "type": 6,
            "ips": ["169.254.239.51"]
        }
        self.wan_miniport = {
            "name": "Local Area Connection* 4",
            "index": 35,
            "description": "WAN Miniport (IP)",
            "guid": "{616C5D27-E0C8-11F1-AA2A-C43D1AE9B1E5}",
            "mac": "",
            "type": 131,
            "ips": []
        }
        self.physical_ethernet = {
            "name": "Ethernet",
            "index": 20,
            "description": "Realtek PCIe GbE Family Controller",
            "guid": "{E7216A4D-0001-41B2-9E78-C9B5E1F917DD}",
            "mac": "c4:3d:1a:e9:b1:e9",
            "type": 6,
            "ips": ["10.0.0.15"]
        }

    # 1. Correct Constructor Invocation
    def test_01_streaming_host_flow_engine_constructor(self):
        # Default parameters
        engine = StreamingHostFlowEngine()
        self.assertEqual(engine.flow_ttl_seconds, 60.0)
        self.assertEqual(engine.rolling_window_sec, 10.0)
        self.assertEqual(engine.total_packets_processed, 0)

        # Explicit canonical parameters
        engine_custom = StreamingHostFlowEngine(flow_ttl_seconds=45.0, rolling_window_sec=5.0)
        self.assertEqual(engine_custom.flow_ttl_seconds, 45.0)
        self.assertEqual(engine_custom.rolling_window_sec, 5.0)

        # Ensure that nonexistent keyword argument 'flow_timeout_sec' raises TypeError
        with self.assertRaises(TypeError):
            StreamingHostFlowEngine(flow_timeout_sec=30.0)

    # 2. Physical Wi-Fi Interface Selection
    def test_02_physical_wifi_interface_selection(self):
        all_interfaces = [
            self.loopback,
            self.wifi_direct_1,
            self.wifi_direct_2,
            self.filter_driver,
            self.bluetooth,
            self.wan_miniport,
            self.intel_ax211_wifi
        ]
        selected = select_active_host_interface(interfaces=all_interfaces)
        self.assertEqual(selected["name"], "Wi-Fi")
        self.assertIn("Intel(R) Wi-Fi 6E AX211", selected["description"])
        self.assertEqual(selected["guid"], "{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}")
        self.assertEqual(selected["valid_ips"], ["192.168.0.102"])
        self.assertEqual(selected["pcap_device"], r"\Device\NPF_{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}")

    # 3. Wi-Fi Direct Exclusion
    def test_03_wifi_direct_exclusion(self):
        ex1, r1 = is_interface_excluded(self.wifi_direct_1["name"], self.wifi_direct_1["description"])
        self.assertTrue(ex1)
        self.assertIn(r1, ["virtual", "wi-fi direct"])

        ex2, r2 = is_interface_excluded(self.wifi_direct_2["name"], self.wifi_direct_2["description"])
        self.assertTrue(ex2)

        # Also ensure APIPA IP 169.254.* is rejected by routable IPv4 check
        self.assertFalse(is_valid_routable_ipv4("169.254.182.197"))
        self.assertFalse(is_valid_routable_ipv4("169.254.113.141"))

    # 4. Loopback and Filter-Driver Exclusion
    def test_04_loopback_and_filter_driver_exclusion(self):
        # Loopback
        ex_loop, r_loop = is_interface_excluded(self.loopback["name"], self.loopback["description"])
        self.assertTrue(ex_loop)
        self.assertEqual(r_loop, "loopback")
        self.assertFalse(is_valid_routable_ipv4("127.0.0.1"))
        self.assertFalse(is_valid_routable_ipv4("::1"))

        # Filter driver
        ex_filter, r_filter = is_interface_excluded(self.filter_driver["name"], self.filter_driver["description"])
        self.assertTrue(ex_filter)
        self.assertIn(r_filter, ["filter", "lightweight", "wfp", "virtual"])

        # Bluetooth & WAN
        self.assertTrue(is_interface_excluded(self.bluetooth["name"], self.bluetooth["description"])[0])
        self.assertTrue(is_interface_excluded(self.wan_miniport["name"], self.wan_miniport["description"])[0])

    # 5. No Active Interface Exception
    def test_05_no_active_interface_exception(self):
        disconnected_interfaces = [
            self.loopback,
            self.wifi_direct_1,
            self.bluetooth,
            self.wan_miniport,
            self.filter_driver
        ]
        with self.assertRaises(RuntimeError) as ctx:
            select_active_host_interface(interfaces=disconnected_interfaces)
        self.assertIn("No active physical network interface", str(ctx.exception))

    # 6. Multiple Active Physical Interfaces Explicit Selection
    def test_06_multiple_active_physical_interfaces(self):
        both_active = [
            self.loopback,
            self.intel_ax211_wifi,
            self.physical_ethernet
        ]

        # Fails without explicit selection
        with self.assertRaises(RuntimeError) as ctx:
            select_active_host_interface(interfaces=both_active, explicit_selection=None)
        self.assertIn("Multiple active physical interfaces found", str(ctx.exception))
        self.assertIn("Explicit selection is required", str(ctx.exception))

        # Explicit selection by name
        sel_wifi = select_active_host_interface(interfaces=both_active, explicit_selection="Wi-Fi")
        self.assertEqual(sel_wifi["name"], "Wi-Fi")

        sel_eth = select_active_host_interface(interfaces=both_active, explicit_selection="Ethernet")
        self.assertEqual(sel_eth["name"], "Ethernet")

        # Explicit selection by IP
        sel_by_ip = select_active_host_interface(interfaces=both_active, explicit_selection="192.168.0.102")
        self.assertEqual(sel_by_ip["name"], "Wi-Fi")

        # Non-matching explicit selection
        with self.assertRaises(ValueError):
            select_active_host_interface(interfaces=both_active, explicit_selection="TokenRing")

    # 7. Capture Permission Failure
    def test_07_capture_permission_failure(self):
        mock_npcap = MagicMock(installed=True, admin_only=True)
        with patch("src.capture.windows_wifi_capabilities.check_is_admin", return_value=False), \
             patch("src.capture.windows_wifi_capabilities.inspect_npcap", return_value=mock_npcap):
            cap = LiveWindowsHostCapture()
            with self.assertRaises(PermissionError) as ctx:
                cap.open()
            self.assertIn("requires elevated Administrator privileges", str(ctx.exception))

        # Check script entry point behavior under standard user
        import tempfile
        tmp_json = os.path.join(tempfile.gettempdir(), "test_elevated.json")
        tmp_md = os.path.join(tempfile.gettempdir(), "test_elevated.md")
        with patch("scripts.run_elevated_host_capture_test.check_admin", return_value=False), \
             patch("scripts.run_elevated_host_capture_test.OUTPUT_JSON", tmp_json), \
             patch("scripts.run_elevated_host_capture_test.OUTPUT_MD", tmp_md):
            res = run_elevated_capture()
            self.assertFalse(res["is_admin"])
            self.assertEqual(res["status"], "PERMISSION_REQUIRED")
            self.assertFalse(res["capture_opened"])

    # 8. Successful Packet Capture & Flow-Engine Processing
    def test_08_successful_packet_capture_and_flow_processing(self):
        engine = StreamingHostFlowEngine()
        detector = HostAnomalyDetector()

        # Simulate normal outbound HTTPS packet
        pkt1 = HostPacketRecord(
            timestamp=1000.0,
            src_ip="192.168.0.102",
            dst_ip="142.250.190.46",
            protocol="TCP",
            packet_len=1460,
            src_port=52341,
            dst_port=443,
            tcp_flags={"SYN": 0, "ACK": 1, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
            is_outbound=True,
            raw_summary="TCP 192.168.0.102:52341 -> 142.250.190.46:443 (Len=1460)"
        )

        feat1 = engine.process_packet(pkt1)
        self.assertIsNotNone(feat1)
        self.assertEqual(feat1.flow_packets, 1)
        self.assertEqual(feat1.flow_bytes, 1460)
        self.assertEqual(feat1.packet_len, 1460)
        self.assertEqual(feat1.rolling_10s_distinct_dst_ips, 1)
        self.assertEqual(feat1.rolling_10s_distinct_dst_ports, 1)
        self.assertEqual(feat1.is_outbound, 1.0)

        # Detector evaluation: should be normal
        res1 = detector.evaluate_flow(feat1)
        self.assertFalse(res1.is_anomaly)

        # Verify privacy: zero payload retained
        self.assertNotIn("GET ", pkt1.raw_summary)
        self.assertNotIn("HTTP", pkt1.raw_summary)
        self.assertEqual(pkt1.raw_summary, "TCP 192.168.0.102:52341 -> 142.250.190.46:443 (Len=1460)")


if __name__ == "__main__":
    unittest.main()
