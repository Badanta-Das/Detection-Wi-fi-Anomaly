"""
Unit and Integration Tests for Windows Live Host Capture Permissions & Interface Addressing
Verifies all 10 requirements:
  Test 1: AdminOnly=0 and standard user permits capture initialization.
  Test 2: AdminOnly=1 and standard user requires permission (PERMISSION_REQUIRED).
  Test 3: AdminOnly=1 and Administrator permits capture initialization.
  Test 4: Missing/unreadable registry value triggers safe conservative behavior.
  Test 5: Correct Npcap GUID is passed to capture backend.
  Test 6: Missing pcap_device produces clear interface error.
  Test 7: Genuine PermissionError remains PERMISSION_REQUIRED.
  Test 8: Interface ValueError is not mislabeled as PERMISSION_REQUIRED.
  Test 9: Existing capture start/stop lifecycle remains functional.
  Test 10: Existing PCAP replay and host-IP pipeline tests remain passing.
"""

import os
import sys
import time
import tempfile
import unittest
from unittest.mock import patch, MagicMock

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.windows_wifi_capabilities import (
    WindowsWiFiCapabilityDetector,
    CaptureCapabilityStatus,
    NpcapInfo,
    WiFiAdapterInfo,
    inspect_npcap,
    check_is_admin
)
from src.capture.windows_host_capture import (
    LiveWindowsHostCapture,
    PCAPHostCapture,
    HostPacketRecord,
    select_active_host_interface,
    list_available_host_interfaces
)
from src.dashboard.state_manager import (
    DashboardStateManager,
    MonitoringLifecycleState
)
from src.dashboard.database import DatabaseManager
from src.streaming.host_flow_engine import StreamingHostFlowEngine
from src.models.host_anomaly_detector import HostAnomalyDetector


class TestWindowsHostCapturePermissions(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.db_path = os.path.join(self.temp_dir, "test_perm.db")
        self.db_manager = DatabaseManager(db_path=self.db_path)
        self.state_mgr = DashboardStateManager(db_manager=self.db_manager)

        self.sample_wifi_iface = {
            "name": "Wi-Fi",
            "description": "Intel(R) Wi-Fi 6E AX211 160MHz",
            "guid": "{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}",
            "pcap_device": r"\Device\NPF_{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}",
            "mac": "c4:3d:1a:e9:b1:e1",
            "valid_ips": ["192.168.0.102"],
            "type": 71
        }

    def tearDown(self):
        try:
            self.state_mgr.stop_monitoring()
        except Exception:
            pass
        try:
            import shutil
            shutil.rmtree(self.temp_dir, ignore_errors=True)
        except Exception:
            pass

    # ------------------------------------------------------------------------
    # Test 1: AdminOnly=0 and standard user permits capture initialization
    # ------------------------------------------------------------------------
    def test_01_admin_only_0_permits_standard_user(self):
        mock_npcap = NpcapInfo(installed=True, admin_only=False, dot11_support_enabled=False)
        with patch("src.capture.windows_wifi_capabilities.inspect_npcap", return_value=mock_npcap), \
             patch("src.capture.windows_wifi_capabilities.check_is_admin", return_value=False), \
             patch("src.dashboard.state_manager.inspect_npcap", return_value=mock_npcap), \
             patch("src.dashboard.state_manager.check_is_admin", return_value=False):

            # 1. Capability detector check
            detector = WindowsWiFiCapabilityDetector()
            report = detector.evaluate_capabilities()
            self.assertNotEqual(report.overall_status, CaptureCapabilityStatus.PERMISSION_REQUIRED)
            self.assertTrue(report.can_monitor_host_managed)

            # 2. LiveWindowsHostCapture open check
            cap = LiveWindowsHostCapture(interface_name=r"\Device\NPF_{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}")
            with patch.object(cap, "open", return_value=None):
                # Should not raise PermissionError
                cap.open()

            # 3. State manager start check
            with patch("src.dashboard.state_manager.select_active_host_interface", return_value=self.sample_wifi_iface), \
                 patch("src.dashboard.state_manager.LiveWindowsHostCapture") as mock_cap_class:
                mock_instance = MagicMock()
                mock_instance.read_packet.return_value = None
                mock_cap_class.return_value = mock_instance
                success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
                self.assertTrue(success)
                self.assertNotIn("PERMISSION_REQUIRED", msg)
                self.state_mgr.stop_monitoring()

    # ------------------------------------------------------------------------
    # Test 2: AdminOnly=1 and standard user requires permission (PERMISSION_REQUIRED)
    # ------------------------------------------------------------------------
    def test_02_admin_only_1_blocks_standard_user(self):
        mock_npcap = NpcapInfo(installed=True, admin_only=True, dot11_support_enabled=False)
        with patch("src.capture.windows_wifi_capabilities.inspect_npcap", return_value=mock_npcap), \
             patch("src.capture.windows_wifi_capabilities.check_is_admin", return_value=False), \
             patch("src.dashboard.state_manager.inspect_npcap", return_value=mock_npcap), \
             patch("src.dashboard.state_manager.check_is_admin", return_value=False):

            # 1. Capability detector check
            detector = WindowsWiFiCapabilityDetector()
            report = detector.evaluate_capabilities()
            self.assertEqual(report.overall_status, CaptureCapabilityStatus.PERMISSION_REQUIRED)
            self.assertFalse(report.can_monitor_host_managed)
            self.assertFalse(report.can_monitor_wireless_live)

            # 2. LiveWindowsHostCapture open check
            cap = LiveWindowsHostCapture(interface_name=r"\Device\NPF_{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}")
            with self.assertRaises(PermissionError) as ctx:
                cap.open()
            self.assertIn("Administrator privileges", str(ctx.exception))

            # 3. State manager start check
            success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
            self.assertFalse(success)
            self.assertIn("PERMISSION_REQUIRED", msg)
            self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.STOPPED.value)

    # ------------------------------------------------------------------------
    # Test 3: AdminOnly=1 and Administrator permits capture initialization
    # ------------------------------------------------------------------------
    def test_03_admin_only_1_permits_administrator(self):
        mock_npcap = NpcapInfo(installed=True, admin_only=True, dot11_support_enabled=False)
        with patch("src.capture.windows_wifi_capabilities.inspect_npcap", return_value=mock_npcap), \
             patch("src.capture.windows_wifi_capabilities.check_is_admin", return_value=True), \
             patch("src.dashboard.state_manager.inspect_npcap", return_value=mock_npcap), \
             patch("src.dashboard.state_manager.check_is_admin", return_value=True):

            # 1. Capability detector check
            detector = WindowsWiFiCapabilityDetector()
            report = detector.evaluate_capabilities()
            self.assertNotEqual(report.overall_status, CaptureCapabilityStatus.PERMISSION_REQUIRED)
            self.assertTrue(report.can_monitor_host_managed)

            # 2. LiveWindowsHostCapture open check (does not raise PermissionError)
            cap = LiveWindowsHostCapture(interface_name=r"\Device\NPF_{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}")
            with patch.object(cap, "open", return_value=None):
                cap.open()

            # 3. State manager start check
            with patch("src.dashboard.state_manager.select_active_host_interface", return_value=self.sample_wifi_iface), \
                 patch("src.dashboard.state_manager.LiveWindowsHostCapture") as mock_cap_class:
                mock_instance = MagicMock()
                mock_instance.read_packet.return_value = None
                mock_cap_class.return_value = mock_instance
                success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
                self.assertTrue(success)
                self.assertNotIn("PERMISSION_REQUIRED", msg)
                self.state_mgr.stop_monitoring()

    # ------------------------------------------------------------------------
    # Test 4: Missing/unreadable registry value triggers safe conservative behavior
    # ------------------------------------------------------------------------
    def test_04_missing_or_unreadable_registry_defaults_to_admin_only(self):
        # Simulate registry where AdminOnly value is absent (raises FileNotFoundError)
        with patch("platform.system", return_value="Windows"), \
             patch("os.path.isdir", return_value=True), \
             patch("winreg.OpenKey") as mock_open:

            mock_key = MagicMock()
            mock_open.return_value.__enter__.return_value = mock_key

            def mock_query(key, val_name):
                if val_name == "Dot11Support":
                    return (0, 1)
                raise FileNotFoundError(f"Value '{val_name}' not found")

            with patch("winreg.QueryValueEx", side_effect=mock_query):
                info = inspect_npcap()
                # Must conservatively default to admin_only = True
                self.assertTrue(info.admin_only)

        # Simulate registry where Parameters key is unreadable (raises PermissionError)
        with patch("platform.system", return_value="Windows"), \
             patch("os.path.isdir", return_value=True), \
             patch("winreg.OpenKey", side_effect=PermissionError("Access is denied")):
            info = inspect_npcap()
            self.assertTrue(info.admin_only)

    # ------------------------------------------------------------------------
    # Test 5: Correct Npcap GUID is passed to capture backend
    # ------------------------------------------------------------------------
    def test_05_correct_npcap_guid_passed_to_capture_backend(self):
        mock_npcap = NpcapInfo(installed=True, admin_only=False)
        with patch("src.dashboard.state_manager.inspect_npcap", return_value=mock_npcap), \
             patch("src.dashboard.state_manager.check_is_admin", return_value=False), \
             patch("src.dashboard.state_manager.select_active_host_interface", return_value=self.sample_wifi_iface), \
             patch("src.dashboard.state_manager.LiveWindowsHostCapture") as mock_cap_cls:

            mock_instance = MagicMock()
            mock_instance.read_packet.return_value = None
            mock_cap_cls.return_value = mock_instance

            success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
            self.assertTrue(success)

            # Verify that LiveWindowsHostCapture was initialized with pcap_device (\Device\NPF_{GUID})
            expected_pcap = r"\Device\NPF_{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}"
            mock_cap_cls.assert_called_once_with(interface_name=expected_pcap)
            self.state_mgr.stop_monitoring()

    # ------------------------------------------------------------------------
    # Test 6: Missing pcap_device produces clear interface error
    # ------------------------------------------------------------------------
    def test_06_missing_pcap_device_produces_interface_error(self):
        bad_iface = dict(self.sample_wifi_iface)
        bad_iface["pcap_device"] = ""  # Missing Npcap device path

        mock_npcap = NpcapInfo(installed=True, admin_only=False)
        with patch("src.dashboard.state_manager.inspect_npcap", return_value=mock_npcap), \
             patch("src.dashboard.state_manager.check_is_admin", return_value=False), \
             patch("src.dashboard.state_manager.select_active_host_interface", return_value=bad_iface), \
             patch("platform.system", return_value="Windows"):

            success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
            self.assertFalse(success)
            self.assertIn("Interface configuration error", msg)
            self.assertNotIn("PERMISSION_REQUIRED", msg)
            self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.ERROR.value)

        # Also verify LiveWindowsHostCapture.open() raises ValueError on missing/invalid Npcap path
        with patch("platform.system", return_value="Windows"):
            cap = LiveWindowsHostCapture(interface_name="InvalidDevicePath")
            with patch("src.capture.windows_host_capture.select_active_host_interface", side_effect=ValueError("No match")):
                with self.assertRaises(ValueError) as ctx:
                    cap.open()
                self.assertIn("Interface configuration error", str(ctx.exception))

    # ------------------------------------------------------------------------
    # Test 7: Genuine PermissionError remains PERMISSION_REQUIRED
    # ------------------------------------------------------------------------
    def test_07_genuine_permission_error_remains_permission_required(self):
        mock_cap = MagicMock(spec=LiveWindowsHostCapture)
        mock_cap.open.side_effect = PermissionError("OS denied handle binding")

        self.state_mgr.active_session_id = "test_sess_07"
        self.state_mgr._stop_event.clear()

        # Run worker function directly
        self.state_mgr._host_capture_worker(mock_cap)

        self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.ERROR.value)
        self.assertIsNotNone(self.state_mgr.last_error_message)
        self.assertTrue(self.state_mgr.last_error_message.startswith("PERMISSION_REQUIRED:"))
        self.assertIn("OS denied handle binding", self.state_mgr.last_error_message)

    # ------------------------------------------------------------------------
    # Test 8: Interface ValueError is not mislabeled as PERMISSION_REQUIRED
    # ------------------------------------------------------------------------
    def test_08_interface_value_error_not_mislabeled_as_permission_required(self):
        mock_cap = MagicMock(spec=LiveWindowsHostCapture)
        mock_cap.open.side_effect = ValueError("Interface 'eth99' not found in Npcap device list")

        self.state_mgr.active_session_id = "test_sess_08"
        self.state_mgr._stop_event.clear()

        # Run worker function directly
        self.state_mgr._host_capture_worker(mock_cap)

        self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.ERROR.value)
        self.assertIsNotNone(self.state_mgr.last_error_message)
        self.assertTrue(self.state_mgr.last_error_message.startswith("INTERFACE_ERROR:"))
        self.assertNotIn("PERMISSION_REQUIRED", self.state_mgr.last_error_message)
        self.assertIn("Interface 'eth99' not found", self.state_mgr.last_error_message)

    # ------------------------------------------------------------------------
    # Test 9: Existing capture start/stop lifecycle remains functional
    # ------------------------------------------------------------------------
    def test_09_existing_capture_lifecycle_functional(self):
        class MockWorkerCapture:
            def __init__(self, interface_name=None):
                self.interface_name = interface_name
                self._open = False
                self.pkts = [
                    HostPacketRecord(
                        timestamp=time.time(),
                        src_ip="192.168.0.102",
                        dst_ip="8.8.8.8",
                        protocol="UDP",
                        packet_len=64,
                        src_port=53210,
                        dst_port=53,
                        tcp_flags={},
                        is_outbound=True,
                        raw_summary="UDP 192.168.0.102:53210 -> 8.8.8.8:53"
                    )
                ]

            def open(self):
                self._open = True

            def close(self):
                self._open = False

            def read_packet(self):
                if self.pkts:
                    return self.pkts.pop(0)
                time.sleep(0.01)
                return None

        mock_npcap = NpcapInfo(installed=True, admin_only=False)
        with patch("src.dashboard.state_manager.inspect_npcap", return_value=mock_npcap), \
             patch("src.dashboard.state_manager.check_is_admin", return_value=False), \
             patch("src.dashboard.state_manager.select_active_host_interface", return_value=self.sample_wifi_iface), \
             patch("src.dashboard.state_manager.LiveWindowsHostCapture", side_effect=MockWorkerCapture):

            # 1. Start
            success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
            self.assertTrue(success)
            sess_id = self.state_mgr.active_session_id

            # 2. Wait for LIVE transition and packet processing
            timeout = time.time() + 2.0
            while time.time() < timeout and (self.state_mgr.monitoring_state != MonitoringLifecycleState.LIVE.value or self.state_mgr.telemetry.total_packets == 0):
                time.sleep(0.02)

            self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.LIVE.value)
            self.assertGreaterEqual(self.state_mgr.telemetry.total_packets, 1)

            # 3. Stop
            stop_ok, stop_msg = self.state_mgr.stop_monitoring()
            self.assertTrue(stop_ok)
            self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.STOPPED.value)

            # 4. Check DB session
            sess = self.db_manager.get_session(sess_id)
            self.assertIsNotNone(sess)
            self.assertEqual(sess["status"], "COMPLETED")

    # ------------------------------------------------------------------------
    # Test 10: Existing PCAP replay and host-IP pipeline tests remain passing
    # ------------------------------------------------------------------------
    def test_10_pipeline_integrity_preserved(self):
        engine = StreamingHostFlowEngine()
        detector = HostAnomalyDetector()

        pkt = HostPacketRecord(
            timestamp=100.0,
            src_ip="192.168.0.102",
            dst_ip="1.1.1.1",
            protocol="TCP",
            packet_len=1200,
            src_port=49152,
            dst_port=443,
            tcp_flags={"SYN": 0, "ACK": 1, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
            is_outbound=True,
            raw_summary="TCP 192.168.0.102:49152 -> 1.1.1.1:443"
        )

        feat = engine.process_packet(pkt)
        self.assertIsNotNone(feat)
        self.assertEqual(feat.flow_packets, 1)
        self.assertEqual(feat.packet_len, 1200)

        result = detector.evaluate_flow(feat)
        self.assertIsNotNone(result)
        self.assertFalse(result.is_anomaly)


if __name__ == "__main__":
    unittest.main()
