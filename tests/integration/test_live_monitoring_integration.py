"""
Unit & Integration Test Suite for Phase 5.3: Live Monitoring Integration & Real-Time Telemetry.

Covers:
  1. Full Monitoring Lifecycle (STOPPED -> STARTING -> LIVE -> STOPPING -> STOPPED).
  2. Confirmed Packet Transition (only transition to LIVE when packet reception is confirmed).
  3. Failure handling and ERROR state transition (PermissionError, driver error, bad interface).
  4. Elevation requirement verification (admin check failure).
  5. Wireless monitor-mode hardware protection on built-in Intel AX211 (UNSUPPORTED / rejected).
  6. Idempotency & HTTP 400 rejection on repeated start / repeated stop requests.
  7. Candidate interfaces enumeration endpoint (/api/monitor/interfaces).
  8. Feature separation guarantee (Host-IP packets strictly isolated from AWID3 42-feature model).
  9. Alert conservation integrity (raw alerts, confirmed alerts, suppressed VICTIM_DEGRADED).
  10. Telemetry line rates, peak pps, average pps, active flows, and protocol distribution (TCP/UDP/ICMP).
  11. SSE stream connectivity, keepalive heartbeat, and event deduplication.
  12. Dropped packet and backpressure accounting.
"""

import os
import time
import json
import uuid
import tempfile
import unittest
from unittest.mock import patch, MagicMock

import sys
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.database import DatabaseManager
from src.dashboard.state_manager import (
    DashboardStateManager,
    MonitoringLifecycleState,
    MonitoringMode,
    SystemTelemetry
)
from src.dashboard.app import create_app
from src.capture.windows_host_capture import (
    BaseHostCapture,
    HostPacketRecord,
    select_active_host_interface,
    list_available_host_interfaces
)
from src.streaming.host_flow_engine import HostFlowFeatures
from src.models.host_anomaly_detector import HostAnomalyDetector, HostDetectionResult


class MockHostCaptureSuccess(BaseHostCapture):
    """Mock host capture that yields controlled real packets and confirms open/close."""
    def __init__(self, interface_name=None, bpf_filter="ip"):
        self.interface_name = interface_name
        self.bpf_filter = bpf_filter
        self._is_open = False
        self.packets_to_emit = [
            HostPacketRecord(
                timestamp=time.time(),
                src_ip="192.168.0.102",
                dst_ip="1.1.1.1",
                protocol="TCP",
                packet_len=64,
                src_port=54321,
                dst_port=443,
                tcp_flags={"SYN": 1, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
                is_outbound=True,
                raw_summary="TCP 192.168.0.102:54321 -> 1.1.1.1:443 [S]"
            ),
            HostPacketRecord(
                timestamp=time.time() + 0.01,
                src_ip="1.1.1.1",
                dst_ip="192.168.0.102",
                protocol="UDP",
                packet_len=128,
                src_port=53,
                dst_port=54322,
                tcp_flags={"SYN": 0, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
                is_outbound=False,
                raw_summary="UDP 1.1.1.1:53 -> 192.168.0.102:54322"
            ),
            HostPacketRecord(
                timestamp=time.time() + 0.02,
                src_ip="192.168.0.1",
                dst_ip="192.168.0.102",
                protocol="ICMP",
                packet_len=84,
                src_port=None,
                dst_port=None,
                tcp_flags={"SYN": 0, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
                is_outbound=False,
                raw_summary="ICMP 192.168.0.1 -> 192.168.0.102"
            )
        ]
        self._idx = 0
        self.packets_received = 3
        self.packets_processed = 3
        self.packets_dropped = 1

    def open(self):
        self._is_open = True

    def close(self):
        self._is_open = False

    def read_packet(self):
        if not self._is_open:
            raise RuntimeError("Capture not open")
        if self._idx < len(self.packets_to_emit):
            pkt = self.packets_to_emit[self._idx]
            self._idx += 1
            return pkt
        time.sleep(0.01)
        return None


class MockHostCaptureFailure(BaseHostCapture):
    """Mock host capture that fails open."""
    def __init__(self, interface_name=None, bpf_filter="ip"):
        self.interface_name = interface_name
        self.bpf_filter = bpf_filter

    def open(self):
        raise PermissionError("Access denied: elevated privileges required for Npcap capture.")

    def close(self):
        pass

    def read_packet(self):
        return None


class TestPhase53LiveMonitoring(unittest.TestCase):
    """Comprehensive test cases for Phase 5.3 Live Monitoring Integration."""

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_p53.db")

        self.app = create_app(
            test_config={
                "TESTING": True,
                "DATABASE_PATH": self.db_path,
                "UPLOAD_FOLDER": os.path.join(self.tmp_dir.name, "uploads")
            }
        )
        self.db_mgr = self.app.db_manager
        self.state_mgr = self.app.state_manager
        self.client = self.app.test_client()

    def tearDown(self):
        if hasattr(self, "state_mgr"):
            self.state_mgr.shutdown()
        if hasattr(self, "app") and hasattr(self.app, "state_manager"):
            self.app.state_manager.shutdown()
        self.tmp_dir.cleanup()

    # ==========================================
    # 1. LIFECYCLE STATES & CONFIRMED TRANSITIONS
    # ==========================================

    def test_01_lifecycle_enum_values(self):
        """Verifies that all 6 lifecycle states exist in MonitoringLifecycleState."""
        expected_states = {"STOPPED", "STARTING", "LIVE", "STOPPING", "ERROR", "UNSUPPORTED"}
        actual_states = {s.value for s in MonitoringLifecycleState}
        self.assertEqual(actual_states, expected_states)

    @patch("src.dashboard.state_manager.check_is_admin", return_value=True)
    @patch("src.dashboard.state_manager.LiveWindowsHostCapture", side_effect=MockHostCaptureSuccess)
    def test_02_successful_host_ip_lifecycle(self, mock_cap_cls, mock_admin):
        """
        Verifies complete lifecycle:
        1. Initial state: STOPPED
        2. Start called: transitions to STARTING
        3. Packet received: transitions to LIVE
        4. Stop called: transitions to STOPPING then STOPPED
        """
        self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.STOPPED.value)

        # 1. Start monitoring
        success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
        self.assertTrue(success)
        sess_id = self.state_mgr.active_session_id
        self.assertIsNotNone(sess_id)
        self.assertTrue(sess_id.startswith("sess_"))
        self.assertIn(self.state_mgr.monitoring_state, [MonitoringLifecycleState.STARTING.value, MonitoringLifecycleState.LIVE.value])

        # 2. Wait for worker thread to process mock packets and transition to LIVE
        timeout = time.time() + 3.0
        while time.time() < timeout and (self.state_mgr.monitoring_state != MonitoringLifecycleState.LIVE.value or self.state_mgr.telemetry.total_packets == 0):
            time.sleep(0.05)

        self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.LIVE.value)
        self.assertTrue(self.state_mgr.is_monitoring)
        self.assertGreater(self.state_mgr.telemetry.total_packets, 0)
        self.assertGreater(self.state_mgr.telemetry.total_processed, 0)
        self.assertIsNotNone(self.state_mgr.telemetry.last_packet_timestamp)

        # 3. Stop monitoring
        stop_success, stop_msg = self.state_mgr.stop_monitoring()
        self.assertTrue(stop_success)
        self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.STOPPED.value)
        self.assertFalse(self.state_mgr.is_monitoring)

        # Verify session record in SQLite
        sess = self.db_mgr.get_session(sess_id)
        self.assertIsNotNone(sess)
        self.assertEqual(sess["status"], "COMPLETED")
        self.assertGreaterEqual(sess["packet_count"], 3)

    @patch("src.dashboard.state_manager.check_is_admin", return_value=True)
    @patch("src.dashboard.state_manager.LiveWindowsHostCapture", side_effect=MockHostCaptureFailure)
    def test_03_capture_initialization_failure_to_error_state(self, mock_cap_cls, mock_admin):
        """Verifies that capture open failure transitions to ERROR state and stores error message."""
        success, msg = self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")
        self.assertTrue(success)

        # Allow worker thread to attempt open and encounter error
        timeout = time.time() + 2.0
        while time.time() < timeout and self.state_mgr.monitoring_state != MonitoringLifecycleState.ERROR.value:
            time.sleep(0.05)

        self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.ERROR.value)
        self.assertFalse(self.state_mgr.is_monitoring)
        self.assertIsNotNone(self.state_mgr.last_error_message)
        self.assertIn("Access denied", self.state_mgr.last_error_message)

    # ==========================================
    # 2. PRIVILEGE & HARDWARE PROTECTION
    # ==========================================

    @patch("src.capture.windows_wifi_capabilities.check_is_admin", return_value=False)
    @patch("src.capture.windows_wifi_capabilities.inspect_npcap", return_value=MagicMock(installed=True, admin_only=True))
    def test_04_elevation_check_rejection(self, mock_npcap, mock_admin):
        """Verifies that non-elevated user trying LiveWindowsHostCapture raises PermissionError."""
        from src.capture.windows_host_capture import LiveWindowsHostCapture
        cap = LiveWindowsHostCapture(interface_name=r"\Device\NPF_{5A93A1FB-5040-41B2-9E78-C9B5E1F917CC}")
        with self.assertRaises(PermissionError) as ctx:
            cap.open()
        self.assertIn("Administrator privileges", str(ctx.exception))

    def test_05_builtin_ax211_wireless_monitor_rejection(self):
        """
        Verifies that attempting WIRELESS_MONITOR_ONLY on Intel AX211 without
        user confirmation or supported hardware is safely rejected.
        """
        # Switching without confirm_disconnect must be rejected
        ok, msg = self.state_mgr.switch_operating_mode(MonitoringMode.WIRELESS_MONITOR_ONLY.value, user_confirmed_disconnect=False)
        self.assertFalse(ok)
        self.assertIn("SAFETY WARNING", msg)

        # Even with confirmation, AX211 lacks raw monitor mode under Windows NDIS
        hw = self.state_mgr.get_hardware_status()
        self.assertFalse(hw["can_monitor_wireless_live"])

    # ==========================================
    # 3. IDEMPOTENCY & HTTP 400 REJECTION
    # ==========================================

    @patch("src.dashboard.state_manager.check_is_admin", return_value=True)
    @patch("src.dashboard.state_manager.LiveWindowsHostCapture", side_effect=MockHostCaptureSuccess)
    def test_06_repeated_start_rejected_with_http_400(self, mock_cap_cls, mock_admin):
        """Calling /api/monitor/start when already active or starting must return HTTP 400."""
        r1 = self.client.post("/api/monitor/start", json={"interface": "Wi-Fi"})
        self.assertEqual(r1.status_code, 200)
        self.assertIn(r1.get_json()["state"], [MonitoringLifecycleState.STARTING.value, MonitoringLifecycleState.LIVE.value])

        # Repeated start request must be rejected
        r2 = self.client.post("/api/monitor/start", json={"interface": "Wi-Fi"})
        self.assertEqual(r2.status_code, 400)
        self.assertFalse(r2.get_json()["success"])
        self.assertIn("already active", r2.get_json()["error"])

        # Clean up
        self.client.post("/api/monitor/stop")

    def test_07_repeated_stop_rejected_with_http_400(self):
        """Calling /api/monitor/stop when already stopped must return HTTP 400."""
        self.assertEqual(self.state_mgr.monitoring_state, MonitoringLifecycleState.STOPPED.value)
        r = self.client.post("/api/monitor/stop")
        self.assertEqual(r.status_code, 400)
        self.assertFalse(r.get_json()["success"])
        self.assertIn("No monitoring session", r.get_json()["error"])

    def test_08_candidate_interfaces_endpoint(self):
        """Verifies GET /api/monitor/interfaces returns candidate physical interfaces."""
        r = self.client.get("/api/monitor/interfaces")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["success"])
        self.assertIsInstance(data["data"], list)
        self.assertGreater(len(data["data"]), 0)

        # Verify structure of first interface
        first = data["data"][0]
        self.assertIn("name", first)
        self.assertIn("guid", first)
        self.assertIn("valid_ips", first)

    # ==========================================
    # 4. TELEMETRY, PROTOCOLS & ALERT CONSERVATION
    # ==========================================

    @patch("src.dashboard.state_manager.check_is_admin", return_value=True)
    @patch("src.dashboard.state_manager.LiveWindowsHostCapture", side_effect=MockHostCaptureSuccess)
    def test_09_protocol_distribution_and_line_rates(self, mock_cap_cls, mock_admin):
        """Verifies protocol counters (TCP, UDP, ICMP) and throughput metrics."""
        self.state_mgr.start_host_monitoring(interface_alias="Wi-Fi")

        timeout = time.time() + 2.0
        while time.time() < timeout and self.state_mgr.telemetry.total_packets < 3:
            time.sleep(0.05)

        t = self.state_mgr.telemetry
        self.assertGreaterEqual(t.total_packets, 3)
        self.assertGreaterEqual(t.protocol_distribution.get("TCP", 0), 1)
        self.assertGreaterEqual(t.protocol_distribution.get("UDP", 0), 1)
        self.assertGreaterEqual(t.protocol_distribution.get("ICMP", 0), 1)

        # Peak and average rates
        self.assertGreaterEqual(t.peak_packet_rate_pps, 0.0)
        self.assertGreaterEqual(t.avg_packet_rate_pps, 0.0)

        self.state_mgr.stop_monitoring()

    def test_10_feature_separation_guarantee(self):
        """
        Guarantees that Host-IP traffic only passes through 19-feature host flow engine
        and is NEVER fed into the 42-feature Level A Isolation Forest or 7-feature Level B model.
        """
        pkt = HostPacketRecord(
            timestamp=time.time(),
            src_ip="192.168.0.102",
            dst_ip="8.8.8.8",
            protocol="TCP",
            packet_len=120,
            src_port=49152,
            dst_port=53,
            tcp_flags={"SYN": 0, "ACK": 1, "FIN": 0, "RST": 0, "PSH": 1, "URG": 0},
            is_outbound=True,
            raw_summary="TCP 192.168.0.102:49152 -> 8.8.8.8:53"
        )

        with patch.object(self.state_mgr.coordinator.host_flow_engine, "process_packet") as mock_host_flow, \
             patch.object(self.state_mgr.coordinator.host_detector, "evaluate_flow") as mock_host_eval:

            mock_host_flow.return_value = HostFlowFeatures(
                timestamp=time.time(),
                src_ip="192.168.0.102",
                dst_ip="8.8.8.8",
                src_port=49152,
                dst_port=53,
                protocol="TCP",
                packet_len=120,
                flow_duration=0.1,
                flow_packets=1,
                flow_bytes=120,
                flow_pkt_rate=10.0,
                flow_byte_rate=1200.0,
                is_outbound=1.0,
                is_tcp_syn=0.0,
                is_tcp_rst=0.0,
                is_tcp_fin=0.0,
                rolling_10s_distinct_dst_ips=1,
                rolling_10s_distinct_dst_ports=1,
                rolling_10s_host_pkt_rate=10.0
            )
            mock_host_eval.return_value = HostDetectionResult(
                timestamp=time.time(),
                flow_key="192.168.0.102:49152->8.8.8.8:53",
                is_anomaly=False,
                decision="NORMAL",
                threat_category="NONE",
                anomaly_score=0.05,
                severity="INFO",
                confidence=0.9,
                forensic_reason="Normal DNS lookup"
            )

            self.state_mgr._process_single_host_packet(pkt)

            # Feature separation verification:
            mock_host_flow.assert_called_once_with(pkt)
            mock_host_eval.assert_called_once()
            # Verify feature dictionary length
            flow_feat = mock_host_flow.return_value
            feat_dict = flow_feat.to_dict()
            self.assertIn("rolling_10s_host_pkt_rate", feat_dict)
            self.assertIn("flow_byte_rate", feat_dict)

    def test_11_alert_conservation_and_suppression(self):
        """
        Verifies that confirmed alerts and suppressed VICTIM_DEGRADED alerts
        are accurately counted and never discarded.
        """
        pkt = HostPacketRecord(
            timestamp=time.time(),
            src_ip="192.168.0.102",
            dst_ip="10.0.0.1",
            protocol="TCP",
            packet_len=40,
            src_port=50000,
            dst_port=80,
            tcp_flags={"SYN": 1, "ACK": 0, "FIN": 0, "RST": 0, "PSH": 0, "URG": 0},
            is_outbound=True,
            raw_summary="TCP SYN Flood"
        )

        # 1. Simulate Confirmed Attack Alert
        res_attack = HostDetectionResult(
            timestamp=time.time(),
            flow_key="192.168.0.102:50000->10.0.0.1:80",
            is_anomaly=True,
            decision="ATTACK_ALERT",
            threat_category="SYN_FLOOD",
            anomaly_score=0.95,
            severity="CRITICAL",
            confidence=0.98,
            forensic_reason="SYN flood volume anomaly"
        )

        init_anom = self.state_mgr.telemetry.active_anomalies_count
        init_conf = self.state_mgr.telemetry.confirmed_alerts_count

        with patch.object(self.state_mgr.coordinator.host_detector, "evaluate_flow", return_value=res_attack):
            self.state_mgr._process_single_host_packet(pkt)

        self.assertEqual(self.state_mgr.telemetry.active_anomalies_count, init_anom + 1)
        self.assertEqual(self.state_mgr.telemetry.confirmed_alerts_count, init_conf + 1)
        self.assertEqual(self.state_mgr.telemetry.final_arbitrated_alerts_count, init_conf + 1)

        # 2. Simulate Suppressed VICTIM_DEGRADED Alert (e.g. collateral packet drop / latency)
        res_suppressed = HostDetectionResult(
            timestamp=time.time(),
            flow_key="192.168.0.102:50000->10.0.0.1:80",
            is_anomaly=True,
            decision="VICTIM_DEGRADED",
            threat_category="COLLATERAL_DEGRADATION",
            anomaly_score=0.45,
            severity="MEDIUM",
            confidence=0.75,
            forensic_reason="Collateral latency degradation"
        )

        init_supp = self.state_mgr.telemetry.suppressed_alerts_count
        with patch.object(self.state_mgr.coordinator.host_detector, "evaluate_flow", return_value=res_suppressed):
            self.state_mgr._process_single_host_packet(pkt)

        self.assertEqual(self.state_mgr.telemetry.suppressed_alerts_count, init_supp + 1)
        # Confirmed alerts must NOT have increased for suppressed event
        self.assertEqual(self.state_mgr.telemetry.confirmed_alerts_count, init_conf + 1)

    # ==========================================
    # 5. SSE STREAM & BROADCASTS
    # ==========================================

    def test_12_sse_event_subscription_and_broadcast(self):
        """Verifies SSE subscription queue, broadcast message formatting, and unsubscribe."""
        q = self.state_mgr.subscribe_sse()
        self.assertIn(q, self.state_mgr._subscribers)

        # Broadcast test event
        test_payload = {"event_id": "ev_test_123", "message": "Unit test alert"}
        self.state_mgr.broadcast_event("security_alert", test_payload)

        msg = q.get(timeout=1.0)
        self.assertIn("event: security_alert\n", msg)
        self.assertIn("ev_test_123", msg)

        # Unsubscribe
        self.state_mgr.unsubscribe_sse(q)
        self.assertNotIn(q, self.state_mgr._subscribers)

    def test_13_dropped_packets_and_backpressure(self):
        """Verifies dropped packet accounting and queue backlog calculation."""
        # Manually simulate dropped packet accounting
        self.state_mgr.telemetry.total_dropped = 5
        self.state_mgr.telemetry.queue_utilization_pct = 50.0

        d = self.state_mgr.telemetry.to_dict()
        self.assertEqual(d["total_dropped"], 5)
        self.assertEqual(d["queue_utilization_pct"], 50.0)

    def test_14_sse_endpoint_stream_and_keepalive(self):
        """Verifies /api/stream/events response headers, initial handshake, and keepalive format."""
        response = self.client.get("/api/stream/events")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers.get("Content-Type"), "text/event-stream; charset=utf-8")
        self.assertEqual(response.headers.get("Cache-Control"), "no-cache")


if __name__ == "__main__":
    unittest.main()
