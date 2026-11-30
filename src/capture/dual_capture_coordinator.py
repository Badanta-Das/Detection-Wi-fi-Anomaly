"""
Dual-Monitoring Capture Coordinator & Mode Controller
Manages orchestration between Pipeline A (Nearby 802.11) and Pipeline B (Host IP).
Enforces strict physical adapter conflict rules and prepares dashboard status feeds.

Supported Operating Modes:
  - HOST_ONLY: Pipeline B active, Pipeline A idle.
  - WIRELESS_MONITOR_ONLY: Pipeline A active, Pipeline B idle. (Requires user consent if single adapter).
  - DUAL_SIMULTANEOUS: Both pipelines active (ONLY if dual distinct physical adapters present).
  - OFFLINE_REPLAY: Replays deterministic captures through both pipelines safely.
"""

import time
import logging
from enum import Enum
from typing import Dict, Any, Optional, List, Tuple
from dataclasses import dataclass, field

from src.capture.windows_wifi_capabilities import (
    WindowsWiFiCapabilityDetector,
    CaptureCapabilityStatus,
    WindowsSystemWirelessReport
)
from src.capture.windows_host_capture import BaseHostCapture, HostPacketRecord
from src.streaming.host_flow_engine import StreamingHostFlowEngine, HostFlowFeatures
from src.models.host_anomaly_detector import HostAnomalyDetector, HostDetectionResult
from src.storage.unified_event import UnifiedSecurityEvent, UnifiedCaptureSource, UnifiedEventLogger

logger = logging.getLogger(__name__)


class MonitoringMode(str, Enum):
    HOST_ONLY = "HOST_ONLY"
    WIRELESS_MONITOR_ONLY = "WIRELESS_MONITOR_ONLY"
    DUAL_SIMULTANEOUS = "DUAL_SIMULTANEOUS"
    OFFLINE_REPLAY = "OFFLINE_REPLAY"


class DualCaptureCoordinator:
    """
    Central Coordinator governing dual-pipeline capture on Windows 11.
    Prevents invalid concurrent adapter usage and provides unified dashboard telemetry.
    """

    def __init__(self, output_log_path: str = "reports/phase4/logs/unified_events.jsonl"):
        self.output_log_path = output_log_path
        self.capability_detector = WindowsWiFiCapabilityDetector()
        self.hardware_report: WindowsSystemWirelessReport = self.capability_detector.evaluate_capabilities()

        # Current runtime mode
        self.current_mode: MonitoringMode = MonitoringMode.HOST_ONLY
        self.is_running: bool = False

        # Pipeline B components
        self.host_flow_engine = StreamingHostFlowEngine()
        self.host_detector = HostAnomalyDetector()

        # Unified logger
        self.event_logger = UnifiedEventLogger(log_path=output_log_path)

        # Operational metrics for Dashboard Status API
        self.incoming_packets_count = 0
        self.processed_packets_count = 0
        self.dropped_packets_count = 0
        self.capture_errors_count = 0
        self.last_packet_time: Optional[float] = None
        self.start_time: Optional[float] = None

    def can_support_simultaneous_dual_capture(self) -> Tuple[bool, str]:
        """
        Determines whether dual simultaneous capture is physically possible.
        Requires at least two distinct physical wireless/Ethernet adapters.
        """
        physical_adapters = [a for a in self.hardware_report.adapters if a.is_physical]
        if len(physical_adapters) < 2:
            return (
                False,
                f"Single physical wireless adapter ('{self.hardware_report.primary_adapter.description if self.hardware_report.primary_adapter else 'Unknown'}') "
                "cannot simultaneously maintain managed Wi-Fi IP connection and operate in raw 802.11 monitor mode."
            )
        return True, "Dual distinct physical adapters detected; simultaneous capture is physically supported."

    def switch_mode(self, target_mode: MonitoringMode, user_confirmed_disconnect: bool = False) -> Tuple[bool, str]:
        """
        Switches monitoring operating mode.
        Safety check: Switching to WIRELESS_MONITOR_ONLY on a single adapter disconnects the AP,
        so it strictly requires user_confirmed_disconnect=True.
        """
        if target_mode == MonitoringMode.DUAL_SIMULTANEOUS:
            can_dual, reason = self.can_support_simultaneous_dual_capture()
            if not can_dual:
                return False, f"Mode switch rejected: {reason}"

        if target_mode == MonitoringMode.WIRELESS_MONITOR_ONLY:
            can_dual, _ = self.can_support_simultaneous_dual_capture()
            if not can_dual and not user_confirmed_disconnect:
                return (
                    False,
                    "SAFETY WARNING: Switching the single wireless adapter into monitor mode will "
                    "sever active network connections and disconnect from the Wi-Fi Access Point. "
                    "To proceed, call switch_mode with user_confirmed_disconnect=True."
                )

        self.current_mode = target_mode
        logger.info(f"Coordinator switched to mode: {target_mode.value}")
        return True, f"Successfully switched to {target_mode.value}."

    def process_host_packet(self, pkt: HostPacketRecord, is_replay: bool = False) -> UnifiedSecurityEvent:
        """Processes a single host IP packet through Pipeline B and emits a UnifiedSecurityEvent."""
        self.incoming_packets_count += 1
        self.processed_packets_count += 1
        self.last_packet_time = pkt.timestamp

        # 1. Flow Feature Extraction
        feat = self.host_flow_engine.process_packet(pkt)

        # 2. Rule & Statistical Anomaly Detection
        result = self.host_detector.evaluate_flow(feat)

        # 3. Unified Event Construction
        source = UnifiedCaptureSource.PCAP_REPLAY if is_replay else UnifiedCaptureSource.HOST_IP
        unified_ev = UnifiedSecurityEvent.from_host_result(
            result=result,
            source=source,
            metadata={
                "src_ip": pkt.src_ip,
                "dst_ip": pkt.dst_ip,
                "dst_port": pkt.dst_port,
                "protocol": pkt.protocol,
                "flow_packets": feat.flow_packets,
                "is_outbound": feat.is_outbound
            }
        )

        # 4. Storage Logging
        self.event_logger.log_event(unified_ev)
        return unified_ev

    def get_dashboard_status(self) -> Dict[str, Any]:
        """
        Provides complete hardware and pipeline status information for Dashboard Integration.
        Strictly satisfies all required status fields.
        """
        elapsed = max(0.001, (time.time() - self.start_time)) if self.start_time else 1.0
        in_rate = round(self.incoming_packets_count / elapsed, 1)
        proc_rate = round(self.processed_packets_count / elapsed, 1)

        primary_desc = self.hardware_report.primary_adapter.description if self.hardware_report.primary_adapter else "No Adapter"
        can_dual, dual_reason = self.can_support_simultaneous_dual_capture()

        return {
            "adapter_name": primary_desc,
            "current_operating_mode": self.current_mode.value,
            "capture_availability": {
                "pipeline_a_wireless_monitor": self.hardware_report.can_monitor_wireless_live,
                "pipeline_b_host_managed": self.hardware_report.can_monitor_host_managed,
                "offline_pcap_replay": True,
                "simultaneous_dual_supported": can_dual,
                "dual_support_explanation": dual_reason
            },
            "monitor_mode_compatibility": {
                "status": self.hardware_report.overall_status.value,
                "npcap_installed": self.hardware_report.npcap.installed,
                "npcap_version": self.hardware_report.npcap.version,
                "npcap_dot11_support": self.hardware_report.npcap.dot11_support_enabled,
                "admin_privileges": self.hardware_report.is_admin
            },
            "host_traffic_capture_status": "ACTIVE" if self.current_mode in (MonitoringMode.HOST_ONLY, MonitoringMode.DUAL_SIMULTANEOUS) else "STANDBY",
            "telemetry": {
                "incoming_packet_rate_pps": in_rate,
                "processed_packet_rate_pps": proc_rate,
                "dropped_packet_count": self.dropped_packets_count,
                "capture_errors_count": self.capture_errors_count,
                "queue_utilization_pct": 0.0,
                "total_processed_packets": self.processed_packets_count
            },
            "remediation_guidance": self.hardware_report.remediation_steps
        }
