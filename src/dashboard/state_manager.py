"""
State Manager & Capture Orchestration Service for Unified Cybersecurity Dashboard.
Provides centralized, thread-safe runtime state management, live capture control,
telemetry aggregation, and Server-Sent Events (SSE) pub/sub broadcasting.
"""

import os
import sys
import time
import json
import uuid
import hashlib
import queue
import logging
import threading
import platform
from enum import Enum
from typing import Dict, Any, List, Optional, Set, Tuple
from dataclasses import dataclass, field, asdict

import psutil
import pandas as pd
import numpy as np
import joblib

from src.capture.windows_wifi_capabilities import (
    WindowsWiFiCapabilityDetector,
    CaptureCapabilityStatus,
    WindowsSystemWirelessReport,
    check_is_admin,
    inspect_npcap
)
from src.capture.dual_capture_coordinator import DualCaptureCoordinator, MonitoringMode
from src.capture.windows_host_capture import (
    LiveWindowsHostCapture,
    PCAPHostCapture,
    HostPacketRecord,
    select_active_host_interface,
    list_available_host_interfaces
)
from src.streaming.host_flow_engine import StreamingHostFlowEngine
from src.models.host_anomaly_detector import HostAnomalyDetector, HostDetectionResult
from src.storage.unified_event import UnifiedSecurityEvent, UnifiedCaptureSource, UnifiedEventLogger
from src.dashboard.database import DatabaseManager

logger = logging.getLogger(__name__)


class MonitoringLifecycleState(str, Enum):
    """Explicit lifecycle states for network monitoring sessions."""
    STOPPED = "STOPPED"
    STARTING = "STARTING"
    LIVE = "LIVE"
    STOPPING = "STOPPING"
    ERROR = "ERROR"
    UNSUPPORTED = "UNSUPPORTED"


@dataclass
class SystemTelemetry:
    """Current system and pipeline performance metrics."""
    timestamp: float = field(default_factory=time.time)
    traffic_source: str = "IDLE"  # "LIVE_CAPTURE", "PCAP_REPLAY", "AWID2_REPLAY", "SIMULATION", "IDLE"
    packet_rate_pps: float = 0.0
    processed_packet_rate_pps: float = 0.0
    peak_packet_rate_pps: float = 0.0
    avg_packet_rate_pps: float = 0.0
    total_packets: int = 0
    total_processed: int = 0
    total_dropped: int = 0
    queue_utilization_pct: float = 0.0
    congestion_flag: bool = False
    active_anomalies_count: int = 0
    confirmed_alerts_count: int = 0
    suppressed_alerts_count: int = 0
    raw_level_a_count: int = 0
    raw_level_b_count: int = 0
    final_arbitrated_alerts_count: int = 0
    unique_alerted_flows_count: int = 0
    active_flows_count: int = 0
    protocol_distribution: Dict[str, int] = field(default_factory=lambda: {"TCP": 0, "UDP": 0, "ICMP": 0, "OTHER": 0})
    capture_uptime_seconds: float = 0.0
    last_packet_timestamp: Optional[float] = None
    ingestion_status: str = "STOPPED"
    cpu_usage_pct: float = 0.0
    memory_usage_mb: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class DashboardStateManager:
    """
    Centralized Dashboard State and Monitoring Coordinator.
    Thread-safe orchestrator managing live packet capture, replay streams,
    telemetry aggregation, and Server-Sent Event (SSE) clients.
    """

    _instance: Optional["DashboardStateManager"] = None
    _lock = threading.Lock()

    @classmethod
    def get_instance(cls, db_manager: Optional[DatabaseManager] = None, force_new: bool = False) -> "DashboardStateManager":
        with cls._lock:
            if cls._instance is None or force_new:
                cls._instance = cls(db_manager=db_manager)
            elif db_manager is not None:
                cls._instance.db_manager = db_manager
            return cls._instance

    def __init__(self, db_manager: Optional[DatabaseManager] = None):
        self.db_manager = db_manager or DatabaseManager()
        self.capability_detector = WindowsWiFiCapabilityDetector()
        self.hardware_report: WindowsSystemWirelessReport = self.capability_detector.evaluate_capabilities()
        self.coordinator = DualCaptureCoordinator()

        # Monitoring state
        self.active_session_id: Optional[str] = None
        self.is_monitoring: bool = False
        self.monitoring_state: str = MonitoringLifecycleState.STOPPED.value
        self.capture_start_time: Optional[float] = None
        self.last_error_message: Optional[str] = None
        self.current_mode: MonitoringMode = MonitoringMode.HOST_ONLY
        self.capture_source_label: str = "IDLE"
        self.active_adapter_desc: str = (
            self.hardware_report.primary_adapter.description
            if self.hardware_report.primary_adapter else "Intel(R) Wi-Fi 6E AX211 160MHz"
        )

        # Threading and capture
        self._capture_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._live_capture: Optional[LiveWindowsHostCapture] = None

        # Telemetry and stats counters
        self.telemetry = SystemTelemetry()
        self._start_time: Optional[float] = None
        self._last_calc_time: float = time.time()
        self._last_packet_count: int = 0
        self._last_proc_count: int = 0

        # In-memory rolling history (last 60 seconds)
        self.telemetry_history: List[Dict[str, Any]] = []
        self.max_history_len = 60

        # Recent events buffer (last 50 security events)
        self.recent_events_buffer: List[Dict[str, Any]] = []
        self.max_recent_events = 50

        # SSE Subscribers
        self._subscribers: Set[queue.Queue] = set()
        self._subscribers_lock = threading.Lock()
        self._alerted_flow_keys: Set[str] = set()

        # Replay state (Pipeline A: Raw 802.11 PCAP Replay)
        self.active_replay_session_id: Optional[str] = None
        self.replay_state: str = "STOPPED"  # STOPPED, RUNNING, PAUSED, COMPLETED, ERROR
        self.replay_source_file: Optional[str] = None
        self.replay_speed_multiplier: float = 0.0
        self.replay_progress: Dict[str, Any] = {
            "session_id": None,
            "filename": None,
            "status": "STOPPED",
            "current_packet": 0,
            "total_packets": 0,
            "progress_pct": 0.0,
            "processed_count": 0,
            "dropped_count": 0,
            "anomaly_count": 0,
            "alert_count": 0,
            "throughput_pps": 0.0,
            "elapsed_sec": 0.0,
            "speed_multiplier": 0.0,
            "error_message": None
        }
        self._replay_thread: Optional[threading.Thread] = None
        self._replay_pause_event = threading.Event()
        self._replay_pause_event.set()
        self._replay_stop_event = threading.Event()
        self._replay_lock = threading.Lock()

        # Evaluation Progress (Phase 5.5 Unified Evaluation Engine)
        self.active_evaluation_id: Optional[str] = None
        self.evaluation_status: Dict[str, Any] = {
            "evaluation_id": None,
            "dataset_id": None,
            "status": "IDLE",
            "stage": "IDLE",
            "progress_pct": 0.0,
            "processed_records": 0,
            "total_records": 0,
            "elapsed_seconds": 0.0
        }

        # Telemetry background broadcast ticker
        self._ticker_thread: Optional[threading.Thread] = None
        self._ticker_stop = threading.Event()
        self._start_ticker()

    # ==========================================
    # TELEMETRY & SSE BROADCAST
    # ==========================================

    def _start_ticker(self) -> None:
        """Starts 1Hz background telemetry ticker."""
        self._ticker_stop.clear()
        self._ticker_thread = threading.Thread(target=self._telemetry_ticker_loop, daemon=True, name="TelemetryTicker")
        self._ticker_thread.start()

    def shutdown(self) -> None:
        """Stops background telemetry thread, stops active replay, and releases resources."""
        self.stop_pcap_replay()
        self._ticker_stop.set()
        if self._ticker_thread and self._ticker_thread.is_alive():
            self._ticker_thread.join(timeout=1.0)

    def _telemetry_ticker_loop(self) -> None:
        """Updates system resource utilization and broadcasts periodic telemetry via SSE."""
        while not self._ticker_stop.is_set():
            try:
                now = time.time()
                dt = max(0.001, now - self._last_calc_time)

                # Compute line rates
                d_pkts = self.telemetry.total_packets - self._last_packet_count
                d_proc = self.telemetry.total_processed - self._last_proc_count
                self.telemetry.packet_rate_pps = round(d_pkts / dt, 1)
                self.telemetry.processed_packet_rate_pps = round(d_proc / dt, 1)

                self._last_calc_time = now
                self._last_packet_count = self.telemetry.total_packets
                self._last_proc_count = self.telemetry.total_processed

                # System metrics
                self.telemetry.timestamp = now
                if self.is_monitoring and self.capture_start_time:
                    self.telemetry.capture_uptime_seconds = round(now - self.capture_start_time, 1)
                else:
                    self.telemetry.capture_uptime_seconds = 0.0

                if self.telemetry.packet_rate_pps > self.telemetry.peak_packet_rate_pps:
                    self.telemetry.peak_packet_rate_pps = self.telemetry.packet_rate_pps

                if self.telemetry.capture_uptime_seconds > 0:
                    self.telemetry.avg_packet_rate_pps = round(self.telemetry.total_packets / self.telemetry.capture_uptime_seconds, 1)

                self.telemetry.active_flows_count = len(getattr(self.coordinator.host_flow_engine, "_flows", {}))
                self.telemetry.cpu_usage_pct = round(psutil.cpu_percent(), 1)
                mem = psutil.Process().memory_info()
                self.telemetry.memory_usage_mb = round(mem.rss / (1024 * 1024), 1)

                # Determine Ingestion Activity Status: Distinguishes ACTIVE, IDLE, STALLED
                if self.is_monitoring:
                    time_since_pkt = (now - self.telemetry.last_packet_timestamp) if self.telemetry.last_packet_timestamp else None
                    if self.telemetry.total_packets == 0:
                        self.telemetry.ingestion_status = "INITIALIZING"
                    elif time_since_pkt is not None and time_since_pkt < 4.0 and self.telemetry.packet_rate_pps > 0.0:
                        self.telemetry.ingestion_status = "ACTIVE"
                    elif time_since_pkt is not None and time_since_pkt < 15.0:
                        self.telemetry.ingestion_status = "IDLE"
                    else:
                        self.telemetry.ingestion_status = "STALLED"
                else:
                    self.telemetry.ingestion_status = "STOPPED"

                # Append to rolling history
                hist_entry = {
                    "timestamp": now,
                    "packet_rate_pps": self.telemetry.packet_rate_pps,
                    "processed_packet_rate_pps": self.telemetry.processed_packet_rate_pps,
                    "active_anomalies": self.telemetry.active_anomalies_count,
                    "confirmed_alerts": self.telemetry.confirmed_alerts_count,
                    "cpu_pct": self.telemetry.cpu_usage_pct,
                    "memory_mb": self.telemetry.memory_usage_mb
                }
                self.telemetry_history.append(hist_entry)
                if len(self.telemetry_history) > self.max_history_len:
                    self.telemetry_history.pop(0)

                # Broadcast to SSE clients
                self.broadcast_event("telemetry", self.telemetry.to_dict())

                # Update session metrics in SQLite if active
                if self.is_monitoring and self.active_session_id:
                    self.db_manager.update_session(
                        self.active_session_id,
                        packet_count=self.telemetry.total_packets,
                        processed_count=self.telemetry.total_processed,
                        dropped_count=self.telemetry.total_dropped,
                        anomaly_count=self.telemetry.active_anomalies_count,
                        alert_count=self.telemetry.confirmed_alerts_count
                    )

            except Exception as e:
                logger.error(f"Error in telemetry ticker: {e}")

            time.sleep(1.0)

    def subscribe_sse(self) -> queue.Queue:
        """Registers a new SSE client queue."""
        q = queue.Queue(maxsize=100)
        with self._subscribers_lock:
            self._subscribers.add(q)
        return q

    def unsubscribe_sse(self, q: queue.Queue) -> None:
        """Unregisters an SSE client queue."""
        with self._subscribers_lock:
            self._subscribers.discard(q)

    def broadcast_event(self, event_type: str, data: Any) -> None:
        """Broadcasts a typed SSE message to all connected clients."""
        payload = f"event: {event_type}\ndata: {json.dumps(data)}\n\n"
        with self._subscribers_lock:
            dead_queues = []
            for q in self._subscribers:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead_queues.append(q)
            for dq in dead_queues:
                self._subscribers.discard(dq)

    # ==========================================
    # MONITORING CONTROL & HARDWARE INSPECTION
    # ==========================================

    def get_hardware_status(self) -> Dict[str, Any]:
        """Returns physical adapter and Npcap capabilities."""
        # Refresh capability inspection dynamically
        self.capability_detector = WindowsWiFiCapabilityDetector()
        self.hardware_report = self.capability_detector.evaluate_capabilities()
        primary = self.hardware_report.primary_adapter

        return {
            "adapter_name": primary.description if primary else "Unknown Adapter",
            "interface_alias": primary.name if primary else "Wi-Fi",
            "is_physical": primary.is_physical if primary else True,
            "os": f"{self.hardware_report.os_name} {self.hardware_report.os_release} (Build {self.hardware_report.os_build})",
            "is_admin": self.hardware_report.is_admin,
            "overall_status": self.hardware_report.overall_status.value,
            "can_monitor_wireless_live": self.hardware_report.can_monitor_wireless_live,
            "can_monitor_host_managed": self.hardware_report.can_monitor_host_managed,
            "npcap_installed": self.hardware_report.npcap.installed,
            "npcap_version": self.hardware_report.npcap.version,
            "npcap_dot11_support": self.hardware_report.npcap.dot11_support_enabled,
            "npcap_admin_only": self.hardware_report.npcap.admin_only,
            "simultaneous_dual_supported": self.coordinator.can_support_simultaneous_dual_capture()[0],
            "dual_support_explanation": self.coordinator.can_support_simultaneous_dual_capture()[1],
            "remediation_guidance": self.hardware_report.remediation_steps
        }

    def get_overview_status(self) -> Dict[str, Any]:
        """Complete status model for Dashboard Overview Page."""
        hw = self.get_hardware_status()
        try:
            from src.models.stage_5_model_manager import Stage5ModelManager
            stage5_stat = Stage5ModelManager.get_instance().get_status()
        except Exception as e:
            stage5_stat = {"status": "ERROR", "error": str(e), "is_loaded": False}

        return {
            "monitoring_status": self.monitoring_state,
            "monitoring_state": self.monitoring_state,
            "ingestion_status": self.telemetry.ingestion_status,
            "is_monitoring": self.is_monitoring,
            "active_session_id": self.active_session_id,
            "active_capture_source": self.capture_source_label,
            "current_operating_mode": self.current_mode.value,
            "hardware": hw,
            "telemetry": self.telemetry.to_dict(),
            "recent_events_count": len(self.recent_events_buffer),
            "last_error": self.last_error_message,
            "model_status": {
                "level_a_iforest": "LOADED",
                "level_a_threshold": -0.089914,
                "level_b_channel": "LOADED",
                "level_b_threshold": -0.112306,
                "host_flow_detector": "LOADED",
                "host_flow_threshold": -0.100000,
                "stage_5_models": stage5_stat
            }
        }

    def list_interfaces(self) -> List[Dict[str, Any]]:
        """Lists candidate physical network interfaces."""
        return list_available_host_interfaces()

    def switch_operating_mode(self, mode_str: str, user_confirmed_disconnect: bool = False) -> Tuple[bool, str]:
        """Switches monitoring mode with strict safety protections."""
        try:
            target_mode = MonitoringMode(mode_str)
        except ValueError:
            return False, f"Invalid operating mode: {mode_str}. Must be one of {[m.value for m in MonitoringMode]}"

        success, msg = self.coordinator.switch_mode(target_mode, user_confirmed_disconnect=user_confirmed_disconnect)
        if success:
            self.current_mode = target_mode
            self.broadcast_event("mode_changed", {"mode": target_mode.value, "message": msg})
        return success, msg

    def start_host_monitoring(self, interface_alias: Optional[str] = None) -> Tuple[bool, str]:
        """Starts live host IP monitoring using Npcap."""
        if self.monitoring_state in (MonitoringLifecycleState.STARTING.value, MonitoringLifecycleState.LIVE.value):
            return False, f"Monitoring session is already active (current state: '{self.monitoring_state}')."

        if self.monitoring_state == MonitoringLifecycleState.STOPPING.value:
            return False, "Cannot start monitoring: previous session is currently stopping."

        # Check Administrator privileges / Npcap permissions
        npcap_info = inspect_npcap()
        if npcap_info.admin_only and not check_is_admin():
            self.monitoring_state = MonitoringLifecycleState.STOPPED.value
            return False, "PERMISSION_REQUIRED: Live host capture on Windows requires elevated Administrator privileges (Npcap AdminOnly mode enabled)."

        # Validate adapter
        try:
            iface_info = select_active_host_interface(explicit_selection=interface_alias)
        except Exception as e:
            self.monitoring_state = MonitoringLifecycleState.ERROR.value
            self.last_error_message = str(e)
            return False, f"Interface selection error: {e}"

        # Validate Npcap device identifier on Windows
        pcap_device = iface_info.get("pcap_device")
        if platform.system() == "Windows":
            if not pcap_device or not pcap_device.startswith(r"\Device\NPF_"):
                self.monitoring_state = MonitoringLifecycleState.ERROR.value
                err_msg = (
                    f"Interface configuration error: Invalid or missing Npcap device identifier "
                    f"'{pcap_device}' for interface '{iface_info.get('name')}'. Cannot capture with Scapy on Windows."
                )
                self.last_error_message = err_msg
                return False, err_msg
        else:
            pcap_device = pcap_device or iface_info.get("name")

        # Initialize session
        session_id = f"sess_{int(time.time())}_{uuid.uuid4().hex[:6]}"
        self.active_session_id = session_id
        self.is_monitoring = True
        self.monitoring_state = MonitoringLifecycleState.STARTING.value
        self.capture_source_label = "LIVE_CAPTURE"
        self.telemetry.traffic_source = "LIVE_CAPTURE"
        self.active_adapter_desc = iface_info["description"]
        self.capture_start_time = time.time()
        self.last_error_message = None

        # Reset counters & engine
        self.telemetry = SystemTelemetry(timestamp=time.time())
        self.coordinator.host_flow_engine.reset()
        self._alerted_flow_keys.clear()

        # Create session in DB
        self.db_manager.create_session(
            session_id=session_id,
            mode="HOST_LIVE",
            adapter_name=iface_info["description"],
            metadata={
                "interface_name": iface_info["name"],
                "pcap_device": pcap_device,
                "ip_addresses": iface_info["valid_ips"],
                "guid": iface_info["guid"],
                "initial_state": "STARTING"
            }
        )

        # Launch background capture worker
        self._stop_event.clear()
        self._live_capture = LiveWindowsHostCapture(interface_name=pcap_device)
        self._capture_thread = threading.Thread(
            target=self._host_capture_worker,
            args=(self._live_capture,),
            daemon=True,
            name="HostCaptureWorker"
        )
        self._capture_thread.start()

        self.broadcast_event("capture_started", {
            "session_id": session_id,
            "mode": "HOST_LIVE",
            "state": MonitoringLifecycleState.STARTING.value,
            "adapter": iface_info["description"]
        })
        return True, f"Live host monitoring started on interface '{iface_info['name']}'."

    def stop_monitoring(self) -> Tuple[bool, str]:
        """Stops live capture or replay session gracefully."""
        if self.monitoring_state == MonitoringLifecycleState.STOPPED.value:
            return False, "No monitoring session is currently active (already STOPPED)."

        self.monitoring_state = MonitoringLifecycleState.STOPPING.value
        self.broadcast_event("capture_stopping", {"session_id": self.active_session_id, "state": "STOPPING"})
        self._stop_event.set()

        if self._live_capture:
            try:
                self._live_capture.close()
            except Exception:
                pass

        if self._capture_thread and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=2.5)

        self.is_monitoring = False
        self.monitoring_state = MonitoringLifecycleState.STOPPED.value

        # Update session in DB
        if self.active_session_id:
            self.db_manager.update_session(
                self.active_session_id,
                stop_time=time.time(),
                status="COMPLETED",
                packet_count=self.telemetry.total_packets,
                processed_count=self.telemetry.total_processed,
                dropped_count=self.telemetry.total_dropped,
                anomaly_count=self.telemetry.active_anomalies_count,
                alert_count=self.telemetry.confirmed_alerts_count
            )

        last_sess = self.active_session_id
        self.active_session_id = None
        self.capture_source_label = "IDLE"
        self.capture_start_time = None

        self.broadcast_event("capture_stopped", {"session_id": last_sess, "state": "STOPPED"})
        return True, "Monitoring session stopped gracefully."

    def _host_capture_worker(self, capture: LiveWindowsHostCapture) -> None:
        """Worker thread executing live capture loop."""
        try:
            capture.open()
        except PermissionError as pe:
            logger.error(f"Permission denied while opening host capture handle: {pe}")
            self.is_monitoring = False
            self.monitoring_state = MonitoringLifecycleState.ERROR.value
            self.last_error_message = f"PERMISSION_REQUIRED: {pe}"
            if self.active_session_id:
                self.db_manager.update_session(self.active_session_id, status="ERROR", metadata_json={"error": str(pe)})
            self.broadcast_event("capture_error", {"error": self.last_error_message, "state": "ERROR"})
            return
        except ValueError as ve:
            logger.error(f"Interface configuration error in host capture: {ve}")
            self.is_monitoring = False
            self.monitoring_state = MonitoringLifecycleState.ERROR.value
            self.last_error_message = f"INTERFACE_ERROR: {ve}"
            if self.active_session_id:
                self.db_manager.update_session(self.active_session_id, status="ERROR", metadata_json={"error": str(ve)})
            self.broadcast_event("capture_error", {"error": self.last_error_message, "state": "ERROR"})
            return
        except Exception as e:
            logger.error(f"Failed to open host capture handle: {e}")
            self.is_monitoring = False
            self.monitoring_state = MonitoringLifecycleState.ERROR.value
            self.last_error_message = str(e)
            if self.active_session_id:
                self.db_manager.update_session(self.active_session_id, status="ERROR", metadata_json={"error": str(e)})
            self.broadcast_event("capture_error", {"error": str(e), "state": "ERROR"})
            return

        try:
            while not self._stop_event.is_set():
                pkt = capture.read_packet()
                if pkt is not None:
                    # Transition to LIVE on first confirmed packet reception
                    if self.monitoring_state == MonitoringLifecycleState.STARTING.value:
                        self.monitoring_state = MonitoringLifecycleState.LIVE.value
                        if self.active_session_id:
                            self.db_manager.update_session(self.active_session_id, status="LIVE")
                        self.broadcast_event("capture_live", {
                            "session_id": self.active_session_id,
                            "state": MonitoringLifecycleState.LIVE.value
                        })

                    self.telemetry.total_packets += 1
                    self.telemetry.last_packet_timestamp = pkt.timestamp

                    # Track protocol distribution
                    proto = (pkt.protocol or "OTHER").upper()
                    if proto in self.telemetry.protocol_distribution:
                        self.telemetry.protocol_distribution[proto] += 1
                    else:
                        self.telemetry.protocol_distribution["OTHER"] += 1

                    self._process_single_host_packet(pkt)
                else:
                    time.sleep(0.01)
        except PermissionError as pe:
            logger.error(f"Permission denied during host capture loop: {pe}")
            self.monitoring_state = MonitoringLifecycleState.ERROR.value
            self.last_error_message = f"PERMISSION_REQUIRED: {pe}"
            self.broadcast_event("capture_error", {"error": self.last_error_message, "state": "ERROR"})
        except Exception as e:
            logger.error(f"Error in host capture loop: {e}")
            self.monitoring_state = MonitoringLifecycleState.ERROR.value
            self.last_error_message = str(e)
            self.broadcast_event("capture_error", {"error": str(e), "state": "ERROR"})
        finally:
            capture.close()
            if self.monitoring_state == MonitoringLifecycleState.STOPPING.value:
                self.monitoring_state = MonitoringLifecycleState.STOPPED.value

    def _process_single_host_packet(self, pkt: HostPacketRecord, is_replay: bool = False) -> None:
        """Feeds host packet through flow engine and anomaly detector."""
        self.telemetry.total_processed += 1

        # Extract features (19 features)
        feat = self.coordinator.host_flow_engine.process_packet(pkt)

        # Evaluate flow
        result: HostDetectionResult = self.coordinator.host_detector.evaluate_flow(feat)

        # Check anomaly
        if result.is_anomaly:
            self.telemetry.active_anomalies_count += 1
            if result.flow_key:
                self._alerted_flow_keys.add(result.flow_key)
                self.telemetry.unique_alerted_flows_count = len(self._alerted_flow_keys)

            if result.severity in ("HIGH", "CRITICAL") or result.decision == "ATTACK_ALERT":
                self.telemetry.confirmed_alerts_count += 1
                self.telemetry.final_arbitrated_alerts_count += 1
            elif result.decision == "VICTIM_DEGRADED":
                self.telemetry.suppressed_alerts_count += 1

            source = UnifiedCaptureSource.PCAP_REPLAY if is_replay else UnifiedCaptureSource.HOST_IP
            event = UnifiedSecurityEvent.from_host_result(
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
            ev_dict = event.to_dict()
            ev_dict["session_id"] = self.active_session_id

            # Save in DB and append to recent events
            self.db_manager.insert_event(ev_dict)
            self.recent_events_buffer.insert(0, ev_dict)
            if len(self.recent_events_buffer) > self.max_recent_events:
                self.recent_events_buffer.pop()

            # Broadcast alert to UI
            self.broadcast_event("security_alert", ev_dict)

    # ==========================================
    # PCAP REPLAY SERVICE (Pipeline A: Raw 802.11)
    # ==========================================

    def start_pcap_replay(self, file_path_or_id: str, speed_multiplier: float = 0.0) -> Tuple[bool, str, Optional[str]]:
        """
        Starts an offline replay session for a validated IEEE 802.11 PCAP file.
        Enforces:
          - Rejection of Ethernet PCAP (LINKTYPE_ETHERNET).
          - Reset of streaming engine state (zero cross-session contamination).
          - Deterministic timestamp and packet order preservation.
          - Asynchronous worker with pause/resume/stop controls.
        """
        with self._replay_lock:
            if self.replay_state in ("RUNNING", "PAUSED"):
                return False, f"Replay session '{self.active_replay_session_id}' is already {self.replay_state}.", None

            # Resolve actual file path
            file_path = file_path_or_id
            dataset_name = os.path.basename(file_path_or_id)
            if not os.path.isfile(file_path):
                # Try finding in database
                ds = self.db_manager.get_dataset(file_path_or_id)
                if ds and os.path.isfile(ds["stored_path"]):
                    file_path = ds["stored_path"]
                    dataset_name = ds["name"]
                else:
                    return False, f"PCAP capture file not found: {file_path_or_id}", None

            # Validate PCAP encapsulation prior to launch
            insp = self.inspect_dataset_file(file_path, os.path.basename(file_path))
            if insp.get("encapsulation_type") == "ETHERNET" or insp.get("schema_type") == "PCAP_ETHERNET":
                return False, (
                    "Ethernet PCAP and raw 802.11 PCAP are not interchangeable. "
                    "This file contains Ethernet frames (DLT 1) which cannot be replayed through the 802.11 engine."
                ), None

            if not insp.get("is_compatible_wifi_80211") and insp.get("encapsulation_type") != "IEEE_802_11":
                return False, f"Unsupported PCAP encapsulation format: {insp.get('encapsulation_type')}", None

            total_packets = insp.get("row_count", 0)
            session_id = f"replay_{int(time.time())}_{uuid.uuid4().hex[:6]}"

            # Create session in database with mode='PCAP_REPLAY'
            self.db_manager.create_session(
                session_id=session_id,
                mode="PCAP_REPLAY",
                adapter_name="PCAP_Replay_Engine",
                source_file=file_path,
                metadata={
                    "original_filename": dataset_name,
                    "total_packets": total_packets,
                    "speed_multiplier": speed_multiplier,
                    "encapsulation": insp.get("encapsulation_type"),
                    "sha256": insp.get("sha256_hash")
                }
            )

            self.active_replay_session_id = session_id
            self.capture_source_label = "PCAP_REPLAY"
            self.telemetry.traffic_source = "PCAP_REPLAY"
            self.replay_source_file = file_path
            self.replay_speed_multiplier = speed_multiplier
            self.replay_state = "RUNNING"
            self.replay_progress = {
                "session_id": session_id,
                "filename": dataset_name,
                "status": "RUNNING",
                "current_packet": 0,
                "total_packets": total_packets,
                "progress_pct": 0.0,
                "processed_count": 0,
                "dropped_count": 0,
                "anomaly_count": 0,
                "alert_count": 0,
                "throughput_pps": 0.0,
                "elapsed_sec": 0.0,
                "speed_multiplier": speed_multiplier,
                "error_message": None
            }

            self._replay_stop_event.clear()
            self._replay_pause_event.set()

            self._replay_thread = threading.Thread(
                target=self._pcap_replay_worker,
                args=(session_id, file_path, speed_multiplier),
                name=f"PCAPReplay-{session_id}",
                daemon=True
            )
            self._replay_thread.start()

            self.broadcast_event("pcap.replay.started", self.replay_progress)
            logger.info(f"Started PCAP replay session {session_id} on {file_path}")
            return True, f"Replay session '{session_id}' started successfully.", session_id

    def pause_pcap_replay(self) -> Tuple[bool, str]:
        """Pauses active PCAP replay session."""
        with self._replay_lock:
            if self.replay_state != "RUNNING":
                return False, f"Cannot pause replay in state '{self.replay_state}'."
            self._replay_pause_event.clear()
            self.replay_state = "PAUSED"
            self.replay_progress["status"] = "PAUSED"
            self.broadcast_event("pcap.replay.progress", self.replay_progress)
            logger.info(f"PCAP replay session {self.active_replay_session_id} paused.")
            return True, "Replay session paused."

    def resume_pcap_replay(self) -> Tuple[bool, str]:
        """Resumes a paused PCAP replay session."""
        with self._replay_lock:
            if self.replay_state != "PAUSED":
                return False, f"Cannot resume replay in state '{self.replay_state}'."
            self._replay_pause_event.set()
            self.replay_state = "RUNNING"
            self.replay_progress["status"] = "RUNNING"
            self.broadcast_event("pcap.replay.progress", self.replay_progress)
            logger.info(f"PCAP replay session {self.active_replay_session_id} resumed.")
            return True, "Replay session resumed."

    def stop_pcap_replay(self) -> Tuple[bool, str]:
        """Stops active PCAP replay session."""
        with self._replay_lock:
            if self.replay_state not in ("RUNNING", "PAUSED"):
                return False, f"No active replay session to stop (state is {self.replay_state})."
            self._replay_stop_event.set()
            self._replay_pause_event.set()  # Unblock thread if paused
            self.replay_state = "STOPPED"
            self.replay_progress["status"] = "STOPPED"
            self.broadcast_event("pcap.replay.stopped", self.replay_progress)
            logger.info(f"PCAP replay session {self.active_replay_session_id} stop requested.")
        if self._replay_thread and self._replay_thread.is_alive() and threading.current_thread() != self._replay_thread:
            self._replay_thread.join(timeout=2.0)
        return True, "Replay session stopped."

    def get_replay_status(self) -> Dict[str, Any]:
        """Returns current PCAP replay progress and telemetry."""
        with self._replay_lock:
            return dict(self.replay_progress)

    def get_replay_results(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves summary and events for a completed replay session."""
        sess = self.db_manager.get_session(session_id)
        if not sess:
            return None
        events = self.db_manager.search_events(session_id=session_id, limit=500)
        return {
            "session": sess,
            "events_count": len(events),
            "events": events
        }

    # ==========================================
    # EVALUATION STATUS TRACKING (Phase 5.5)
    # ==========================================

    def update_evaluation_status(self, evaluation_id: str, **kwargs) -> None:
        """Updates runtime progress of an evaluation and broadcasts SSE update."""
        self.active_evaluation_id = evaluation_id
        self.evaluation_status["evaluation_id"] = evaluation_id
        self.evaluation_status.update(kwargs)
        self.broadcast_event("evaluation.progress", dict(self.evaluation_status))

    def get_evaluation_status(self) -> Dict[str, Any]:
        """Returns the current evaluation progress status."""
        return dict(self.evaluation_status)

    def _pcap_replay_worker(self, session_id: str, pcap_path: str, speed_multiplier: float) -> None:
        """Background worker thread executing real-time streaming replay over an 802.11 PCAP."""
        from src.capture.pcap_replay import PCAPReplayCapture, UnsupportedPcapEncapsulationError
        from src.streaming.streaming_feature_engine import StreamingFeatureEngine
        from src.inference.model_runner import ModelRunner
        from src.inference.event_arbitrator import ContextualArbitrator

        logger.info(f"PCAP Replay Worker started: session={session_id}, path={pcap_path}, speed={speed_multiplier}x")
        capture = PCAPReplayCapture(pcap_path, speed_multiplier=speed_multiplier)
        try:
            capture.open()
        except UnsupportedPcapEncapsulationError as e:
            logger.error(f"Encapsulation error opening PCAP: {e}")
            self.replay_state = "ERROR"
            self.replay_progress["status"] = "ERROR"
            self.replay_progress["error_message"] = str(e)
            self.db_manager.update_session(session_id, status="ERROR", stop_time=time.time())
            self.broadcast_event("pcap.replay.failed", {"session_id": session_id, "error": str(e)})
            return
        except Exception as e:
            logger.error(f"Failed to open PCAP file: {e}")
            self.replay_state = "ERROR"
            self.replay_progress["status"] = "ERROR"
            self.replay_progress["error_message"] = str(e)
            self.db_manager.update_session(session_id, status="ERROR", stop_time=time.time())
            self.broadcast_event("pcap.replay.failed", {"session_id": session_id, "error": str(e)})
            return

        # Fresh isolated instances for each replay session (Model Invariance & State Isolation)
        feature_engine = StreamingFeatureEngine()
        feature_engine.reset()
        model_runner = ModelRunner()
        model_runner.initialize()
        arbitrator = ContextualArbitrator()

        pkt_count = 0
        proc_count = 0
        drop_count = 0
        anom_count = 0
        alert_count = 0
        t0 = time.time()
        last_broadcast_time = t0
        last_pkt_count = 0

        try:
            while not self._replay_stop_event.is_set():
                self._replay_pause_event.wait()
                if self._replay_stop_event.is_set():
                    break

                pkt = capture.read_packet()
                if pkt is None:
                    break

                pkt_count += 1
                proc_count += 1

                # Incremental feature engineering (O(1))
                feat_42, feat_7, feat_dict = feature_engine.process_packet(pkt)
                inference_out = model_runner.score_features(feat_42, feat_7, feat_dict)
                arb_event, raw_event = arbitrator.arbitrate(
                    packet_id=pkt_count,
                    pkt=pkt,
                    feat_dict=feat_dict,
                    inference_out=inference_out
                )

                is_anom = arb_event.is_level_a_anom or arb_event.is_channel_disrupted
                if is_anom:
                    anom_count += 1
                if arb_event.is_attack_alert:
                    alert_count += 1
                    self.db_manager.insert_event({
                        "event_id": f"evt_{session_id}_{pkt_count}",
                        "session_id": session_id,
                        "timestamp": arb_event.timestamp,
                        "capture_source": "PCAP_REPLAY",
                        "detector_name": "AWID3_DualDetector",
                        "anomaly_score": arb_event.score_a,
                        "decision": arb_event.arbitration_decision,
                        "severity": "CRITICAL" if arb_event.is_attack_alert else "INFO",
                        "confidence": 0.95 if arb_event.is_attack_alert else 0.5,
                        "forensic_reason": arb_event.decision_reason,
                        "transmitter": pkt.transmitter,
                        "protocol": "802.11",
                        "evidence": {
                            "channel_state": arb_event.channel_state,
                            "score_a": arb_event.score_a,
                            "score_b": arb_event.score_b,
                            "frame_len": pkt.frame_len,
                            "fc_type": pkt.fc_type,
                            "fc_subtype": pkt.fc_subtype,
                            "seq": pkt.seq
                        }
                    })

                # Update progress telemetry
                self.replay_progress["current_packet"] = pkt_count
                self.replay_progress["processed_count"] = proc_count
                self.replay_progress["dropped_count"] = drop_count
                self.replay_progress["anomaly_count"] = anom_count
                self.replay_progress["alert_count"] = alert_count

                # Aggregated progress broadcast (~1 Hz)
                now = time.time()
                if now - last_broadcast_time >= 1.0:
                    dt = max(0.001, now - last_broadcast_time)
                    pps = (pkt_count - last_pkt_count) / dt
                    last_pkt_count = pkt_count
                    last_broadcast_time = now

                    total = self.replay_progress.get("total_packets", 0)
                    pct = round((pkt_count / max(1, total) * 100.0), 1) if total > 0 else 0.0

                    self.replay_progress.update({
                        "throughput_pps": round(pps, 1),
                        "elapsed_sec": round(now - t0, 1),
                        "progress_pct": pct
                    })
                    self.broadcast_event("pcap.replay.progress", self.replay_progress)

            final_now = time.time()
            final_status = "STOPPED" if self._replay_stop_event.is_set() else "COMPLETED"
            total = self.replay_progress.get("total_packets", pkt_count)
            pct = 100.0 if final_status == "COMPLETED" else round((pkt_count / max(1, total) * 100.0), 1)

            self.replay_state = final_status
            self.replay_progress.update({
                "status": final_status,
                "current_packet": pkt_count,
                "processed_count": proc_count,
                "dropped_count": drop_count,
                "anomaly_count": anom_count,
                "alert_count": alert_count,
                "throughput_pps": round(pkt_count / max(0.1, final_now - t0), 1),
                "elapsed_sec": round(final_now - t0, 1),
                "progress_pct": pct
            })

            self.db_manager.update_session(
                session_id,
                status=final_status,
                stop_time=final_now,
                packet_count=pkt_count,
                processed_count=proc_count,
                dropped_count=drop_count,
                anomaly_count=anom_count,
                alert_count=alert_count,
                metadata_json={"completed_normally": final_status == "COMPLETED"}
            )

            event_name = "pcap.replay.completed" if final_status == "COMPLETED" else "pcap.replay.stopped"
            self.broadcast_event(event_name, self.replay_progress)
            logger.info(f"PCAP replay {final_status} for {session_id}: {proc_count} pkts in {final_now - t0:.2f}s")

        except Exception as e:
            logger.error(f"Error in replay worker loop: {e}", exc_info=True)
            self.replay_state = "ERROR"
            self.replay_progress["status"] = "ERROR"
            self.replay_progress["error_message"] = str(e)
            self.db_manager.update_session(session_id, status="ERROR", stop_time=time.time())
            self.broadcast_event("pcap.replay.failed", {"session_id": session_id, "error": str(e)})

        finally:
            capture.close()

    # ==========================================
    # DATASET LABORATORY SERVICE
    # ==========================================

    def inspect_dataset_file(self, file_path: str, original_filename: str) -> Dict[str, Any]:
        """
        Inspects an uploaded CSV or PCAP file without modifying it.
        Checks row count, schema conformity, label presence, and data quality.
        Computes SHA-256 hash, timestamps, capture duration, and link-layer type.
        """
        ext = os.path.splitext(original_filename)[1].lower()
        file_size = os.path.getsize(file_path)

        # Compute SHA-256 hash for provenance
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for block in iter(lambda: fh.read(65536), b""):
                sha256.update(block)
        sha256_hash = sha256.hexdigest()

        if ext == ".csv":
            # Inspect CSV with pandas chunk
            df_head = pd.read_csv(file_path, nrows=50)
            col_names = list(df_head.columns)

            # Check total rows
            row_count = sum(len(chunk) for chunk in pd.read_csv(file_path, chunksize=10000, usecols=[col_names[0]]))

            # Check label column
            label_col = None
            has_labels = False
            label_distribution = {}
            for candidate in ["label", "Label", "class", "Class", "attack_type"]:
                if candidate in col_names:
                    label_col = candidate
                    has_labels = True
                    break

            if has_labels:
                df_sample = pd.read_csv(file_path, usecols=[label_col], nrows=50000)
                label_distribution = {str(k): int(v) for k, v in df_sample[label_col].value_counts().items()}

            # Validate against AWID3 schemas (42 Level A, 7 Level B, 49 Combined)
            from src.streaming.streaming_feature_engine import StreamingFeatureEngine
            sfe = StreamingFeatureEngine()
            level_a_cols = sfe.level_a_columns
            level_b_cols = sfe.level_b_columns
            combined_cols = level_a_cols + level_b_cols

            missing_level_a = [c for c in level_a_cols if c not in col_names]
            missing_level_b = [c for c in level_b_cols if c not in col_names]
            missing_combined = [c for c in combined_cols if c not in col_names]

            if len(missing_combined) == 0:
                schema_type = "AWID3_49"
                compatible_pipeline = "WIFI_COMBINED_49"
                is_compatible = True
                missing_features = []
            elif len(missing_level_a) == 0:
                schema_type = "AWID3_42"
                compatible_pipeline = "WIFI_LEVEL_A_42"
                is_compatible = True
                missing_features = []
            elif len(missing_level_b) == 0:
                schema_type = "AWID3_7"
                compatible_pipeline = "WIFI_LEVEL_B_7"
                is_compatible = True
                missing_features = []
            else:
                schema_type = "CUSTOM_OR_INCOMPATIBLE"
                compatible_pipeline = "NONE"
                is_compatible = False
                missing_features = missing_level_a

            return {
                "file_type": "CSV_ENGINEERED",
                "file_size_bytes": file_size,
                "sha256_hash": sha256_hash,
                "row_count": row_count,
                "column_count": len(col_names),
                "columns": col_names,
                "has_labels": has_labels,
                "label_column": label_col,
                "label_distribution": label_distribution,
                "is_compatible": is_compatible,
                "schema_type": schema_type,
                "compatible_pipeline": compatible_pipeline,
                "missing_features": missing_features,
                "replay_eligible": False,
                "rejection_reason": None if is_compatible else "Missing required AWID3 feature columns."
            }

        elif ext in (".pcap", ".pcapng"):
            # Inspect PCAP header and encapsulation
            from scapy.all import PcapReader
            from scapy.layers.dot11 import Dot11, RadioTap
            from scapy.layers.l2 import Ether
            from scapy.layers.inet import IP

            pkt_count = 0
            has_dot11 = False
            has_ether = False
            has_ip = False
            linktype = None
            first_ts = None
            last_ts = None

            try:
                reader = PcapReader(file_path)
                linktype = getattr(reader, "linktype", None)
                for i, pkt in enumerate(reader):
                    pkt_count += 1
                    if hasattr(pkt, "time"):
                        t = float(pkt.time)
                        if first_ts is None:
                            first_ts = t
                        last_ts = t
                    if i < 20:
                        if pkt.haslayer(Dot11) or pkt.haslayer(RadioTap):
                            has_dot11 = True
                        if pkt.haslayer(Ether):
                            has_ether = True
                        if pkt.haslayer(IP):
                            has_ip = True
                reader.close()
            except Exception as e:
                logger.warning(f"Error inspecting PCAP sample: {e}")

            duration_sec = round(max(0.0, last_ts - first_ts), 2) if (first_ts and last_ts) else 0.0

            # Strict distinction: Ethernet PCAP vs Raw 802.11 PCAP
            is_dot11_pcap = has_dot11 or (linktype in (105, 119, 127, 801))
            is_ethernet_pcap = (not is_dot11_pcap) and (has_ether or has_ip or linktype == 1)

            if is_dot11_pcap:
                encapsulation_type = "IEEE_802_11"
                schema_type = "PCAP_80211"
                compatible_pipeline = "WIFI_80211"
                encapsulation_notice = (
                    "Contains raw IEEE 802.11 / Radiotap wireless frames. "
                    "Compatible with the 802.11 Wi-Fi pipeline and Level A Isolation Forest."
                )
                rejection_reason = None
            elif is_ethernet_pcap:
                encapsulation_type = "ETHERNET"
                schema_type = "PCAP_ETHERNET"
                compatible_pipeline = "HOST_IP"
                encapsulation_notice = (
                    "Ethernet PCAP and raw 802.11 PCAP are not interchangeable. "
                    "This file contains Ethernet frames (DLT 1) and cannot be evaluated with the AWID3 802.11 models. "
                    "Use the Host IP pipeline to analyze this capture."
                )
                rejection_reason = "Ethernet PCAP and raw 802.11 PCAP are not interchangeable. Replay is disabled for Ethernet frames."
            else:
                encapsulation_type = "UNSUPPORTED"
                schema_type = "PCAP_UNKNOWN"
                compatible_pipeline = "NONE"
                encapsulation_notice = "Unrecognized PCAP link-layer encapsulation."
                rejection_reason = "Unsupported link-layer encapsulation type."

            return {
                "file_type": "PCAP",
                "file_size_bytes": file_size,
                "sha256_hash": sha256_hash,
                "row_count": pkt_count,
                "column_count": 0,
                "columns": [],
                "has_labels": False,
                "label_column": None,
                "label_distribution": {},
                "linktype": linktype,
                "encapsulation_type": encapsulation_type,
                "compatible_pipeline": compatible_pipeline,
                "is_compatible": is_dot11_pcap or is_ethernet_pcap,
                "is_compatible_wifi_80211": is_dot11_pcap,
                "is_compatible_host_ip": is_ethernet_pcap,
                "replay_eligible": is_dot11_pcap,
                "rejection_reason": rejection_reason,
                "schema_type": schema_type,
                "encapsulation_notice": encapsulation_notice,
                "first_packet_time": first_ts,
                "last_packet_time": last_ts,
                "capture_duration_sec": duration_sec,
                "missing_features": []
            }
        else:
            raise ValueError(f"Unsupported file format '{ext}'. Must be .csv, .pcap, or .pcapng.")
