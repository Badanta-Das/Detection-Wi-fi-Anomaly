"""
Unified Security Event Interface & Serialization Engine
Defines the consolidated schema emitted to the cybersecurity dashboard.
Enforces strict decoupling between Pipeline A (AWID3 802.11) and Pipeline B (Host IP).

Explicit Source Identifiers:
  - WIFI_80211
  - HOST_IP
  - PCAP_REPLAY
"""

import os
import json
import uuid
import logging
from enum import Enum
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field, asdict

from src.inference.event_arbitrator import AnomalyEvent
from src.models.host_anomaly_detector import HostDetectionResult

logger = logging.getLogger(__name__)


class UnifiedCaptureSource(str, Enum):
    LIVE_CAPTURE = "LIVE_CAPTURE"
    PCAP_REPLAY = "PCAP_REPLAY"
    AWID2_REPLAY = "AWID2_REPLAY"
    SIMULATION = "SIMULATION"

    # Backward compatibility mappings
    WIFI_80211 = "LIVE_CAPTURE"
    HOST_IP = "LIVE_CAPTURE"


@dataclass
class UnifiedSecurityEvent:
    """
    Consolidated, standardized security event schema for SIEM and Dashboard integration.
    Maintains clean separation of scores, models, and capture metadata.
    """
    event_id: str                          # Globally unique identifier (UUID4)
    timestamp: float                       # UNIX epoch seconds
    capture_source: str                    # "WIFI_80211", "HOST_IP", "PCAP_REPLAY"
    detector_name: str                     # "AWID3_DUAL_DETECTOR" or "HOST_FLOW_DETECTOR"
    anomaly_score: float                   # Raw or calibrated anomaly score
    decision: str                          # "NORMAL", "ATTACK_ALERT", "SUSPICIOUS_FLOW", "VICTIM_DEGRADED"
    severity: str                          # "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    confidence: float                      # 0.0 to 1.0
    forensic_reason: str                   # Plain-text explanation
    evidence: Dict[str, Any]               # Triggering metrics / features
    capture_metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_wireless_event(
        cls,
        event: AnomalyEvent,
        source: UnifiedCaptureSource = UnifiedCaptureSource.WIFI_80211
    ) -> "UnifiedSecurityEvent":
        """Converts an AWID3 wireless AnomalyEvent into a UnifiedSecurityEvent."""
        # Map arbitration decision to unified severity
        if event.arbitration_decision == "ATTACK_VECTOR":
            severity = "CRITICAL" if event.fc_subtype == 12 else "HIGH"
            decision = "ATTACK_ALERT"
        elif event.arbitration_decision == "VICTIM_DEGRADED":
            severity = "LOW"
            decision = "VICTIM_DEGRADED"
        else:
            severity = "INFO"
            decision = "NORMAL"

        return cls(
            event_id=str(uuid.uuid4()),
            timestamp=event.timestamp,
            capture_source=source.value,
            detector_name="AWID3_DUAL_DETECTOR",
            anomaly_score=round(event.score_a, 6),
            decision=decision,
            severity=severity,
            confidence=0.92 if event.is_level_a_anom else 0.99,
            forensic_reason=event.decision_reason,
            evidence={
                "level_a_score": round(event.score_a, 6),
                "level_a_threshold": round(event.threshold_a, 6),
                "level_b_score": round(event.score_b, 6),
                "channel_state": event.channel_state,
                "fc_type": event.fc_type,
                "fc_subtype": event.fc_subtype,
                "seq": event.seq,
                "transmitter": event.transmitter
            },
            capture_metadata=event.metadata
        )

    @classmethod
    def from_host_result(
        cls,
        result: HostDetectionResult,
        source: UnifiedCaptureSource = UnifiedCaptureSource.HOST_IP,
        metadata: Optional[Dict[str, Any]] = None
    ) -> "UnifiedSecurityEvent":
        """Converts a host flow HostDetectionResult into a UnifiedSecurityEvent."""
        return cls(
            event_id=str(uuid.uuid4()),
            timestamp=result.timestamp,
            capture_source=source.value,
            detector_name="HOST_FLOW_DETECTOR",
            anomaly_score=result.anomaly_score,
            decision=result.decision,
            severity=result.severity,
            confidence=result.confidence,
            forensic_reason=result.forensic_reason,
            evidence=result.evidence,
            capture_metadata=metadata or {"flow_key": result.flow_key, "threat": result.threat_category}
        )


class UnifiedEventLogger:
    """
    Buffered JSONL persistence manager for unified security events.
    Appends events cleanly to reports/phase4/logs/unified_events.jsonl.
    """

    def __init__(self, log_path: str = "reports/phase4/logs/unified_events.jsonl", buffer_size: int = 100):
        self.log_path = log_path
        self.buffer_size = buffer_size
        self._buffer: List[str] = []
        self._file = None
        self.total_logged = 0

    def open(self) -> None:
        os.makedirs(os.path.dirname(self.log_path), exist_ok=True)
        self._file = open(self.log_path, "a", encoding="utf-8")

    def log_event(self, event: UnifiedSecurityEvent) -> None:
        if self._file is None:
            return
        line = json.dumps(event.to_dict()) + "\n"
        self._buffer.append(line)
        self.total_logged += 1
        if len(self._buffer) >= self.buffer_size:
            self._file.writelines(self._buffer)
            self._file.flush()
            self._buffer.clear()

    def flush(self) -> None:
        if self._file is not None and self._buffer:
            self._file.writelines(self._buffer)
            self._file.flush()
            self._buffer.clear()

    def close(self) -> None:
        self.flush()
        if self._file is not None:
            self._file.close()
            self._file = None
