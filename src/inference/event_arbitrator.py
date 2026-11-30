"""
Contextual Event Arbitration Engine
Combines Level A packet-level scores and Level B channel states into verified security decisions.
Maintains two strictly decoupled event streams: the Raw Anomaly Stream and the Arbitrated Event Stream.
"""

from typing import Dict, Any, Optional, Tuple
from dataclasses import dataclass, field
import time

from src.capture.packet_capture import PacketRecord


@dataclass
class AnomalyEvent:
    """Standardized security event emitted by the dual-level pipeline."""
    timestamp: float
    packet_id: int
    transmitter: Optional[str]
    seq: Optional[float]
    frame_len: int
    fc_type: int
    fc_subtype: int

    # Level A
    score_a: float
    is_level_a_anom: bool
    threshold_a: float

    # Level B
    score_b: float
    is_channel_disrupted: bool
    channel_state: str
    threshold_b: float

    # Contextual Arbitration
    arbitration_decision: str              # NORMAL, ATTACK_VECTOR, VICTIM_DEGRADED, UNCERTAIN
    is_attack_alert: bool                  # True if alert is emitted for SOC / SIEM
    decision_reason: str                   # Forensic reasoning explaining the verdict
    arbitration_action: str                # CONFIRMED_ALERT, SUPPRESSED_FALSE_ALARM, SUPPRESSED_TP, PASS, DOWNGRADE

    metadata: Dict[str, Any] = field(default_factory=dict)


class ContextualArbitrator:
    """
    Arbitrates individual packet scores against macro wireless medium context.
    Preserves raw Level A outcomes while generating contextual decisions.
    """

    def __init__(self):
        self.total_arbitrated = 0
        self.raw_anomalies_count = 0
        self.arbitrated_alerts_count = 0
        self.suppressed_alarms_count = 0
        self.victim_degraded_count = 0

    def arbitrate(
        self,
        packet_id: int,
        pkt: PacketRecord,
        feat_dict: Dict[str, float],
        inference_out: Dict[str, Any]
    ) -> Tuple[AnomalyEvent, Optional[AnomalyEvent]]:
        """
        Executes contextual arbitration.
        Returns:
            - arbitrated_event: the contextual decision
            - raw_anomaly_event: populated if Level A flagged an anomaly (Raw Anomaly Stream), else None
        """
        self.total_arbitrated += 1

        t_curr = pkt.timestamp
        tx = pkt.transmitter
        seq = pkt.seq

        score_a = inference_out["score_a"]
        is_level_a_anom = inference_out["is_level_a_anom"]
        thresh_a = inference_out["threshold_a"]

        score_b = inference_out["score_b"]
        is_chan_disrupted = inference_out["is_channel_disrupted"]
        chan_state = inference_out["channel_state"]
        thresh_b = inference_out["threshold_b"]

        if is_level_a_anom:
            self.raw_anomalies_count += 1

        # Protocol flags from feature dict
        is_mgmt = bool(feat_dict.get("is_mgmt", 0.0) == 1.0)
        is_deauth = bool(feat_dict.get("is_deauth", 0.0) == 1.0)
        is_disas = bool(feat_dict.get("is_disas", 0.0) == 1.0)
        is_data = bool(feat_dict.get("is_data", 0.0) == 1.0)
        is_anom_dup = bool(feat_dict.get("is_anomalous_dup", 0.0) == 1.0)
        has_disconnect = bool(feat_dict.get("has_disconnect_reason", 0.0) == 1.0)
        is_reason_7 = bool(feat_dict.get("is_reason_code_7", 0.0) == 1.0)

        # Contextual Decision Logic
        if not is_chan_disrupted:
            # Normal channel condition: Level A standalone governs
            if is_level_a_anom:
                arbitration_decision = "ATTACK_VECTOR"
                is_attack_alert = True
                arbitration_action = "CONFIRMED_ALERT"
                decision_reason = f"Isolated packet anomaly detected (Score={score_a:.4f} >= {thresh_a:.4f}) in quiet channel."
                self.arbitrated_alerts_count += 1
            else:
                arbitration_decision = "NORMAL"
                is_attack_alert = False
                arbitration_action = "PASS"
                decision_reason = "Nominal packet-level features and quiet channel state."
        else:
            # Disrupted channel condition (Level B active)
            # Evaluate if this packet is an attack vector or background collateral traffic
            is_vector = (
                is_deauth or
                is_disas or
                is_anom_dup or
                has_disconnect or
                (is_level_a_anom and is_mgmt)
            )

            if is_vector:
                arbitration_decision = "ATTACK_VECTOR"
                is_attack_alert = True
                arbitration_action = "CONFIRMED_ALERT"
                detail = []
                if is_deauth: detail.append("Deauth subtype")
                if is_disas: detail.append("Disas subtype")
                if is_reason_7: detail.append("Reason Code 7")
                if is_anom_dup: detail.append("Anomalous sequence duplication")
                if is_mgmt and is_level_a_anom: detail.append("Anomalous management frame")
                decision_reason = f"Attack vector confirmed during {chan_state}: {', '.join(detail)}."
                self.arbitrated_alerts_count += 1
            else:
                # Non-vector frame arriving during active channel disruption
                # Classify as VICTIM_DEGRADED
                arbitration_decision = "VICTIM_DEGRADED"
                is_attack_alert = False
                self.victim_degraded_count += 1

                if is_level_a_anom:
                    # Packet tripped Level A, but suppressed from attack alert due to channel flood context
                    self.suppressed_alarms_count += 1
                    arbitration_action = "SUPPRESSED_COLLATERAL"
                    decision_reason = (
                        f"Packet tripped Level A threshold (Score={score_a:.4f}), but contextual arbitration "
                        f"classified frame as degraded victim traffic collateral to active {chan_state}."
                    )
                else:
                    arbitration_action = "CONFIRMED_VICTIM"
                    decision_reason = f"Background frame present during active {chan_state}; nominal packet metrics."

        arbitrated_event = AnomalyEvent(
            timestamp=t_curr,
            packet_id=packet_id,
            transmitter=tx,
            seq=seq,
            frame_len=pkt.frame_len,
            fc_type=pkt.fc_type,
            fc_subtype=pkt.fc_subtype,
            score_a=score_a,
            is_level_a_anom=is_level_a_anom,
            threshold_a=thresh_a,
            score_b=score_b,
            is_channel_disrupted=is_chan_disrupted,
            channel_state=chan_state,
            threshold_b=thresh_b,
            arbitration_decision=arbitration_decision,
            is_attack_alert=is_attack_alert,
            decision_reason=decision_reason,
            arbitration_action=arbitration_action,
            metadata={"raw_summary": pkt.raw_summary}
        )

        # Raw Anomaly Stream Event: preserves the pure Level A event when anomalous
        raw_anomaly_event = None
        if is_level_a_anom:
            raw_anomaly_event = AnomalyEvent(
                timestamp=t_curr,
                packet_id=packet_id,
                transmitter=tx,
                seq=seq,
                frame_len=pkt.frame_len,
                fc_type=pkt.fc_type,
                fc_subtype=pkt.fc_subtype,
                score_a=score_a,
                is_level_a_anom=True,
                threshold_a=thresh_a,
                score_b=score_b,
                is_channel_disrupted=is_chan_disrupted,
                channel_state=chan_state,
                threshold_b=thresh_b,
                arbitration_decision="RAW_LEVEL_A_ALERT",
                is_attack_alert=True,
                decision_reason=f"Raw packet anomaly score {score_a:.6f} >= {thresh_a:.6f}",
                arbitration_action="UNFILTERED_RAW",
                metadata={"raw_summary": pkt.raw_summary}
            )

        return arbitrated_event, raw_anomaly_event
