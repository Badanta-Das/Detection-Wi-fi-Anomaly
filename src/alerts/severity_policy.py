"""
Explainable Multi-Factor Severity Policy Engine
Evaluates detector context, arbitration decisions, protocol vector flags,
and macro channel states to assign validated operational triage severities.

Governed strictly by empirical evidence:
- Higher score indicates greater anomaly: Score >= Threshold indicates an anomaly.
- Level A Threshold: -0.089914
- Level B Threshold: -0.112306
- Anomaly scores alone never dictate severity.
- A single isolated deauthentication frame never triggers Critical severity.
- A Level A score alone cannot produce HIGH.
- A protocol flag alone cannot produce HIGH.
- A channel score alone cannot produce HIGH.
- Corroborated HIGH requires BOTH active channel disruption AND an independently observed framing vector AND Level A anomaly.
- Automatic LOW severity is removed; LOW is permitted exclusively through documented manual analyst downgrade.
- Uncalibrated confidence remains None (rendered as N/A).
- Heuristic or unsupported exploit attributions (KRACK, Kr00k, Rogue AP) are strictly prohibited.
"""

from enum import Enum
from typing import Dict, Any, Optional, Tuple
import logging

logger = logging.getLogger(__name__)

LEVEL_A_THRESHOLD: float = -0.089914
LEVEL_B_THRESHOLD: float = -0.112306


class AlertSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


VALID_SEVERITIES = {s.value for s in AlertSeverity}


class SeverityPolicyEngine:
    """
    Evaluates validated multi-pipeline context to assign explainable operational severity.
    """

    @classmethod
    def evaluate_severity(
        cls,
        event_dict: Dict[str, Any]
    ) -> Tuple[str, str, Optional[float]]:
        """
        Determines the explainable operational severity, justification text,
        and calibrated confidence for an eligible production ATTACK_ALERT event.

        Returns:
            (severity_str, explanation_str, confidence_val)
        """
        evidence = event_dict.get("evidence") or {}
        if isinstance(evidence, str):
            import json
            try:
                evidence = json.loads(evidence)
            except Exception:
                evidence = {}

        # 1. Extract Level A scoring
        score_a = float(event_dict.get("anomaly_score", 0.0))
        is_level_a_anom = score_a >= LEVEL_A_THRESHOLD

        # 2. Extract Level B channel state
        score_b = float(evidence.get("level_b_score", LEVEL_B_THRESHOLD - 1.0))
        channel_state = str(evidence.get("channel_state", "NORMAL")).upper()
        is_channel_disrupted = (score_b >= LEVEL_B_THRESHOLD) or (channel_state not in ("NORMAL", "QUIET", "NOMINAL"))

        # 3. Extract Protocol vector flags
        fc_subtype = evidence.get("fc_subtype")
        is_deauth = bool(
            fc_subtype == 12 or
            evidence.get("is_deauth") in (1, 1.0, True, "1")
        )
        is_disas = bool(
            fc_subtype == 10 or
            evidence.get("is_disas") in (1, 1.0, True, "1")
        )
        is_reason_7 = bool(evidence.get("is_reason_code_7") in (1, 1.0, True, "1"))
        is_anom_dup = bool(evidence.get("is_anomalous_dup") in (1, 1.0, True, "1"))
        
        # Explicitly defined framing disruption vector
        is_framing_vector = bool(is_deauth or is_disas or is_reason_7 or is_anom_dup)

        # 4. Calibrated Confidence Handling
        # Confidence derived from uncalibrated anomaly scores is methodologically invalid
        # for Isolation Forests unless empirical Platt scaling or isotonic regression
        # was applied. If uncalibrated, confidence strictly remains None (rendered as N/A).
        confidence: Optional[float] = None
        if evidence.get("is_calibrated", False) or evidence.get("calibrated_confidence") is not None:
            raw_conf = evidence.get("calibrated_confidence", event_dict.get("confidence"))
            if raw_conf is not None and isinstance(raw_conf, (int, float)):
                if 0.0 <= float(raw_conf) <= 1.0:
                    confidence = float(raw_conf)

        # 5. Severity Evaluation Hierarchy
        # -------------------------------------------------------------
        # TIER 1: CRITICAL
        # Requirement: Dual-pipeline corroboration (Level A anomaly + Level B channel disruption)
        # combined with an active deauthentication flood vector and DEAUTH_FLOOD channel state.
        # -------------------------------------------------------------
        if is_level_a_anom and is_channel_disrupted and is_deauth and channel_state in ("DEAUTH_FLOOD", "DISRUPTED"):
            return (
                AlertSeverity.CRITICAL.value,
                "CRITICAL — Active Wireless DoS: Deauthentication vector corroborated by dual-pipeline channel disruption.",
                confidence
            )

        # -------------------------------------------------------------
        # TIER 2: HIGH
        # Requirement: Corroboration between BOTH active channel disruption AND an independently
        # observed framing vector (deauth, disas, reason 7, or anomalous dup) AND Level A packet anomaly.
        # Negative conditions:
        # - A Level A score alone cannot produce HIGH.
        # - A protocol flag alone cannot produce HIGH.
        # - A channel score alone cannot produce HIGH.
        # Conservative terminology: "HIGH — Corroborated Wireless Anomaly".
        # -------------------------------------------------------------
        if is_channel_disrupted and is_framing_vector and is_level_a_anom:
            return (
                AlertSeverity.HIGH.value,
                "HIGH — Corroborated Wireless Anomaly: Disruption vector confirmed during active channel anomaly state.",
                confidence
            )

        # -------------------------------------------------------------
        # TIER 3: MEDIUM (Standard defined uncorroborated framing anomaly tier)
        # Requirement: Defined tier for uncorroborated Level A anomalies in nominal channel conditions.
        # Automatic LOW is removed; LOW is reserved exclusively for documented manual analyst downgrade.
        # -------------------------------------------------------------
        return (
            AlertSeverity.MEDIUM.value,
            "MEDIUM — Uncorroborated Framing Anomaly: Statistical framing anomaly detected during normal channel conditions.",
            confidence
        )

    @classmethod
    def validate_override(cls, new_severity: str, reason: str) -> None:
        """
        Validates analyst manual severity override parameters.
        Raises ValueError if severity is invalid or reason is empty.
        """
        if not new_severity or new_severity.upper().strip() not in VALID_SEVERITIES:
            raise ValueError(f"Invalid severity '{new_severity}'. Allowed values: {sorted(list(VALID_SEVERITIES))}")

        if not reason or not reason.strip():
            raise ValueError("A non-empty reason is mandatory for manual severity overrides.")
