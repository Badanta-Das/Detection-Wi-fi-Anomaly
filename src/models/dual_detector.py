"""
Dual-Level Wi-Fi Anomaly Detection Architecture
Combines Packet-Level Isolation Forest (42 features) with Channel-Level Security Detector (7 features)
using contextual arbitration. Eliminates false-positive explosion on benign packets during flooding attacks.
"""

from typing import Dict, Any, List, Optional, Tuple
import numpy as np
import pandas as pd

from .iforest_model import WiFiIsolationForest
from .channel_detector import WiFiChannelAnomalyDetector, CHANNEL_7_FEATURES


class WiFiDualLevelDetector:
    """
    Dual-Level Anomaly Detection System:
    Level A: Packet-level Isolation Forest (42 features: frame, PHY, sequence, packet-count windows)
    Level B: Channel-level Security Detector (7 features: multi-second sliding time windows)
    """

    def __init__(
        self,
        packet_model: WiFiIsolationForest,
        channel_model: WiFiChannelAnomalyDetector,
        feature_cols_42: List[str]
    ):
        self.packet_model = packet_model
        self.channel_model = channel_model
        self.feature_cols_42 = feature_cols_42
        self.channel_cols_7 = CHANNEL_7_FEATURES

    def predict_dual_level(
        self,
        X_df: pd.DataFrame,
        scaled_X_42: np.ndarray,
        scaled_X_7: np.ndarray
    ) -> Dict[str, Any]:
        """
        Executes dual-level prediction with contextual arbitration.
        """
        # 1. Level A: Packet-level scoring
        pkt_scores = self.packet_model.score_samples(scaled_X_42)
        pkt_anomalous = (pkt_scores >= self.packet_model.threshold)

        # 2. Level B: Channel-level scoring
        chan_states = self.channel_model.detect_channel_state(
            scaled_X_7,
            raw_channel_df=X_df[self.channel_cols_7]
        )

        # 3. Contextual Arbitration
        is_mgmt = (X_df.get('is_mgmt', 0) == 1).values
        is_deauth = (X_df.get('is_deauth', 0) == 1).values
        is_disas = (X_df.get('is_disas', 0) == 1).values
        is_data = (X_df.get('is_data', 0) == 1).values
        is_anom_dup = (X_df.get('is_anomalous_dup', 0) == 1).values

        final_verdicts = []
        is_attack_alert = np.zeros(len(X_df), dtype=int)
        is_victim_degraded = np.zeros(len(X_df), dtype=int)

        channel_flood_active_count = 0

        for i in range(len(X_df)):
            chan_info = chan_states[i]
            chan_disrupted = chan_info["is_channel_disrupted"]
            pkt_anom = pkt_anomalous[i]

            if not chan_disrupted:
                # Normal channel state: evaluate packet-level anomaly
                if pkt_anom:
                    verdict = "SUSPICIOUS_PACKET"
                    is_attack_alert[i] = 1
                else:
                    verdict = "NORMAL"
            else:
                channel_flood_active_count += 1
                # Channel under active attack (Level B):
                # Check if this frame is an attack vector or legitimate background traffic
                is_attack_vector_frame = (
                    is_deauth[i] or 
                    is_disas[i] or 
                    is_anom_dup[i] or 
                    (pkt_anom and is_mgmt[i])
                )

                if is_attack_vector_frame:
                    verdict = f"ATTACK_VECTOR ({chan_info['channel_state']})"
                    is_attack_alert[i] = 1
                else:
                    # Legitimate background frame (Data/Control/Beacon) present during the channel disruption
                    # If packet-level detector was tripped due to collateral degradation (e.g., sequence gaps from dropped frames),
                    # Level B context arbitrates that this is degraded victim traffic, suppressing the false alarm!
                    verdict = f"VICTIM_DEGRADED ({chan_info['channel_state']})"
                    is_victim_degraded[i] = 1
                    is_attack_alert[i] = 0

        return {
            "packet_scores": pkt_scores,
            "packet_anomalous": pkt_anomalous,
            "channel_states": chan_states,
            "is_attack_alert": is_attack_alert,
            "is_victim_degraded": is_victim_degraded,
            "channel_flood_count": channel_flood_active_count
        }
