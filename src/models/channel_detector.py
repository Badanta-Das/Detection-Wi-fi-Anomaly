"""
Wi-Fi Channel-Level Anomaly Detector
Monitors IEEE 802.11 spectrum operational health and sustained flooding conditions
using multi-scale temporal management traffic features.
Evaluates macro channel status rather than single-packet classification.
"""

import os
import joblib
from typing import Dict, Any, List, Optional, Tuple
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

CHANNEL_7_FEATURES = [
    'time_1s_mgmt_cnt', 'time_1s_deauth_cnt', 'time_1s_disas_cnt',
    'time_5s_mgmt_cnt', 'time_5s_deauth_cnt', 'time_5s_mgmt_ratio',
    'time_10s_deauth_cnt'
]


class WiFiChannelAnomalyDetector:
    """
    Unsupervised Channel-Level Security Detector.
    Identifies active deauthentication floods, disassociation attacks,
    management frame bursts, and physical channel disruption.
    """

    def __init__(
        self,
        n_estimators: int = 100,
        contamination: float = 0.01,
        random_state: int = 42
    ):
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.feature_names = CHANNEL_7_FEATURES

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=256,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=-1
        )
        self.threshold: Optional[float] = None
        self.is_fitted: bool = False

    def fit(self, X_channel_train: np.ndarray) -> "WiFiChannelAnomalyDetector":
        """
        Fits channel model on normal baseline traffic (peaceful spectrum).
        """
        self.model.fit(X_channel_train)
        self.is_fitted = True
        return self

    def score_channel(self, X_channel: np.ndarray) -> np.ndarray:
        """
        Returns channel anomaly score where higher values represent more severe channel disruption.
        Score = -decision_function(X).
        """
        if not self.is_fitted:
            raise RuntimeError("Channel detector must be fitted before scoring!")
        return -self.model.decision_function(X_channel)

    def calibrate_threshold(self, X_channel_val: np.ndarray, target_fpr: float = 0.01) -> float:
        """
        Calibrates channel alert threshold on pure-normal validation traffic.
        """
        scores = self.score_channel(X_channel_val)
        pct = (1.0 - target_fpr) * 100.0
        self.threshold = float(np.percentile(scores, pct))
        return self.threshold

    def detect_channel_state(
        self,
        X_channel: np.ndarray,
        raw_channel_df: Optional[pd.DataFrame] = None,
        threshold: Optional[float] = None
    ) -> List[Dict[str, Any]]:
        """
        Detects channel state for a sequence of packets / time intervals.
        Returns state: 'NORMAL', 'DEAUTH_FLOOD', 'DISAS_FLOOD', 'MANAGEMENT_BURST', or 'SUSPICIOUS_FLOOD'.
        """
        scores = self.score_channel(X_channel)
        thresh = threshold if threshold is not None else self.threshold
        if thresh is None:
            thresh = 0.0

        is_disrupted = (scores >= thresh)
        results = []

        if raw_channel_df is not None:
            deauth_1s = raw_channel_df.get('time_1s_deauth_cnt', np.zeros(len(scores))).values
            disas_1s = raw_channel_df.get('time_1s_disas_cnt', np.zeros(len(scores))).values
            mgmt_1s = raw_channel_df.get('time_1s_mgmt_cnt', np.zeros(len(scores))).values
            deauth_10s = raw_channel_df.get('time_10s_deauth_cnt', np.zeros(len(scores))).values
        else:
            deauth_1s = np.zeros(len(scores))
            disas_1s = np.zeros(len(scores))
            mgmt_1s = np.zeros(len(scores))
            deauth_10s = np.zeros(len(scores))

        for i in range(len(scores)):
            score_i = float(scores[i])
            disrupted_i = bool(is_disrupted[i])

            if not disrupted_i:
                state = "NORMAL"
                primary_evidence = "Channel operating within benign baseline parameters"
            else:
                # Characterize based on physical telemetry evidence (WITHOUT assuming attack names)
                if deauth_10s[i] > 50.0 or deauth_1s[i] > 10.0:
                    state = "DEAUTH_FLOOD"
                    primary_evidence = f"Severe deauthentication burst ({deauth_1s[i]:.0f} deauth/s, {deauth_10s[i]:.0f} deauth/10s)"
                elif disas_1s[i] > 10.0:
                    state = "DISAS_FLOOD"
                    primary_evidence = f"Severe disassociation burst ({disas_1s[i]:.0f} disas/s)"
                elif mgmt_1s[i] > 100.0:
                    state = "MANAGEMENT_BURST"
                    primary_evidence = f"Extreme management frame rate ({mgmt_1s[i]:.0f} mgmt/s)"
                else:
                    state = "SUSPICIOUS_CHANNEL_DISRUPTION"
                    primary_evidence = f"Elevated multi-second window anomaly score ({score_i:.4f})"

            results.append({
                "channel_score": round(score_i, 4),
                "is_channel_disrupted": disrupted_i,
                "channel_state": state,
                "evidence": primary_evidence
            })

        return results

    def save(self, filepath: str):
        bundle = {
            "model": self.model,
            "threshold": self.threshold,
            "feature_names": self.feature_names
        }
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump(bundle, filepath)

    @classmethod
    def load(cls, filepath: str) -> "WiFiChannelAnomalyDetector":
        bundle = joblib.load(filepath)
        inst = cls()
        inst.model = bundle["model"]
        inst.threshold = bundle["threshold"]
        inst.feature_names = bundle["feature_names"]
        inst.is_fitted = True
        return inst
