"""
Isolation Forest Anomaly Detection Model
Primary unsupervised model trained on normal Wi-Fi baseline traffic.
Calibrates decision threshold on validation set without target labels.
"""

import os
import joblib
from typing import Dict, Any, Optional
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest


class WiFiIsolationForest:
    """
    Isolation Forest for Wi-Fi Anomaly Detection.
    """

    def __init__(
        self,
        n_estimators: int = 150,
        max_samples: int = 256,
        contamination: float = 0.01,
        random_state: int = 42,
        n_jobs: int = -1
    ):
        self.n_estimators = n_estimators
        self.max_samples = max_samples
        self.contamination = contamination
        self.random_state = random_state
        self.n_jobs = n_jobs

        self.model = IsolationForest(
            n_estimators=self.n_estimators,
            max_samples=self.max_samples,
            contamination=self.contamination,
            random_state=self.random_state,
            n_jobs=self.n_jobs
        )

        self.threshold: Optional[float] = None
        self.is_fitted: bool = False

    def fit(self, X_train: np.ndarray) -> "WiFiIsolationForest":
        """
        Fits the forest strictly on normal training traffic.
        """
        self.model.fit(X_train)
        self.is_fitted = True
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Returns anomaly score where higher values indicate higher suspicion.
        sklearn decision_function: positive for inliers, negative for outliers.
        Score = -decision_function(X).
        """
        if not self.is_fitted:
            raise RuntimeError("Model must be fitted before scoring!")
        return -self.model.decision_function(X)

    def calibrate_threshold_on_validation(
        self,
        X_val: np.ndarray,
        target_false_positive_rate: float = 0.01
    ) -> float:
        """
        Calibrates decision threshold strictly on pure normal validation traffic.
        Selects threshold corresponding to (1 - target_fpr) percentile of validation scores.
        No test labels are used.
        """
        scores_val = self.score_samples(X_val)
        # E.g. for target_fpr = 0.01, threshold is at the 99th percentile of normal scores
        pct = (1.0 - target_false_positive_rate) * 100.0
        self.threshold = float(np.percentile(scores_val, pct))
        return self.threshold

    def predict(self, X: np.ndarray, threshold: Optional[float] = None) -> np.ndarray:
        """
        Predicts binary anomaly: 1 for anomaly, 0 for normal.
        """
        scores = self.score_samples(X)
        thresh = threshold if threshold is not None else self.threshold
        if thresh is None:
            # Fallback to default decision_function sign
            return (scores > 0.0).astype(int)
        return (scores >= thresh).astype(int)

    def save(self, filepath: str):
        """Serializes the fitted model and calibrated threshold."""
        bundle = {
            "model": self.model,
            "threshold": self.threshold,
            "params": {
                "n_estimators": self.n_estimators,
                "max_samples": self.max_samples,
                "contamination": self.contamination,
                "random_state": self.random_state
            }
        }
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump(bundle, filepath)

    @classmethod
    def load(cls, filepath: str) -> "WiFiIsolationForest":
        bundle = joblib.load(filepath)
        inst = cls(
            n_estimators=bundle["params"]["n_estimators"],
            max_samples=bundle["params"]["max_samples"],
            contamination=bundle["params"]["contamination"],
            random_state=bundle["params"]["random_state"]
        )
        inst.model = bundle["model"]
        inst.threshold = bundle["threshold"]
        inst.is_fitted = True
        return inst
