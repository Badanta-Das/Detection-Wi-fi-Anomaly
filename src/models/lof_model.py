"""
Local Outlier Factor (LOF) Anomaly Detection Model
Comparison unsupervised model operating on nearest-neighbor density.
Configured with novelty=True for out-of-sample prediction and evaluation.
"""

import os
import joblib
from typing import Dict, Any, Optional
import numpy as np
import pandas as pd
from sklearn.neighbors import LocalOutlierFactor


class WiFiLocalOutlierFactor:
    """
    Local Outlier Factor (LOF) for Wi-Fi Anomaly Detection.
    Operates in novelty detection mode.
    """

    def __init__(
        self,
        n_neighbors: int = 20,
        contamination: float = 0.01,
        metric: str = "euclidean",
        n_jobs: int = -1
    ):
        self.n_neighbors = n_neighbors
        self.contamination = contamination
        self.metric = metric
        self.n_jobs = n_jobs

        self.model = LocalOutlierFactor(
            n_neighbors=self.n_neighbors,
            contamination=self.contamination,
            metric=self.metric,
            novelty=True,
            n_jobs=self.n_jobs
        )

        self.threshold: Optional[float] = None
        self.is_fitted: bool = False

    def fit(self, X_train: np.ndarray) -> "WiFiLocalOutlierFactor":
        """
        Fits LOF on normal baseline traffic.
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
        Calibrates threshold on pure normal validation traffic without test labels.
        """
        scores_val = self.score_samples(X_val)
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
            return (scores > 0.0).astype(int)
        return (scores >= thresh).astype(int)

    def save(self, filepath: str):
        """Serializes the fitted LOF model and calibrated threshold."""
        bundle = {
            "model": self.model,
            "threshold": self.threshold,
            "params": {
                "n_neighbors": self.n_neighbors,
                "contamination": self.contamination,
                "metric": self.metric
            }
        }
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        joblib.dump(bundle, filepath)

    @classmethod
    def load(cls, filepath: str) -> "WiFiLocalOutlierFactor":
        bundle = joblib.load(filepath)
        inst = cls(
            n_neighbors=bundle["params"]["n_neighbors"],
            contamination=bundle["params"]["contamination"],
            metric=bundle["params"]["metric"]
        )
        inst.model = bundle["model"]
        inst.threshold = bundle["threshold"]
        inst.is_fitted = True
        return inst
