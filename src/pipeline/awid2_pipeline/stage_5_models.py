"""
src/pipeline/awid2_pipeline/stage_5_models.py
=============================================
Model implementation and training module for Stage 5 AWID2 50k Experiment:
1. Model A: Isolation Forest (n_estimators=200, max_samples=1024, contamination='auto', seed=42)
2. Model B: PCA Reconstruction Error (strictly training-fitted scaler and PCA)
Strictly label-independent: fit() receives feature matrix X only.
"""

import time
import os
import psutil
from typing import Dict, Any, Tuple, Optional
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.decomposition import PCA
from sklearn.preprocessing import StandardScaler
import joblib


def get_process_memory_mb() -> float:
    """Returns current process RSS memory in MB."""
    process = psutil.Process(os.getpid())
    return process.memory_info().rss / (1024 * 1024)


# =============================================================================
# MODEL A: ISOLATION FOREST
# =============================================================================

class AWID2IsolationForest:
    """
    Isolation Forest anomaly detector for AWID2 45-feature representation.
    """

    def __init__(
        self,
        n_estimators: int = 200,
        max_samples: int = 1024,
        contamination: str = "auto",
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
        self.is_fitted: bool = False
        self.train_thresholds: Dict[str, float] = {}

    def fit(self, X_train: np.ndarray) -> "AWID2IsolationForest":
        """Fit strictly on unsupervised feature matrix without labels."""
        self.model.fit(X_train)
        self.is_fitted = True

        # Compute training score distribution for reference thresholds
        train_scores = self.score_samples(X_train)
        self.train_thresholds = {
            "default_zero": 0.0,  # corresponds to decision_function == 0.0
            "train_p90": float(np.percentile(train_scores, 90.0)),
            "train_p95": float(np.percentile(train_scores, 95.0)),
            "train_p99": float(np.percentile(train_scores, 99.0)),
            "train_p99_5": float(np.percentile(train_scores, 99.5))
        }
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Anomaly score where higher indicates more anomalous.
        Formula: score = -model.decision_function(X).
        """
        if not self.is_fitted:
            raise RuntimeError("Model must be fitted before scoring.")
        return -self.model.decision_function(X)


def train_isolation_forest(
    X_train: np.ndarray,
    feature_names: list
) -> Tuple[AWID2IsolationForest, np.ndarray, Dict[str, Any]]:
    """Trains Isolation Forest on X_train, tracks duration and memory."""
    t0 = time.time()
    mem_start = get_process_memory_mb()

    model = AWID2IsolationForest(
        n_estimators=200,
        max_samples=1024,
        contamination="auto",
        random_state=42,
        n_jobs=-1
    )
    print("[*] Fitting Isolation Forest (n_estimators=200, max_samples=1024)...")
    model.fit(X_train)
    fit_duration = time.time() - t0

    t_score = time.time()
    train_scores = model.score_samples(X_train)
    score_duration = time.time() - t_score

    mem_end = get_process_memory_mb()

    telemetry = {
        "model_type": "IsolationForest",
        "n_estimators": 200,
        "max_samples": 1024,
        "contamination": "auto",
        "random_state": 42,
        "n_features": len(feature_names),
        "train_rows": len(X_train),
        "fit_duration_seconds": round(fit_duration, 3),
        "score_duration_seconds": round(score_duration, 3),
        "total_train_seconds": round(fit_duration + score_duration, 3),
        "peak_memory_mb": round(mem_end, 2),
        "train_thresholds": model.train_thresholds,
        "train_score_stats": {
            "min": round(float(np.min(train_scores)), 6),
            "mean": round(float(np.mean(train_scores)), 6),
            "median": round(float(np.median(train_scores)), 6),
            "max": round(float(np.max(train_scores)), 6),
            "std": round(float(np.std(train_scores)), 6)
        }
    }
    print(f"[+] Isolation Forest trained in {fit_duration:.2f}s (Mean score: {telemetry['train_score_stats']['mean']:.4f})")
    return model, train_scores, telemetry


# =============================================================================
# MODEL B: PCA RECONSTRUCTION ERROR
# =============================================================================

class AWID2PCAReconstructionDetector:
    """
    PCA-based Anomaly Detector.
    Calculates reconstruction error in standardized feature space.
    Higher reconstruction error = more anomalous.
    """

    def __init__(
        self,
        variance_threshold: float = 0.90,
        random_state: int = 42
    ):
        self.variance_threshold = variance_threshold
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.pca = PCA(random_state=self.random_state)
        self.n_components_selected: Optional[int] = None
        self.explained_variance_ratio_: Optional[np.ndarray] = None
        self.cumulative_variance_ratio_: Optional[np.ndarray] = None
        self.is_fitted: bool = False
        self.train_thresholds: Dict[str, float] = {}

    def fit(self, X_train: np.ndarray) -> "AWID2PCAReconstructionDetector":
        """
        Fits StandardScaler and PCA on training data strictly without labels.
        Determines component count based on variance_threshold.
        """
        # 1. Fit scaler strictly on training sample
        X_scaled = self.scaler.fit_transform(X_train)

        # 2. Fit full PCA on standardized training sample to evaluate variance curve
        self.pca.fit(X_scaled)
        self.explained_variance_ratio_ = self.pca.explained_variance_ratio_
        self.cumulative_variance_ratio_ = np.cumsum(self.explained_variance_ratio_)

        # 3. Determine components to satisfy variance_threshold
        idx_match = np.where(self.cumulative_variance_ratio_ >= self.variance_threshold)[0]
        if len(idx_match) > 0:
            self.n_components_selected = int(idx_match[0] + 1)
        else:
            self.n_components_selected = len(self.explained_variance_ratio_)

        self.is_fitted = True

        # 4. Compute training reconstruction errors for reference thresholds
        train_scores = self.score_samples(X_train)
        self.train_thresholds = {
            "train_p90": float(np.percentile(train_scores, 90.0)),
            "train_p95": float(np.percentile(train_scores, 95.0)),
            "train_p99": float(np.percentile(train_scores, 99.0)),
            "train_p99_5": float(np.percentile(train_scores, 99.5))
        }
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        """
        Calculates Mean Squared Reconstruction Error across all 45 features.
        Higher error = more anomalous.
        """
        if not self.is_fitted:
            raise RuntimeError("Model must be fitted before scoring.")

        X_scaled = self.scaler.transform(X)

        # Project onto selected components
        # Components matrix: (n_components_selected, n_features)
        components = self.pca.components_[:self.n_components_selected]
        # X_proj = (X_scaled - pca.mean_) @ components.T
        mean_centered = X_scaled - self.pca.mean_
        X_proj = np.dot(mean_centered, components.T)

        # Reconstruct back to scaled feature space
        X_rec_scaled = np.dot(X_proj, components) + self.pca.mean_

        # Mean Squared Error per sample across features
        # e_i = mean( (X_scaled - X_rec_scaled)^2 )
        reconstruction_error = np.mean((X_scaled - X_rec_scaled) ** 2, axis=1)
        return reconstruction_error


def train_pca_detector(
    X_train: np.ndarray,
    feature_names: list,
    variance_threshold: float = 0.90
) -> Tuple[AWID2PCAReconstructionDetector, np.ndarray, Dict[str, Any]]:
    """Trains PCA anomaly detector on X_train, tracks duration and memory."""
    t0 = time.time()
    mem_start = get_process_memory_mb()

    model = AWID2PCAReconstructionDetector(
        variance_threshold=variance_threshold,
        random_state=42
    )
    print(f"[*] Fitting PCA Reconstruction Detector (variance_threshold={variance_threshold})...")
    model.fit(X_train)
    fit_duration = time.time() - t0

    t_score = time.time()
    train_scores = model.score_samples(X_train)
    score_duration = time.time() - t_score

    mem_end = get_process_memory_mb()

    cum_var = model.cumulative_variance_ratio_
    var_milestones = {
        "components_for_80_pct": int(np.where(cum_var >= 0.80)[0][0] + 1) if any(cum_var >= 0.80) else len(cum_var),
        "components_for_90_pct": int(np.where(cum_var >= 0.90)[0][0] + 1) if any(cum_var >= 0.90) else len(cum_var),
        "components_for_95_pct": int(np.where(cum_var >= 0.95)[0][0] + 1) if any(cum_var >= 0.95) else len(cum_var),
        "selected_components": model.n_components_selected,
        "selected_cumulative_variance": round(float(cum_var[model.n_components_selected - 1]), 6)
    }

    telemetry = {
        "model_type": "PCAReconstructionError",
        "variance_criterion": f"cumulative_variance >= {variance_threshold}",
        "selected_components": model.n_components_selected,
        "total_features": len(feature_names),
        "variance_milestones": var_milestones,
        "explained_variance_ratio": [round(float(v), 6) for v in model.explained_variance_ratio_],
        "cumulative_variance_ratio": [round(float(v), 6) for v in cum_var],
        "fit_duration_seconds": round(fit_duration, 3),
        "score_duration_seconds": round(score_duration, 3),
        "total_train_seconds": round(fit_duration + score_duration, 3),
        "peak_memory_mb": round(mem_end, 2),
        "train_thresholds": model.train_thresholds,
        "train_score_stats": {
            "min": round(float(np.min(train_scores)), 6),
            "mean": round(float(np.mean(train_scores)), 6),
            "median": round(float(np.median(train_scores)), 6),
            "max": round(float(np.max(train_scores)), 6),
            "std": round(float(np.std(train_scores)), 6)
        }
    }
    print(f"[+] PCA Detector trained in {fit_duration:.2f}s (Selected {model.n_components_selected} components for {var_milestones['selected_cumulative_variance']*100:.2f}% variance)")
    return model, train_scores, telemetry
