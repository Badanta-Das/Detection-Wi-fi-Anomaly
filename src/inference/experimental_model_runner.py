"""
Isolated Experimental Model Runner for EXP-04 Candidate
======================================================
Manages loading, cryptographic integrity verification, feature scaling,
and inference execution for the candidate EXP-04 (36-Feature Ablated Isolation Forest).

Key Architectural Invariants:
- Fully isolated from the production ModelRunner.
- Does not modify or overwrite production models or thresholds.
- Requires explicit 36-feature schema validation prior to transformation.
- Evaluates scores and classifications independently.

Phase: 5.8.4
Detector Version: 1.0-EXP04-Ablated-36feat
Schema Version: 1.0-EXP04-36FEAT
Candidate Threshold: -0.077281
"""

import os
import time
import hashlib
import logging
from typing import Dict, Any, Tuple, Optional, Union
import numpy as np
import pandas as pd
import joblib

from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import RobustScaler

from src.features.exp04_schema import (
    EXP04_36_FEATURES,
    EXPECTED_FEATURE_COUNT,
    EXP04SchemaValidator,
    EXP04SchemaError
)

logger = logging.getLogger(__name__)


# Cryptographic reference hashes established in Phase 5.8 Part 2 & 3
EXPECTED_EXP04_MODEL_HASH = "55a63fa88a9c7b66e4316d8dfc4b1d4a1153d222d735a8e416e473f6a556a656"
EXPECTED_EXP04_SCALER_HASH = "2cb612caccd68a34c02013214dd8529cc50cc503a1cecfcd0f04f8227024bcad"
CANDIDATE_THRESHOLD: float = -0.077281


def compute_file_sha256(filepath: str) -> str:
    """Computes SHA-256 hash of a file on disk."""
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class ArtifactIntegrityError(RuntimeError):
    """Raised when experimental candidate artifacts fail cryptographic verification."""
    pass


class EXP04ModelRunner:
    """
    Isolated inference engine for the EXP-04 (36-feature) experimental detector.
    Protects production by running in dedicated sandbox / shadow execution.
    """

    def __init__(
        self,
        model_path: str = "experiments/phase5_8/iforest_exp04_ablated_36feat.joblib",
        preprocessor_path: str = "experiments/phase5_8/preprocessor_exp04_ablated_36feat.joblib",
        threshold: float = CANDIDATE_THRESHOLD,
        enforce_hash_check: bool = True
    ):
        self.model_path = os.path.abspath(model_path)
        self.preprocessor_path = os.path.abspath(preprocessor_path)
        self.threshold = float(threshold)
        self.enforce_hash_check = enforce_hash_check

        self.model: Optional[IsolationForest] = None
        self.scaler: Optional[RobustScaler] = None
        self.model_hash: Optional[str] = None
        self.scaler_hash: Optional[str] = None

        self.is_initialized = False
        self.detector_version = "1.0-EXP04-Ablated-36feat"
        self.schema_version = "1.0-EXP04-36FEAT"
        self.is_experimental = True

    def initialize(self) -> None:
        """
        Validates artifact presence, cryptographic hashes, hyperparameter consistency,
        and loads serialized objects into memory.
        """
        if not os.path.isfile(self.model_path):
            raise FileNotFoundError(f"EXP-04 candidate model not found at: {self.model_path}")
        if not os.path.isfile(self.preprocessor_path):
            raise FileNotFoundError(f"EXP-04 candidate preprocessor not found at: {self.preprocessor_path}")

        # 1. Cryptographic Hash Verification
        self.model_hash = compute_file_sha256(self.model_path)
        self.scaler_hash = compute_file_sha256(self.preprocessor_path)

        if self.enforce_hash_check:
            if self.model_hash != EXPECTED_EXP04_MODEL_HASH:
                raise ArtifactIntegrityError(
                    f"EXP-04 Model SHA-256 mismatch! Expected {EXPECTED_EXP04_MODEL_HASH}, got {self.model_hash}. "
                    f"Candidate model may have been modified or corrupted."
                )
            if self.scaler_hash != EXPECTED_EXP04_SCALER_HASH:
                raise ArtifactIntegrityError(
                    f"EXP-04 Scaler SHA-256 mismatch! Expected {EXPECTED_EXP04_SCALER_HASH}, got {self.scaler_hash}. "
                    f"Candidate preprocessor may have been modified or corrupted."
                )

        # 2. Deserialization
        logger.info(f"Loading EXP-04 candidate model from {self.model_path}...")
        self.model = joblib.load(self.model_path)

        logger.info(f"Loading EXP-04 candidate scaler from {self.preprocessor_path}...")
        self.scaler = joblib.load(self.preprocessor_path)

        # 3. Model Architecture Verification
        if not isinstance(self.model, IsolationForest):
            raise TypeError(f"Expected IsolationForest, got {type(self.model)}")
        if self.model.n_estimators != 150:
            raise ValueError(f"EXP-04 requires 150 estimators, found {self.model.n_estimators}")
        if self.model.max_samples != 256:
            raise ValueError(f"EXP-04 requires max_samples=256, found {self.model.max_samples}")

        # 4. Scaler Schema Verification
        n_feat = getattr(self.scaler, "n_features_in_", None)
        if n_feat != EXPECTED_FEATURE_COUNT:
            raise ValueError(f"EXP-04 scaler expects {EXPECTED_FEATURE_COUNT} features, got {n_feat}")

        if hasattr(self.scaler, "feature_names_in_"):
            actual_features = list(self.scaler.feature_names_in_)
            if actual_features != EXP04_36_FEATURES:
                raise ValueError("EXP-04 scaler feature names do not match EXP04_36_FEATURES schema ordering.")

        # Store precomputed center and scale arrays for zero-copy vectorized scaling
        self.center = np.asarray(self.scaler.center_, dtype=np.float64)
        self.scale = np.asarray(self.scaler.scale_, dtype=np.float64)

        self.is_initialized = True
        logger.info(
            f"[✓] EXP04ModelRunner initialized successfully. "
            f"Candidate Threshold: {self.threshold:.6f}, Hash: {self.model_hash[:16]}..."
        )

    def score_sample(
        self,
        feat_36_input: Union[np.ndarray, Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Scores a single packet through the EXP-04 detector.

        Args:
            feat_36_input: 1D array of length 36 or feature dictionary.

        Returns:
            Dictionary with:
            - score: float raw anomaly score (-decision_function)
            - is_anomaly: bool classification
            - threshold: candidate threshold (-0.077281)
            - detector_version: version string
            - model_hash: SHA-256 hash
            - latency_us: single-sample scoring latency in microseconds
        """
        if not self.is_initialized:
            raise RuntimeError("EXP04ModelRunner is not initialized. Call initialize() first.")

        t0 = time.perf_counter()

        # 1. Feature Extraction and Validation
        if isinstance(feat_36_input, dict):
            raw_vec = EXP04SchemaValidator.extract_from_streaming_dict(feat_36_input)
            arr = raw_vec.reshape(1, -1)
        elif isinstance(feat_36_input, np.ndarray):
            arr = EXP04SchemaValidator.validate_36_features(feat_36_input)
            if arr.ndim == 1:
                arr = arr.reshape(1, -1)
        else:
            raise TypeError(f"Unsupported input type for scoring: {type(feat_36_input)}")

        # 2. Scaling (Direct numpy vector operation avoids DataFrame overhead, 360x faster)
        scaled_X = (arr - self.center) / self.scale

        # 3. Inference
        raw_score = float(-self.model.decision_function(scaled_X)[0])
        is_anom = bool(raw_score >= self.threshold)
        latency_us = (time.perf_counter() - t0) * 1e6

        return {
            "score": raw_score,
            "is_anomaly": is_anom,
            "threshold": self.threshold,
            "detector_version": self.detector_version,
            "schema_version": self.schema_version,
            "model_hash": self.model_hash,
            "latency_us": round(latency_us, 2)
        }

    def score_batch(
        self,
        X_36: Union[pd.DataFrame, np.ndarray],
        allow_nan: bool = False
    ) -> Tuple[np.ndarray, np.ndarray, Dict[str, Any]]:
        """
        Scores a batch of packets through the EXP-04 candidate detector.

        Args:
            X_36: DataFrame or 2D array conforming to the 36-feature schema.
            allow_nan: If False, enforces non-NaN validation.

        Returns:
            Tuple of:
            - scores: 1D np.ndarray of anomaly scores
            - predictions: 1D np.ndarray of binary flags (1=anomaly, 0=normal)
            - metadata: execution telemetry dictionary
        """
        if not self.is_initialized:
            raise RuntimeError("EXP04ModelRunner is not initialized. Call initialize() first.")

        t0 = time.time()
        arr = EXP04SchemaValidator.validate_36_features(X_36, allow_nan=allow_nan)

        t_trans0 = time.time()
        # Direct numpy array scaling avoids DataFrame re-instantiation
        scaled_X = (arr - self.center) / self.scale
        trans_sec = time.time() - t_trans0

        t_score0 = time.time()
        scores = -self.model.decision_function(scaled_X)
        score_sec = time.time() - t_score0

        predictions = (scores >= self.threshold).astype(int)
        total_sec = time.time() - t0
        n_samples = len(arr)

        meta = {
            "sample_count": n_samples,
            "total_time_seconds": round(total_sec, 4),
            "transform_time_seconds": round(trans_sec, 4),
            "scoring_time_seconds": round(score_sec, 4),
            "throughput_pps": round(n_samples / max(1e-6, total_sec), 1),
            "latency_per_sample_us": round((total_sec / max(1, n_samples)) * 1e6, 2),
            "threshold": self.threshold,
            "detector_version": self.detector_version,
            "model_hash": self.model_hash,
            "anomaly_count": int(np.sum(predictions)),
            "anomaly_rate": round(float(np.mean(predictions)), 4)
        }

        return scores, predictions, meta
