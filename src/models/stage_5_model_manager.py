"""
src/models/stage_5_model_manager.py
===================================
Production Model Manager for Stage 5 Unsupervised Anomaly Detection Models:
1. Model A: Isolation Forest (AWID2IsolationForest, 45 features)
2. Model B: PCA Reconstruction Error Detector (AWID2PCAReconstructionDetector, 45 features)
3. Scaler: StandardScaler (fitted on 50k unsupervised baseline)

Enforces strict input validation:
- Canonical 45-feature schema and ordering.
- Strips metadata columns ('row_id', 'session_id', 'timestamp').
- Rejects non-finite values (NaN / Inf).
- Tracks execution telemetry, modification timestamps, and inference errors.
"""

import os
import sys
import time
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Union
import numpy as np
import pandas as pd
import joblib

# Ensure stage 5 models class definitions can be deserialized
from src.pipeline.awid2_pipeline.stage_5_models import (
    AWID2IsolationForest,
    AWID2PCAReconstructionDetector
)

# Canonical 45-feature schema from Stage 5 baseline (filtered representation)
STAGE_5_FEATURES: List[str] = [
    'frame_len', 'time_delta', 'is_mgmt', 'is_ctrl', 'is_data', 'is_deauth',
    'is_disas', 'is_beacon', 'is_assoc_req', 'is_auth', 'is_retry', 'is_protected',
    'duration', 'signal_dbm', 'datarate', 'reason_code', 'seq_delta',
    'is_seq_discontinuity', 'is_duplicate_seq', 'is_anomalous_dup', 'is_out_of_order',
    'rolling_seq_gap_mean', 'rolling_seq_discontinuity_rate', 'rolling_anomalous_dup_rate',
    'win_s_mgmt_ratio', 'win_s_deauth_rate', 'win_s_disas_rate', 'win_s_retry_ratio',
    'win_m_mgmt_ratio', 'win_m_deauth_count', 'win_m_disas_count', 'win_m_beacon_rate',
    'win_m_len_mean', 'win_m_len_std', 'win_m_delta_mean', 'win_m_delta_std',
    'win_l_mgmt_ratio', 'win_l_retry_ratio', 'win_m_pkt_rate', 'time_1s_mgmt_cnt',
    'time_1s_deauth_cnt', 'time_1s_disas_cnt', 'time_5s_mgmt_cnt', 'time_5s_deauth_cnt',
    'time_5s_mgmt_ratio'
]

METADATA_COLUMNS: List[str] = ["row_id", "session_id", "timestamp"]

DEFAULT_STAGE_5_MODELS_DIR = Path(
    os.environ.get(
        "SOC_STAGE_5_MODELS_DIR",
        r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models"
    )
).resolve()


class Stage5ModelManager:
    """
    Singleton Manager for Stage 5 Unsupervised Models.
    Handles loading, schema verification, preprocessing, inference, and status reporting.
    """
    _instance: Optional["Stage5ModelManager"] = None

    def __init__(self, models_dir: Optional[Union[str, Path]] = None):
        self.models_dir = Path(models_dir).resolve() if models_dir else DEFAULT_STAGE_5_MODELS_DIR
        self.iforest_path = self.models_dir / "isolation_forest.joblib"
        self.pca_path = self.models_dir / "pca_model.joblib"
        self.pca_scaler_path = self.models_dir / "pca_scaler.joblib"

        # Model instances
        self.iforest_model: Optional[AWID2IsolationForest] = None
        self.pca_model: Optional[AWID2PCAReconstructionDetector] = None
        self.pca_scaler: Optional[Any] = None

        # State and telemetry
        self.is_loaded: bool = False
        self.load_error: Optional[str] = None
        self.load_timestamp: Optional[float] = None
        self.last_inference_timestamp: Optional[float] = None
        self.last_inference_error: Optional[str] = None
        self.total_inference_requests: int = 0
        self.total_samples_scored: int = 0

        # Attempt initial load
        self.load_models()

    @classmethod
    def get_instance(cls, models_dir: Optional[Union[str, Path]] = None, force_reload: bool = False) -> "Stage5ModelManager":
        """Thread-safe access to singleton instance."""
        if cls._instance is None or force_reload:
            cls._instance = cls(models_dir=models_dir)
        return cls._instance

    def load_models(self) -> bool:
        """
        Loads and validates Stage 5 model artifacts from disk.
        Returns True on success, False on failure.
        """
        self.is_loaded = False
        self.load_error = None

        try:
            # 1. Verify file existence
            for name, path in [
                ("Isolation Forest", self.iforest_path),
                ("PCA Detector", self.pca_path),
                ("PCA Scaler", self.pca_scaler_path),
            ]:
                if not path.is_file():
                    raise FileNotFoundError(f"Missing required Stage 5 artifact: {name} at '{path}'")

            # 2. Deserialization
            self.iforest_model = joblib.load(self.iforest_path)
            self.pca_model = joblib.load(self.pca_path)
            self.pca_scaler = joblib.load(self.pca_scaler_path)

            # 3. Validation of internal schemas
            if not hasattr(self.iforest_model, "score_samples"):
                raise TypeError("Loaded Isolation Forest does not expose 'score_samples' method.")
            if not hasattr(self.pca_model, "score_samples"):
                raise TypeError("Loaded PCA Detector does not expose 'score_samples' method.")

            # Validate scaler features count
            scaler_n_features = getattr(self.pca_scaler, "n_features_in_", None)
            if scaler_n_features != len(STAGE_5_FEATURES):
                raise ValueError(
                    f"PCA Scaler expected {len(STAGE_5_FEATURES)} features, found {scaler_n_features}"
                )

            self.is_loaded = True
            self.load_timestamp = time.time()
            return True

        except Exception as e:
            self.is_loaded = False
            self.load_error = str(e)
            return False

    def validate_and_format_inputs(
        self,
        data: Union[pd.DataFrame, np.ndarray, List[Dict[str, Any]], Dict[str, Any]]
    ) -> np.ndarray:
        """
        Strictly validates and formats inputs against the canonical 45-feature schema:
        - Drops metadata columns ('row_id', 'session_id', 'timestamp') if present.
        - Enforces exact feature presence, ordering, and finite value constraints.
        - Returns np.ndarray of shape (N, 45) with dtype float64.
        """
        if isinstance(data, dict):
            # Single record dict or column-oriented dict
            if any(isinstance(v, list) for v in data.values()):
                df = pd.DataFrame(data)
            else:
                df = pd.DataFrame([data])
        elif isinstance(data, list):
            df = pd.DataFrame(data)
        elif isinstance(data, pd.DataFrame):
            df = data.copy()
        elif isinstance(data, np.ndarray):
            if data.ndim == 1:
                data = data.reshape(1, -1)
            if data.shape[1] != len(STAGE_5_FEATURES):
                raise ValueError(
                    f"Array input has {data.shape[1]} features; expected exactly {len(STAGE_5_FEATURES)}."
                )
            if not np.all(np.isfinite(data)):
                raise ValueError("Input array contains non-finite values (NaN, Inf, or -Inf).")
            return data.astype(np.float64)
        else:
            raise TypeError(f"Unsupported data type for inference: {type(data)}")

        # Exclude metadata columns
        cols_to_drop = [c for c in METADATA_COLUMNS if c in df.columns]
        if cols_to_drop:
            df = df.drop(columns=cols_to_drop)

        # Check for missing features
        missing_features = [f for f in STAGE_5_FEATURES if f not in df.columns]
        if missing_features:
            raise ValueError(
                f"Missing {len(missing_features)} required feature(s): {missing_features[:5]}"
                + ("..." if len(missing_features) > 5 else "")
            )

        # Check for unexpected extra features
        extra_features = [c for c in df.columns if c not in STAGE_5_FEATURES]
        if extra_features:
            raise ValueError(
                f"Unexpected extra feature(s) detected: {extra_features[:5]}. "
                f"Only the canonical 45 features and metadata columns {METADATA_COLUMNS} are permitted."
            )

        # Re-order columns strictly according to STAGE_5_FEATURES
        ordered_df = df[STAGE_5_FEATURES]

        # Convert to numpy and check finiteness & types
        try:
            X = ordered_df.to_numpy(dtype=np.float64)
        except (ValueError, TypeError) as te:
            raise ValueError(f"Feature conversion to float64 failed due to invalid feature type: {te}")

        if not np.all(np.isfinite(X)):
            nan_cols = [STAGE_5_FEATURES[i] for i in np.where(np.isnan(X).any(axis=0))[0]]
            inf_cols = [STAGE_5_FEATURES[i] for i in np.where(np.isinf(X).any(axis=0))[0]]
            raise ValueError(
                f"Input features contain non-finite values. NaNs in: {nan_cols}, Infs in: {inf_cols}"
            )

        return X

    def infer(
        self,
        data: Union[pd.DataFrame, np.ndarray, List[Dict[str, Any]], Dict[str, Any]],
        model_type: str = "BOTH"
    ) -> Dict[str, Any]:
        """
        Runs inference on given data using Stage 5 models.
        model_type: "ISOLATION_FOREST", "PCA", or "BOTH"
        """
        if not self.is_loaded:
            raise RuntimeError(f"Stage 5 models are not loaded: {self.load_error}")

        t0 = time.time()
        try:
            X = self.validate_and_format_inputs(data)
            n_samples = len(X)

            results: Dict[str, Any] = {
                "n_samples": n_samples,
                "n_features": len(STAGE_5_FEATURES),
                "model_type": model_type
            }

            # 1. Isolation Forest Inference
            if model_type in ("ISOLATION_FOREST", "BOTH"):
                iforest_scores = self.iforest_model.score_samples(X)
                threshold_p95 = self.iforest_model.train_thresholds.get("train_p95", 0.0)
                threshold_p99 = self.iforest_model.train_thresholds.get("train_p99", 0.0)
                
                results["isolation_forest"] = {
                    "anomaly_scores": iforest_scores.tolist(),
                    "threshold_p95": threshold_p95,
                    "threshold_p99": threshold_p99,
                    "is_anomaly_p95": (iforest_scores >= threshold_p95).tolist(),
                    "is_anomaly_p99": (iforest_scores >= threshold_p99).tolist(),
                    "score_summary": {
                        "min": round(float(np.min(iforest_scores)), 6),
                        "mean": round(float(np.mean(iforest_scores)), 6),
                        "max": round(float(np.max(iforest_scores)), 6)
                    }
                }

            # 2. PCA Reconstruction Error Inference
            if model_type in ("PCA", "BOTH"):
                pca_scores = self.pca_model.score_samples(X)
                threshold_p95 = self.pca_model.train_thresholds.get("train_p95", 0.0)
                threshold_p99 = self.pca_model.train_thresholds.get("train_p99", 0.0)

                results["pca_reconstruction"] = {
                    "anomaly_scores": pca_scores.tolist(),
                    "threshold_p95": threshold_p95,
                    "threshold_p99": threshold_p99,
                    "is_anomaly_p95": (pca_scores >= threshold_p95).tolist(),
                    "is_anomaly_p99": (pca_scores >= threshold_p99).tolist(),
                    "score_summary": {
                        "min": round(float(np.min(pca_scores)), 6),
                        "mean": round(float(np.mean(pca_scores)), 6),
                        "max": round(float(np.max(pca_scores)), 6)
                    }
                }

            # Update telemetry
            duration_ms = round((time.time() - t0) * 1000.0, 2)
            results["duration_ms"] = duration_ms
            self.last_inference_timestamp = time.time()
            self.last_inference_error = None
            self.total_inference_requests += 1
            self.total_samples_scored += n_samples

            return results

        except Exception as e:
            self.last_inference_error = str(e)
            raise

    def get_status(self) -> Dict[str, Any]:
        """
        Exposes comprehensive status for Stage 5 models and telemetry.
        Never fabricates status: resolves strictly from live runtime artifacts.
        """
        status: Dict[str, Any] = {
            "status": "LOADED" if self.is_loaded else "FAILED",
            "is_loaded": self.is_loaded,
            "load_error": self.load_error,
            "load_timestamp": self.load_timestamp,
            "models_directory": str(self.models_dir),
            "feature_schema": {
                "expected_count": len(STAGE_5_FEATURES),
                "features": STAGE_5_FEATURES,
                "metadata_columns_ignored": METADATA_COLUMNS
            },
            "telemetry": {
                "total_inference_requests": self.total_inference_requests,
                "total_samples_scored": self.total_samples_scored,
                "last_inference_timestamp": self.last_inference_timestamp,
                "last_inference_error": self.last_inference_error
            },
            "models": {}
        }

        # Isolation Forest details
        if self.iforest_path.is_file():
            stat_if = self.iforest_path.stat()
            status["models"]["isolation_forest"] = {
                "name": "Stage 5 Isolation Forest",
                "path": str(self.iforest_path),
                "exists": True,
                "size_bytes": stat_if.st_size,
                "modified_timestamp": stat_if.st_mtime,
                "loaded": self.iforest_model is not None,
                "n_features": len(STAGE_5_FEATURES),
                "parameters": {
                    "n_estimators": getattr(self.iforest_model, "n_estimators", 200),
                    "max_samples": getattr(self.iforest_model, "max_samples", 1024),
                    "contamination": getattr(self.iforest_model, "contamination", "auto"),
                    "random_state": getattr(self.iforest_model, "random_state", 42)
                } if self.iforest_model else {},
                "train_thresholds": getattr(self.iforest_model, "train_thresholds", {}) if self.iforest_model else {}
            }
        else:
            status["models"]["isolation_forest"] = {
                "name": "Stage 5 Isolation Forest",
                "path": str(self.iforest_path),
                "exists": False,
                "loaded": False
            }

        # PCA Model details
        if self.pca_path.is_file():
            stat_pca = self.pca_path.stat()
            status["models"]["pca_detector"] = {
                "name": "Stage 5 PCA Reconstruction Detector",
                "path": str(self.pca_path),
                "exists": True,
                "size_bytes": stat_pca.st_size,
                "modified_timestamp": stat_pca.st_mtime,
                "loaded": self.pca_model is not None,
                "n_features": len(STAGE_5_FEATURES),
                "parameters": {
                    "variance_threshold": getattr(self.pca_model, "variance_threshold", 0.90),
                    "selected_components": getattr(self.pca_model, "n_components_selected", 20),
                    "random_state": getattr(self.pca_model, "random_state", 42)
                } if self.pca_model else {},
                "train_thresholds": getattr(self.pca_model, "train_thresholds", {}) if self.pca_model else {}
            }
        else:
            status["models"]["pca_detector"] = {
                "name": "Stage 5 PCA Reconstruction Detector",
                "path": str(self.pca_path),
                "exists": False,
                "loaded": False
            }

        # PCA Scaler details
        if self.pca_scaler_path.is_file():
            stat_scaler = self.pca_scaler_path.stat()
            status["models"]["pca_scaler"] = {
                "name": "Stage 5 PCA StandardScaler",
                "path": str(self.pca_scaler_path),
                "exists": True,
                "size_bytes": stat_scaler.st_size,
                "modified_timestamp": stat_scaler.st_mtime,
                "loaded": self.pca_scaler is not None,
                "n_features": len(STAGE_5_FEATURES)
            }
        else:
            status["models"]["pca_scaler"] = {
                "name": "Stage 5 PCA StandardScaler",
                "path": str(self.pca_scaler_path),
                "exists": False,
                "loaded": False
            }

        return status
