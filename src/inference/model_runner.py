"""
Real-Time Model Inference Runner
Loads serialized Level A (42-feature Isolation Forest) and Level B (7-feature Channel Detector)
models and preprocessors, performing high-throughput incremental scoring on streaming features.
"""

import os
import joblib
import logging
from typing import Dict, Any, Tuple, Optional
import numpy as np
import pandas as pd

from src.models.iforest_model import WiFiIsolationForest
from src.models.channel_detector import WiFiChannelAnomalyDetector, CHANNEL_7_FEATURES
from src.features.preprocessor import WiFiFeaturePreprocessor
from src.streaming.streaming_feature_engine import LEVEL_A_42_COLUMNS, LEVEL_B_7_COLUMNS

logger = logging.getLogger(__name__)


class ModelRunner:
    """
    Incremental scoring engine for the dual-level Wi-Fi anomaly detection pipeline.
    Maintains calibrated thresholds and applies robust feature transforms.
    """

    def __init__(
        self,
        level_a_model_path: str = "models/iforest_42feat.joblib",
        level_b_model_path: str = "models/channel_detector_7feat.joblib",
        level_a_prep_path: str = "models/preprocessor_42feat.joblib",
        level_b_prep_path: str = "models/preprocessor_7feat.joblib"
    ):
        self.level_a_model_path = level_a_model_path
        self.level_b_model_path = level_b_model_path
        self.level_a_prep_path = level_a_prep_path
        self.level_b_prep_path = level_b_prep_path

        self.level_a_model: Optional[WiFiIsolationForest] = None
        self.level_b_model: Optional[WiFiChannelAnomalyDetector] = None
        self.level_a_prep: Optional[WiFiFeaturePreprocessor] = None
        self.level_b_prep: Optional[WiFiFeaturePreprocessor] = None

        self.level_a_threshold: float = -0.089914
        self.level_b_threshold: float = -0.112306

        self.is_initialized = False

    def initialize(self) -> None:
        """Loads and verifies all serialized models and preprocessors."""
        if not os.path.isfile(self.level_a_model_path):
            raise FileNotFoundError(f"Level A model not found: {self.level_a_model_path}")
        if not os.path.isfile(self.level_b_model_path):
            raise FileNotFoundError(f"Level B model not found: {self.level_b_model_path}")
        if not os.path.isfile(self.level_a_prep_path):
            raise FileNotFoundError(f"Level A preprocessor not found: {self.level_a_prep_path}")
        if not os.path.isfile(self.level_b_prep_path):
            raise FileNotFoundError(f"Level B preprocessor not found: {self.level_b_prep_path}")

        logger.info("Loading Level A (42-feature) Isolation Forest...")
        self.level_a_model = WiFiIsolationForest.load(self.level_a_model_path)
        self.level_a_threshold = self.level_a_model.threshold

        logger.info("Loading Level B (7-feature) Channel Detector...")
        self.level_b_model = WiFiChannelAnomalyDetector.load(self.level_b_model_path)
        self.level_b_threshold = self.level_b_model.threshold

        logger.info("Loading feature preprocessors...")
        self.level_a_prep = joblib.load(self.level_a_prep_path)
        self.level_b_prep = joblib.load(self.level_b_prep_path)

        self.is_initialized = True
        logger.info(
            f"ModelRunner initialized successfully. "
            f"Level A Threshold: {self.level_a_threshold:.6f}, Level B Threshold: {self.level_b_threshold:.6f}"
        )

    def score_features(
        self,
        feat_42_arr: np.ndarray,
        feat_7_arr: np.ndarray,
        feat_dict: Dict[str, float]
    ) -> Dict[str, Any]:
        """
        Executes single-packet scoring through both Level A and Level B models.
        Preserves raw anomaly scores and exact threshold decisions.
        """
        if not self.is_initialized:
            raise RuntimeError("ModelRunner is not initialized. Call initialize() first.")

        # 1. Level A Feature Scaling and Scoring
        X_42_raw = feat_42_arr.reshape(1, -1)
        X_42_sc = self.level_a_prep.transform(X_42_raw)

        score_a = float(self.level_a_model.score_samples(X_42_sc)[0])
        is_level_a_anom = bool(score_a >= self.level_a_threshold)

        # 2. Level B Feature Scaling and Scoring
        # Reshape to (1, 7)
        X_7_raw = feat_7_arr.reshape(1, -1)
        X_7_df = pd.DataFrame(X_7_raw, columns=LEVEL_B_7_COLUMNS)
        X_7_sc = self.level_b_prep.transform(X_7_df)

        chan_states = self.level_b_model.detect_channel_state(X_7_sc, raw_channel_df=X_7_df)
        chan_info = chan_states[0]
        score_b = float(chan_info["channel_score"])
        is_channel_disrupted = bool(chan_info["is_channel_disrupted"])
        channel_state = str(chan_info["channel_state"])

        return {
            "score_a": score_a,
            "is_level_a_anom": is_level_a_anom,
            "threshold_a": self.level_a_threshold,
            "score_b": score_b,
            "is_channel_disrupted": is_channel_disrupted,
            "channel_state": channel_state,
            "threshold_b": self.level_b_threshold,
            "channel_evidence": chan_info.get("evidence", {})
        }
