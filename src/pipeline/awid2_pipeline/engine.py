"""
AWID2 Feature Engineering Engine Wrapper
Integrates the production AWID3FeatureEngineer with session boundary management,
rolling-window warm-up control, precision enforcement, and zero-null assertions.
"""

import sys
from pathlib import Path
from typing import List, Tuple
from collections import deque
import numpy as np
import pandas as pd
import logging

# Ensure Project anti 2 is in python path to load production feature engineering without modification
WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from src.preprocessing.feature_engineering import AWID3FeatureEngineer
from .config import FEATURE_NAMES

logger = logging.getLogger("awid2_pipeline.engine")


class AWID2FeaturePipelineEngine:
    """
    Manages the lifecycle of the production AWID3FeatureEngineer instance.
    Enforces state resets at capture session boundaries and strictly validates output contracts.
    """

    def __init__(self, rolling_window: int = 50):
        self.rolling_window = rolling_window
        self.fe = AWID3FeatureEngineer(rolling_window=rolling_window)
        self.current_session_id: str = ""
        self.session_frame_count: int = 0
        # Rolling sequence history buffers for 100% chunk-size invariance across boundaries
        self.gap_deque: deque = deque(maxlen=rolling_window)
        self.disc_deque: deque = deque(maxlen=rolling_window)
        self.dup_deque: deque = deque(maxlen=rolling_window)
        self.gap_sum: float = 0.0
        self.disc_sum: float = 0.0
        self.dup_sum: float = 0.0

    def start_new_session(self, session_id: str):
        """
        Explicitly resets all stateful temporal structures (transmitter sequence dictionaries,
        sliding tail buffers, deque rolling queues) at capture session boundaries.
        Prevents inter-session state bleed.
        """
        logger.info(f"Boundary transition: resetting temporal state for new session '{session_id}' (previous frames: {self.session_frame_count}).")
        self.fe.reset()
        self.gap_deque.clear()
        self.disc_deque.clear()
        self.dup_deque.clear()
        self.gap_sum = 0.0
        self.disc_sum = 0.0
        self.dup_sum = 0.0
        self.current_session_id = session_id
        self.session_frame_count = 0

    def process_chunk(self, mapped_df: pd.DataFrame) -> pd.DataFrame:
        """
        Executes feature transformation on an intermediate mapped chunk.
        Enforces:
        1. Exact frozen 49 column sequence.
        2. Float32 numerical precision.
        3. Zero nulls, zero infinite values.
        4. Seamless chunk-boundary continuity across varying chunk sizes.
        """
        n_rows = len(mapped_df)
        if n_rows == 0:
            return pd.DataFrame(columns=FEATURE_NAMES, dtype=np.float32)

        self.session_frame_count += n_rows

        # Call production AWID3 feature engineering
        engineered_df, _ = self.fe.transform_chunk(mapped_df)

        # Enforce exact sequence rolling continuity across chunk boundaries using persistent deques
        abs_deltas = np.abs(engineered_df["seq_delta"].values).astype(np.float32)
        discs = engineered_df["is_seq_discontinuity"].values.astype(np.float32)
        dups = engineered_df["is_anomalous_dup"].values.astype(np.float32)

        rolling_gaps = np.zeros(n_rows, dtype=np.float32)
        rolling_discs = np.zeros(n_rows, dtype=np.float32)
        rolling_dups = np.zeros(n_rows, dtype=np.float32)

        w = self.rolling_window
        for i in range(n_rows):
            g = float(abs_deltas[i])
            dc = float(discs[i])
            dp = float(dups[i])

            if len(self.gap_deque) == w:
                self.gap_sum -= self.gap_deque[0]
                self.disc_sum -= self.disc_deque[0]
                self.dup_sum -= self.dup_deque[0]

            self.gap_deque.append(g)
            self.disc_deque.append(dc)
            self.dup_deque.append(dp)

            self.gap_sum += g
            self.disc_sum += dc
            self.dup_sum += dp

            cur_len = len(self.gap_deque)
            rolling_gaps[i] = self.gap_sum / cur_len
            rolling_discs[i] = self.disc_sum / cur_len
            rolling_dups[i] = self.dup_sum / cur_len

        engineered_df["rolling_seq_gap_mean"] = rolling_gaps
        engineered_df["rolling_seq_discontinuity_rate"] = rolling_discs
        engineered_df["rolling_anomalous_dup_rate"] = rolling_dups

        # Enforce column order and completeness
        for feat in FEATURE_NAMES:
            if feat not in engineered_df.columns:
                raise ValueError(f"Feature engineering pipeline failed to generate required feature: '{feat}'")

        engineered_ordered = engineered_df[FEATURE_NAMES].astype(np.float32)

        # Verify zero nulls and zero infs
        if engineered_ordered.isna().values.any():
            nan_cols = engineered_ordered.columns[engineered_ordered.isna().any()].tolist()
            raise ValueError(f"Feature transformation produced unexpected NaN/Null in columns: {nan_cols}")

        if np.isinf(engineered_ordered.values).any():
            inf_cols = engineered_ordered.columns[np.isinf(engineered_ordered.values).any(axis=0)].tolist()
            raise ValueError(f"Feature transformation produced unexpected Infinite values in columns: {inf_cols}")

        return engineered_ordered
