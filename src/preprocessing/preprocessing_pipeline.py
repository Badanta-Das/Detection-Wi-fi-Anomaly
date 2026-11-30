"""
AWID3 Preprocessing Pipeline
Master streaming and chunked pipeline for end-to-end telemetry preprocessing.
Handles file boundaries, memory efficiency, and scaler preparation for future modeling.
"""

import os
import time
from typing import Dict, Any, Tuple, Optional, Generator
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, RobustScaler

from .feature_engineering import AWID3FeatureEngineer
from .feature_validator import FeatureValidator


class AWID3PreprocessingPipeline:
    """
    Production-grade streaming preprocessing pipeline for AWID3 packet captures.
    Guarantees chunk-boundary continuity, file-boundary isolation, and zero data leakage.
    """

    def __init__(self, rolling_window: int = 50, scaler_type: str = "standard"):
        self.rolling_window = rolling_window
        self.scaler_type = scaler_type
        self.engineer = AWID3FeatureEngineer(rolling_window=rolling_window)
        self.validator = FeatureValidator()
        self.scaler = StandardScaler() if scaler_type == "standard" else RobustScaler()
        self.is_scaler_fitted = False
        self.fitted_feature_names = []

    def reset(self):
        """Resets all stateful tracking (must be invoked when starting a new capture file)."""
        self.engineer.reset()

    def process_dataframe(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, Optional[pd.Series], Dict[str, Any]]:
        """
        Processes an in-memory DataFrame slice, validates it, and returns (X_features, y_labels, validation_report).
        """
        X_feats, y_labels = self.engineer.transform_chunk(df)
        val_report = self.validator.validate_matrix(X_feats, self.engineer.feature_names)
        return X_feats, y_labels, val_report

    def stream_csv_chunks(self, csv_path: str, chunksize: int = 10000, max_rows: Optional[int] = None) -> Generator[Tuple[pd.DataFrame, Optional[pd.Series]], None, None]:
        """
        Streams and transforms a large AWID3 CSV in memory-efficient chunks.
        Maintains sequence and windowing state continuously across chunks.
        """
        if not os.path.exists(csv_path):
            raise FileNotFoundError(f"CSV file not found: {csv_path}")

        # Reset state for new capture file boundary
        self.reset()
        rows_read = 0

        for chunk in pd.read_csv(csv_path, chunksize=chunksize, low_memory=False):
            if max_rows is not None and rows_read >= max_rows:
                break
            if max_rows is not None and (rows_read + len(chunk)) > max_rows:
                chunk = chunk.iloc[:max_rows - rows_read]

            X_chunk, y_chunk = self.engineer.transform_chunk(chunk)
            rows_read += len(chunk)
            yield X_chunk, y_chunk

    def process_file_to_memory(self, csv_path: str, nrows: Optional[int] = None, chunksize: int = 15000) -> Tuple[pd.DataFrame, Optional[pd.Series], Dict[str, Any]]:
        """
        Processes a full or sliced CSV file in chunks, concatenating results in memory.
        """
        t0 = time.time()
        X_chunks = []
        y_chunks = []

        for X_chunk, y_chunk in self.stream_csv_chunks(csv_path, chunksize=chunksize, max_rows=nrows):
            X_chunks.append(X_chunk)
            if y_chunk is not None:
                y_chunks.append(y_chunk)

        if not X_chunks:
            raise ValueError(f"No records could be processed from {csv_path}")

        X_full = pd.concat(X_chunks, ignore_index=True)
        y_full = pd.concat(y_chunks, ignore_index=True) if y_chunks else None

        elapsed = time.time() - t0
        val_report = self.validator.validate_matrix(X_full)
        val_report["processing_time_seconds"] = round(elapsed, 3)
        val_report["rows_processed"] = len(X_full)
        val_report["features_count"] = len(X_full.columns)

        return X_full, y_full, val_report

    def fit_scaler(self, X_train: pd.DataFrame):
        """
        Fits the scaler ONLY on training data (strictly preventing test/validation leakage).
        """
        self.scaler.fit(X_train)
        self.is_scaler_fitted = True
        self.fitted_feature_names = list(X_train.columns)

    def transform_scaled(self, X: pd.DataFrame) -> np.ndarray:
        """
        Applies previously fitted scaler transformations.
        """
        if not self.is_scaler_fitted:
            raise RuntimeError("Scaler must be fitted on training data before calling transform_scaled().")
        return self.scaler.transform(X[self.fitted_feature_names])
