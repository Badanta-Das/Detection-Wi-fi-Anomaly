"""
AWID3 Leakage-Safe Dataset Loader
Loads paired _features.csv.gz and _labels.csv.gz files with strict schema verification,
exact row-alignment checks, and complete target isolation.
"""

import os
import glob
from typing import List, Tuple, Dict, Optional, Union
import numpy as np
import pandas as pd

EXPECTED_49_FEATURES = [
    # Tier 1: Frame & PHY Layer (18)
    'frame_len', 'time_delta', 'is_mgmt', 'is_ctrl', 'is_data', 'is_deauth',
    'is_disas', 'is_beacon', 'is_assoc_req', 'is_auth', 'is_retry',
    'is_protected', 'duration', 'signal_dbm', 'datarate', 'reason_code',
    'has_disconnect_reason', 'is_reason_code_7',
    # Tier 2: Sequence Number & Continuity (9)
    'has_valid_seq', 'seq_delta', 'is_seq_discontinuity', 'is_duplicate_seq',
    'is_anomalous_dup', 'is_out_of_order', 'rolling_seq_gap_mean',
    'rolling_seq_discontinuity_rate', 'rolling_anomalous_dup_rate',
    # Tier 3: Packet-Count Behavioral Windows (15)
    'win_s_mgmt_ratio', 'win_s_deauth_rate', 'win_s_disas_rate', 'win_s_retry_ratio',
    'win_m_mgmt_ratio', 'win_m_deauth_count', 'win_m_disas_count', 'win_m_beacon_rate',
    'win_m_len_mean', 'win_m_len_std', 'win_m_delta_mean', 'win_m_delta_std',
    'win_l_mgmt_ratio', 'win_l_retry_ratio', 'win_m_pkt_rate',
    # Tier 4: Genuine Time-Based Sliding Windows (7)
    'time_1s_mgmt_cnt', 'time_1s_deauth_cnt', 'time_1s_disas_cnt',
    'time_5s_mgmt_cnt', 'time_5s_deauth_cnt', 'time_5s_mgmt_ratio',
    'time_10s_deauth_cnt'
]

LABEL_NORMALIZATION_MAP = {
    'sddp': 'SSDP',
    'kr00k': 'Kr00k',
    'benign': 'Normal',
    '0': 'Normal',
    'normal': 'Normal'
}


class AWID3DatasetLoader:
    """
    Leakage-safe loader for processed AWID3 features and labels.
    Guarantees strict separation between feature matrix X and ground-truth evaluation labels y.
    """

    def __init__(self, processed_root: str):
        self.processed_root = processed_root
        self.expected_features = EXPECTED_49_FEATURES

    def normalize_labels(self, labels_series: pd.Series) -> pd.Series:
        """
        Normalizes known typographical variations, maps blank/nulls to 'Unlabelled',
        and preserves genuine ground-truth attack classes.
        """
        # Fill nulls and blanks with 'Unlabelled'
        cleaned = labels_series.astype(str).str.strip()
        mask_unlabelled = (
            labels_series.isna() |
            cleaned.isin(['', 'nan', 'null', 'none', '?'])
        )

        # Apply dictionary mapping for typos (case-insensitive)
        def map_val(val: str) -> str:
            lower = val.lower()
            if lower in LABEL_NORMALIZATION_MAP:
                return LABEL_NORMALIZATION_MAP[lower]
            return val

        mapped = cleaned.apply(map_val)
        mapped[mask_unlabelled] = 'Unlabelled'
        return mapped

    def load_single_split(
        self,
        category: str,
        base_name: str,
        nrows: Optional[int] = None
    ) -> Tuple[pd.DataFrame, pd.Series]:
        """
        Loads one paired split (_features.csv.gz and _labels.csv.gz).
        Validates schema, checks row counts, and isolates target labels.
        """
        cat_dir = os.path.join(self.processed_root, category)
        feat_path = os.path.join(cat_dir, f"{base_name}_features.csv.gz")
        lab_path = os.path.join(cat_dir, f"{base_name}_labels.csv.gz")

        if not os.path.exists(feat_path):
            raise FileNotFoundError(f"Feature file not found: {feat_path}")
        if not os.path.exists(lab_path):
            raise FileNotFoundError(f"Label file not found: {lab_path}")

        # 1. Load Features
        X = pd.read_csv(feat_path, nrows=nrows)

        # Schema Verification
        if list(X.columns) != self.expected_features:
            missing = set(self.expected_features) - set(X.columns)
            extra = set(X.columns) - set(self.expected_features)
            raise ValueError(
                f"Schema mismatch in {category}/{base_name}. "
                f"Expected 49 columns. Missing: {missing}, Extra: {extra}"
            )

        # Strict target leakage prevention: verify 'Label' or metadata never inside X
        forbidden_cols = {'label', 'target', 'class', 'attack', 'category', 'split', 'fold'}
        overlap = set(c.lower() for c in X.columns).intersection(forbidden_cols)
        if overlap:
            raise ValueError(f"CRITICAL: Target leakage detected in features! Forbidden columns found: {overlap}")

        # 2. Load Labels
        df_lab = pd.read_csv(lab_path, keep_default_na=False, nrows=nrows)
        if 'Label' not in df_lab.columns:
            raise ValueError(f"Expected 'Label' column in {lab_path}")

        # Row alignment check
        if len(X) != len(df_lab):
            raise ValueError(
                f"Row alignment mismatch in {category}/{base_name}: "
                f"X has {len(X)} rows, y has {len(df_lab)} rows."
            )

        y = self.normalize_labels(df_lab['Label'])
        return X, y

    def load_splits_collection(
        self,
        split_tuples: List[Tuple[str, str]],
        max_rows_per_file: Optional[int] = None
    ) -> Tuple[pd.DataFrame, pd.Series, pd.DataFrame]:
        """
        Loads multiple paired splits and concatenates them into a unified dataset.
        Returns:
            X: Feature matrix (DataFrame of shape [N, 49])
            y: Normalized ground-truth labels (Series of shape [N])
            metadata: File and category origin tracking for each packet (DataFrame of shape [N, 2])
        """
        X_list = []
        y_list = []
        meta_list = []

        for category, base_name in split_tuples:
            X_split, y_split = self.load_single_split(category, base_name, nrows=max_rows_per_file)
            X_list.append(X_split)
            y_list.append(y_split)

            meta_df = pd.DataFrame({
                'category': [category] * len(X_split),
                'base_name': [base_name] * len(X_split)
            }, index=X_split.index)
            meta_list.append(meta_df)

        X_all = pd.concat(X_list, ignore_index=True)
        y_all = pd.concat(y_list, ignore_index=True)
        meta_all = pd.concat(meta_list, ignore_index=True)

        return X_all, y_all, meta_all
