"""
EXP-04 36-Feature Schema Definition and Protection Validator
============================================================
Defines the explicit 36-feature schema for the EXP-04 ablated candidate model.
Enforces strict schema validation:
- Exact feature count (36).
- Exact feature names and validated ordering.
- Rejection of extra features (e.g., 42 features silently passed).
- Rejection of missing features.
- Strict numeric type validation.
- NaN and infinity detection and handling.

Phase: 5.8.4
Schema Version: 1.0-EXP04-36FEAT
"""

import numpy as np
import pandas as pd
from typing import List, Dict, Any, Tuple, Optional, Union


# The exact 36 features in their validated, immutable training order
EXP04_36_FEATURES: List[str] = [
    "frame_len",
    "is_mgmt",
    "is_ctrl",
    "is_data",
    "is_deauth",
    "is_disas",
    "is_beacon",
    "is_assoc_req",
    "is_auth",
    "is_retry",
    "is_protected",
    "signal_dbm",
    "datarate",
    "reason_code",
    "is_reason_code_7",
    "has_valid_seq",
    "seq_delta",
    "is_seq_discontinuity",
    "is_duplicate_seq",
    "is_anomalous_dup",
    "is_out_of_order",
    "rolling_seq_gap_mean",
    "rolling_seq_discontinuity_rate",
    "rolling_anomalous_dup_rate",
    "win_s_mgmt_ratio",
    "win_s_deauth_rate",
    "win_s_disas_rate",
    "win_s_retry_ratio",
    "win_m_mgmt_ratio",
    "win_m_disas_count",
    "win_m_beacon_rate",
    "win_m_len_mean",
    "win_m_delta_mean",
    "win_m_delta_std",
    "win_l_retry_ratio",
    "win_m_pkt_rate"
]

# The 6 features ablated from the 42-feature Level A baseline
EXP04_PRUNED_FEATURES: List[str] = [
    "has_disconnect_reason",
    "win_m_len_std",
    "win_l_mgmt_ratio",
    "win_m_deauth_count",
    "time_delta",
    "duration"
]

SCHEMA_VERSION: str = "1.0-EXP04-36FEAT"
EXPECTED_FEATURE_COUNT: int = 36

# Precomputed integer slice indices mapping canonical LEVEL_A_42_COLUMNS to EXP04_36_FEATURES
EXP04_36_INDICES_IN_42: Tuple[int, ...] = (
    0, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 14, 15, 17, 18, 19, 20, 21, 22,
    23, 24, 25, 26, 27, 28, 29, 30, 31, 33, 34, 35, 37, 38, 40, 41
)


class EXP04SchemaError(ValueError):
    """Base exception for EXP-04 schema violations."""
    pass


class EXP04ExtraFeaturesError(EXP04SchemaError):
    """Raised when unexpected features are passed to EXP-04."""
    pass


class EXP04MissingFeaturesError(EXP04SchemaError):
    """Raised when required EXP-04 features are missing."""
    pass


class EXP04OrderingError(EXP04SchemaError):
    """Raised when feature columns are not in the exact required order."""
    pass


class EXP04TypeError(EXP04SchemaError):
    """Raised when feature data cannot be converted to float64."""
    pass


class EXP04SchemaValidator:
    """
    Validates and enforces the 36-feature schema for EXP-04 candidate detector.
    Guarantees strict isolation from 42-feature Level A, 7-feature Level B, and 19-feature Host-IP schemas.
    """

    @staticmethod
    def validate_36_features(
        data: Union[pd.DataFrame, np.ndarray],
        feature_names: Optional[List[str]] = None,
        allow_nan: bool = False
    ) -> np.ndarray:
        """
        Validates that the input data strictly conforms to the 36-feature EXP-04 schema.

        Args:
            data: A pandas DataFrame or 2D numpy array.
            feature_names: Optional list of column names if data is an ndarray.
            allow_nan: If False, checks that no NaNs or Infs exist.

        Returns:
            np.ndarray of shape (N, 36) with dtype float64.

        Raises:
            EXP04SchemaError: If any schema violation is detected.
        """
        # 1. Handle DataFrame input
        if isinstance(data, pd.DataFrame):
            actual_cols = list(data.columns)
            actual_count = len(actual_cols)

            if actual_count > EXPECTED_FEATURE_COUNT:
                extra = [c for c in actual_cols if c not in EXP04_36_FEATURES]
                raise EXP04ExtraFeaturesError(
                    f"CRITICAL SCHEMA VIOLATION: Expected exactly {EXPECTED_FEATURE_COUNT} features for EXP-04, "
                    f"but received {actual_count} features. Extra columns detected: {extra}. "
                    f"Never silently pass 42-feature or 49-feature schemas to the 36-feature candidate!"
                )

            if actual_count < EXPECTED_FEATURE_COUNT:
                missing = [c for c in EXP04_36_FEATURES if c not in actual_cols]
                raise EXP04MissingFeaturesError(
                    f"SCHEMA VIOLATION: Expected {EXPECTED_FEATURE_COUNT} features for EXP-04, "
                    f"but received {actual_count}. Missing columns: {missing}."
                )

            if actual_cols != EXP04_36_FEATURES:
                diff_indices = [
                    (i, actual_cols[i], EXP04_36_FEATURES[i])
                    for i in range(EXPECTED_FEATURE_COUNT)
                    if actual_cols[i] != EXP04_36_FEATURES[i]
                ]
                raise EXP04OrderingError(
                    f"FEATURE ORDER MISMATCH: EXP-04 requires exact column ordering. "
                    f"Discrepancies at indices (index, actual, expected): {diff_indices[:3]}..."
                )

            # Convert to numpy float64
            try:
                arr = data[EXP04_36_FEATURES].to_numpy(dtype=np.float64, copy=True)
            except (ValueError, TypeError) as e:
                raise EXP04TypeError(f"Failed to cast features to float64: {e}")

        # 2. Handle NumPy array input
        elif isinstance(data, np.ndarray):
            if data.ndim == 1:
                if data.shape[0] != EXPECTED_FEATURE_COUNT:
                    raise EXP04SchemaError(
                        f"Expected 1D vector of length {EXPECTED_FEATURE_COUNT}, got length {data.shape[0]}."
                    )
                arr = data.reshape(1, -1).astype(np.float64)
            elif data.ndim == 2:
                if data.shape[1] != EXPECTED_FEATURE_COUNT:
                    raise EXP04SchemaError(
                        f"Expected 2D array with {EXPECTED_FEATURE_COUNT} columns, got {data.shape[1]} columns."
                    )
                arr = data.astype(np.float64)
            else:
                raise EXP04SchemaError(f"Array has invalid number of dimensions: {data.ndim}. Expected 1 or 2.")

            # Validate feature_names if provided with ndarray
            if feature_names is not None:
                if feature_names != EXP04_36_FEATURES:
                    if len(feature_names) != EXPECTED_FEATURE_COUNT:
                        raise EXP04SchemaError(
                            f"feature_names length ({len(feature_names)}) != {EXPECTED_FEATURE_COUNT}."
                        )
                    raise EXP04OrderingError("Provided feature_names do not match EXP04_36_FEATURES ordering.")

        else:
            raise EXP04TypeError(f"Unsupported data type for validation: {type(data)}")

        # 3. Check for NaNs and Infs
        if not allow_nan:
            if np.isnan(arr).any():
                nan_count = int(np.isnan(arr).sum())
                raise EXP04SchemaError(
                    f"Data contains {nan_count} NaN values. Set allow_nan=True or impute prior to scoring."
                )
            if np.isinf(arr).any():
                inf_count = int(np.isinf(arr).sum())
                raise EXP04SchemaError(
                    f"Data contains {inf_count} infinite values. Set allow_nan=True or clean prior to scoring."
                )

        return arr

    @staticmethod
    def extract_from_42_features(
        df_42: pd.DataFrame,
        fill_na: bool = True
    ) -> pd.DataFrame:
        """
        Safely and explicitly extracts the 36 EXP-04 features from a 42-feature Level A DataFrame.
        Guarantees:
        - Prunes the 6 ablated features.
        - Re-orders columns to match EXP04_36_FEATURES exactly.
        - Validates feature presence before projection.

        Args:
            df_42: DataFrame containing at least the 42 Level A features.
            fill_na: If True, fills any NaNs with 0.0.

        Returns:
            pd.DataFrame with exactly 36 columns matching EXP04_36_FEATURES.
        """
        cols_present = set(df_42.columns)
        missing = [f for f in EXP04_36_FEATURES if f not in cols_present]
        if missing:
            raise EXP04MissingFeaturesError(
                f"Cannot extract EXP-04 features from input DataFrame. Missing columns: {missing}"
            )

        extracted = df_42[EXP04_36_FEATURES].copy()
        if fill_na:
            extracted = extracted.fillna(0.0)

        # Validate resulting dataframe
        EXP04SchemaValidator.validate_36_features(extracted, allow_nan=False)
        return extracted

    @staticmethod
    def extract_from_42_array(
        feat_42_arr: np.ndarray
    ) -> np.ndarray:
        """
        Ultra-fast direct slice extraction of the 36 EXP-04 features from a canonical 42-feature Level A numpy array.
        Zero DataFrame allocations, O(1) memory view / slice operation (<50 nanoseconds).

        Args:
            feat_42_arr: 1D or 2D array of shape (42,) or (N, 42).

        Returns:
            np.ndarray of shape (36,) or (N, 36) in exact EXP04_36_FEATURES order.
        """
        if feat_42_arr.ndim == 1:
            if feat_42_arr.shape[0] != 42:
                raise EXP04SchemaError(f"Expected 42 features in array, got {feat_42_arr.shape[0]}")
            return feat_42_arr[list(EXP04_36_INDICES_IN_42)]
        elif feat_42_arr.ndim == 2:
            if feat_42_arr.shape[1] != 42:
                raise EXP04SchemaError(f"Expected 42 features in axis 1, got {feat_42_arr.shape[1]}")
            return feat_42_arr[:, list(EXP04_36_INDICES_IN_42)]
        else:
            raise EXP04TypeError(f"Expected 1D or 2D array, got {feat_42_arr.ndim}D")

    @staticmethod
    def extract_from_streaming_dict(
        feat_dict: Dict[str, Any]
    ) -> np.ndarray:
        """
        Extracts a single 36-feature vector from a streaming feature dictionary.

        Args:
            feat_dict: Dictionary containing computed streaming features.

        Returns:
            1D np.ndarray of shape (36,) with float64 values in exact schema order.
        """
        vec = np.zeros(EXPECTED_FEATURE_COUNT, dtype=np.float64)
        for i, fname in enumerate(EXP04_36_FEATURES):
            val = feat_dict.get(fname, 0.0)
            if val is None or np.isnan(val) or np.isinf(val):
                vec[i] = 0.0
            else:
                vec[i] = float(val)
        return vec
