"""
Wi-Fi Feature Preprocessing & Scaling Module
Fits transformations strictly on normal training data, audits feature distributions,
evaluates correlations and scaling requirements, and transforms validation and test sets.
"""

import json
from typing import Dict, List, Any, Optional, Tuple
import numpy as np
import pandas as pd
from sklearn.preprocessing import StandardScaler, RobustScaler


class WiFiFeaturePreprocessor:
    """
    Leakage-safe feature preprocessor.
    Fits scaling and distribution metrics on normal training data only.
    """

    def __init__(self, scaling_method: str = "robust"):
        self.scaling_method = scaling_method.lower()
        if self.scaling_method == "robust":
            self.scaler = RobustScaler()
        elif self.scaling_method == "standard":
            self.scaler = StandardScaler()
        elif self.scaling_method == "none":
            self.scaler = None
        else:
            raise ValueError(f"Unknown scaling method: {scaling_method}")

        self.feature_names: List[str] = []
        self.feature_stats: Dict[str, Dict[str, float]] = {}
        self.constant_features: List[str] = []
        self.near_constant_features: List[str] = []
        self.high_correlation_pairs: List[Dict[str, Any]] = []
        self.is_fitted: bool = False

    def audit_features(self, X_train: pd.DataFrame, corr_threshold: float = 0.95) -> Dict[str, Any]:
        """
        Conducts a deep distribution and correlation audit on normal training data.
        """
        self.feature_names = list(X_train.columns)
        stats_dict = {}
        constant_feats = []
        near_constant_feats = []

        for col in self.feature_names:
            series = X_train[col]
            c_min = float(series.min())
            c_max = float(series.max())
            c_mean = float(series.mean())
            c_std = float(series.std())
            c_median = float(series.median())
            c_p99 = float(series.quantile(0.99))
            variance = float(series.var())

            stats_dict[col] = {
                "min": c_min,
                "max": c_max,
                "mean": c_mean,
                "std": c_std,
                "median": c_median,
                "p99": c_p99,
                "variance": variance
            }

            if variance == 0.0 or (c_min == c_max):
                constant_feats.append(col)
            elif variance < 1e-5:
                near_constant_feats.append(col)

        self.feature_stats = stats_dict
        self.constant_features = constant_feats
        self.near_constant_features = near_constant_feats

        # Correlation analysis (on non-constant features)
        varying_cols = [c for c in self.feature_names if c not in constant_feats]
        corr_matrix = X_train[varying_cols].corr()

        high_corr_pairs = []
        for i in range(len(varying_cols)):
            for j in range(i + 1, len(varying_cols)):
                c1 = varying_cols[i]
                c2 = varying_cols[j]
                val = corr_matrix.loc[c1, c2]
                if abs(val) >= corr_threshold:
                    high_corr_pairs.append({
                        "feature_1": c1,
                        "feature_2": c2,
                        "correlation": round(float(val), 4)
                    })

        self.high_correlation_pairs = high_corr_pairs

        return {
            "total_features": len(self.feature_names),
            "constant_features": constant_feats,
            "near_constant_features": near_constant_feats,
            "high_correlation_pairs_count": len(high_corr_pairs),
            "high_correlation_pairs": high_corr_pairs,
            "feature_statistics": stats_dict
        }

    def fit(self, X_train: pd.DataFrame) -> "WiFiFeaturePreprocessor":
        """
        Fits the scaler on normal training data only.
        """
        self.feature_names = list(X_train.columns)
        self.audit_features(X_train)

        if self.scaler is not None:
            self.scaler.fit(X_train.values)

        self.is_fitted = True
        return self

    def transform(self, X: Any) -> np.ndarray:
        """
        Transforms features using the fitted scaler. Accepts DataFrame or numpy array.
        """
        if not self.is_fitted:
            raise RuntimeError("Preprocessor must be fitted before calling transform!")
        if isinstance(X, pd.DataFrame):
            if list(X.columns) != self.feature_names:
                raise ValueError("Input DataFrame columns do not match fitted feature names!")
            vals = X.values
        else:
            vals = np.asarray(X)

        if self.scaler is not None:
            return self.scaler.transform(vals)
        return vals.copy()

    def fit_transform(self, X_train: pd.DataFrame) -> np.ndarray:
        return self.fit(X_train).transform(X_train)

    def export_config(self, filepath: str):
        """Exports preprocessor configuration and audit results to JSON."""
        config = {
            "scaling_method": self.scaling_method,
            "is_fitted": self.is_fitted,
            "feature_count": len(self.feature_names),
            "feature_names": self.feature_names,
            "constant_features_in_normal": self.constant_features,
            "near_constant_features": self.near_constant_features,
            "high_correlation_pairs": self.high_correlation_pairs,
            "feature_statistics": self.feature_stats
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
        return config
