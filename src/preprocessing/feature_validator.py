"""
Feature Validator Module
Performs rigorous data quality, numerical stability, and data leakage checks
on engineered feature matrices.
"""

from typing import Dict, Any, List
import numpy as np
import pandas as pd


class FeatureValidator:
    """
    Validates that engineered feature matrices conform to strict scientific,
    numerical, and leakage-prevention standards.
    """

    @staticmethod
    def validate_matrix(X: pd.DataFrame, feature_names: List[str] = None) -> Dict[str, Any]:
        """
        Executes comprehensive validation suite on engineered matrix X:
        - Missing value check (must be 0)
        - Infinite value check (must be 0)
        - Constant column detection
        - Data leakage verification
        - Dtype consistency
        """
        issues = []
        checks_passed = True

        # 1. Missing Value Check
        null_counts = X.isna().sum()
        total_nulls = int(null_counts.sum())
        if total_nulls > 0:
            checks_passed = False
            cols_with_null = null_counts[null_counts > 0].to_dict()
            issues.append(f"Found {total_nulls} missing (NaN) values in columns: {cols_with_null}")

        # 2. Infinite Value Check
        num_cols = X.select_dtypes(include=[np.number]).columns
        inf_counts = np.isinf(X[num_cols].values).sum()
        if inf_counts > 0:
            checks_passed = False
            issues.append(f"Found {inf_counts} infinite (+inf or -inf) values in numeric columns.")

        # 3. Data Leakage Verification
        prohibited_terms = ["label", "class", "target", "filename", "filepath", "attack", "category"]
        found_leaks = [c for c in X.columns if any(term in c.lower() for term in prohibited_terms)]
        if found_leaks:
            checks_passed = False
            issues.append(f"DATA LEAKAGE DETECTED: Feature matrix contains prohibited label/metadata columns: {found_leaks}")

        # 4. Constant Features (Zero Variance)
        std_series = X[num_cols].std()
        constant_cols = list(std_series[std_series == 0].index)
        # Note: Constant features are not necessarily fatal (e.g. In a purely normal slice, is_deauth might be 0),
        # but should be noted.

        # 5. Non-Numeric Dtypes Check
        non_numeric = list(X.select_dtypes(exclude=[np.number]).columns)
        if non_numeric:
            checks_passed = False
            issues.append(f"Non-numeric columns present in feature matrix: {non_numeric}")

        # 6. Column Ordering & Count Check
        if feature_names is not None:
            if list(X.columns) != feature_names:
                checks_passed = False
                issues.append("Feature column names or ordering mismatch relative to expected schema.")

        return {
            "is_valid": checks_passed,
            "total_rows": len(X),
            "total_features": len(X.columns),
            "total_nulls": total_nulls,
            "total_infs": int(inf_counts),
            "constant_columns": constant_cols,
            "non_numeric_columns": non_numeric,
            "leakage_detected": len(found_leaks) > 0,
            "issues": issues
        }

    @staticmethod
    def test_reproducibility(engineer_class, sample_df: pd.DataFrame) -> bool:
        """Verifies that processing the same sample twice yields identical outputs."""
        eng1 = engineer_class()
        eng2 = engineer_class()

        X1, _ = eng1.transform_chunk(sample_df.copy())
        X2, _ = eng2.transform_chunk(sample_df.copy())

        diff = np.abs(X1.values - X2.values).max()
        return bool(diff < 1e-6)
