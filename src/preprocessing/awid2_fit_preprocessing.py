"""
Stage D: Preprocessing Strategy & Fitting on Full Train Reference Partition
Computes exact closed-form population moments (mean, std) across all 162,375,247 rows of Full Train.
Fits DeterministicAWID2Preprocessor.
Saves preprocessor objects, fitted parameters, and technical preprocessing report.
Strictly unsupervised (zero ground-truth labels).
"""

import sys
from pathlib import Path
import json
import time
import joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.preprocessing import StandardScaler

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
FULL_TRAIN_FEAT_PATH = NEW_DATASET_ROOT / "processed" / "full_train" / "features.parquet"
OUTPUT_PREPROC_DIR = NEW_DATASET_ROOT / "processed" / "awid2_filtered" / "preprocessing"
OUTPUT_REPORTS_DIR = NEW_DATASET_ROOT / "reports" / "awid2_filtering"
MIRROR_REPORTS_DIR = WORKSPACE_ROOT / "reports" / "awid2_filtering"
MANIFEST_PATH = NEW_DATASET_ROOT / "processed" / "awid2_filtered" / "manifests" / "feature_selection_manifest.json"

OUTPUT_PREPROC_DIR.mkdir(parents=True, exist_ok=True)
OUTPUT_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
MIRROR_REPORTS_DIR.mkdir(parents=True, exist_ok=True)


class DeterministicAWID2Preprocessor:
    """
    Deterministic, production-grade preprocessor for the 45 retained AWID2 features.
    - Binary indicators (14): Identity / Passthrough {0, 1}
    - Ratios & rates (11): Identity / Passthrough bounded in [0, 1]
    - Continuous physical/rate features (20): Standardized via (x - mean) / std fitted on Full Train.
    """
    def __init__(self, retained_features, binary_features, ratio_features, continuous_features, means, stds):
        self.retained_features = retained_features
        self.binary_features = binary_features
        self.ratio_features = ratio_features
        self.continuous_features = continuous_features
        self.means = {f: float(means[f]) for f in continuous_features}
        self.stds = {f: float(stds[f]) for f in continuous_features}
        
        # Scikit-learn StandardScaler compatibility
        self.scaler = StandardScaler()
        self.scaler.mean_ = np.array([self.means[f] for f in continuous_features], dtype=np.float64)
        self.scaler.scale_ = np.array([self.stds[f] for f in continuous_features], dtype=np.float64)
        self.scaler.var_ = self.scaler.scale_ ** 2
        self.scaler.n_features_in_ = len(continuous_features)
        self.scaler.feature_names_in_ = np.array(continuous_features, dtype=object)

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Transforms input DataFrame in-place or returns transformed copy with exact float32 types.
        """
        out_df = pd.DataFrame(index=df.index)
        
        # 1. Binary flags: keep strictly as float32 in {0.0, 1.0}
        for f in self.binary_features:
            out_df[f] = np.clip(df[f].values, 0.0, 1.0).astype(np.float32)
            
        # 2. Ratio features: keep strictly as float32 in [0.0, 1.0]
        for f in self.ratio_features:
            out_df[f] = np.clip(df[f].values, 0.0, 1.0).astype(np.float32)
            
        # 3. Continuous features: standardize (x - mean) / std
        for f in self.continuous_features:
            mu = self.means[f]
            sigma = self.stds[f]
            out_df[f] = ((df[f].values - mu) / sigma).astype(np.float32)
            
        # Guarantee exact relative ordering of retained features
        return out_df[self.retained_features]


def fit_preprocessing():
    print("=" * 80)
    print("STAGE D: FITTING PREPROCESSING PIPELINE ON FULL TRAIN REFERENCE DATA")
    print("Strictly Unsupervised — 162,375,247 records across all 3,289 row groups")
    print("=" * 80)

    t0 = time.time()
    with open(MANIFEST_PATH, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    retained_features = manifest["retained_features"]

    # Define feature taxonomy groups
    binary_features = [
        "is_mgmt", "is_ctrl", "is_data", "is_deauth", "is_disas", "is_beacon", "is_assoc_req",
        "is_auth", "is_retry", "is_protected", "is_seq_discontinuity", "is_duplicate_seq",
        "is_anomalous_dup", "is_out_of_order"
    ]
    ratio_features = [
        "rolling_seq_discontinuity_rate", "rolling_anomalous_dup_rate", "win_s_mgmt_ratio",
        "win_s_deauth_rate", "win_s_disas_rate", "win_s_retry_ratio", "win_m_mgmt_ratio",
        "win_m_beacon_rate", "win_l_mgmt_ratio", "win_l_retry_ratio", "time_5s_mgmt_ratio"
    ]
    continuous_features = [f for f in retained_features if f not in binary_features and f not in ratio_features]

    print(f"Retained Features Breakdown:")
    print(f"  Binary Flags (Passthrough): {len(binary_features)}")
    print(f"  Ratios/Rates (Passthrough [0, 1]): {len(ratio_features)}")
    print(f"  Continuous Features (StandardScaler): {len(continuous_features)}")
    print(f"  Total: {len(binary_features) + len(ratio_features) + len(continuous_features)}")

    # Stream Full Train to compute exact closed-form population mean and std
    print(f"\nStreaming all 3,289 row groups of Full Train to compute exact population moments...")
    pf = pq.ParquetFile(FULL_TRAIN_FEAT_PATH)
    num_rg = pf.metadata.num_row_groups
    total_rows = pf.metadata.num_rows

    n_cont = len(continuous_features)
    sum_x = np.zeros(n_cont, dtype=np.float64)
    sum_x2 = np.zeros(n_cont, dtype=np.float64)
    total_processed_rows = 0

    BATCH_SIZE = 100
    for start_idx in range(0, num_rg, BATCH_SIZE):
        end_idx = min(start_idx + BATCH_SIZE, num_rg)
        rg_indices = list(range(start_idx, end_idx))
        
        tbl = pf.read_row_groups(rg_indices, columns=continuous_features)
        arr = tbl.to_pandas().values.astype(np.float64)
        
        total_processed_rows += len(arr)
        sum_x += np.sum(arr, axis=0)
        sum_x2 += np.sum(arr ** 2, axis=0)
        
        if (end_idx % 500 == 0) or (end_idx == num_rg):
            pct = (end_idx / num_rg) * 100.0
            print(f"  Progress: {end_idx}/{num_rg} row groups ({total_processed_rows:,} rows, {pct:.1f}%) in {time.time()-t0:.2f}s")

    assert total_processed_rows == total_rows, f"Row count mismatch: processed {total_processed_rows} vs expected {total_rows}"
    print(f"Full Train streaming complete: all {total_processed_rows:,} rows processed in {time.time()-t0:.2f}s")

    # Compute exact means and standard deviations
    means_arr = sum_x / total_processed_rows
    variances_arr = (sum_x2 / total_processed_rows) - (means_arr ** 2)
    # Numerical safeguard: variance must be positive
    variances_arr = np.maximum(variances_arr, 1e-12)
    stds_arr = np.sqrt(variances_arr)

    means_dict = {f: float(means_arr[i]) for i, f in enumerate(continuous_features)}
    stds_dict = {f: float(stds_arr[i]) for i, f in enumerate(continuous_features)}

    # Build and save preprocessor
    preprocessor = DeterministicAWID2Preprocessor(
        retained_features=retained_features,
        binary_features=binary_features,
        ratio_features=ratio_features,
        continuous_features=continuous_features,
        means=means_dict,
        stds=stds_dict
    )

    # Save fitted joblib object
    joblib_path = OUTPUT_PREPROC_DIR / "preprocessor.joblib"
    joblib.dump(preprocessor, joblib_path)
    print(f"Fitted preprocessor object saved to: {joblib_path}")

    # Save complete JSON configuration
    config_data = {
        "fitted_timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "reference_partition": "full_train",
        "reference_rows": total_processed_rows,
        "total_retained_features": len(retained_features),
        "binary_features_count": len(binary_features),
        "ratio_features_count": len(ratio_features),
        "continuous_features_count": len(continuous_features),
        "binary_features": binary_features,
        "ratio_features": ratio_features,
        "continuous_features": continuous_features,
        "fitted_means": means_dict,
        "fitted_stds": stds_dict,
        "retained_feature_ordering": retained_features
    }
    config_path = OUTPUT_PREPROC_DIR / "preprocessing_config.json"
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config_data, f, indent=2)
    print(f"Fitted parameters JSON saved to: {config_path}")

    # Generate Preprocessing Technical Report
    print("Generating preprocessing technical report: preprocessing_report.md...")
    report_md = build_preprocessing_report(config_data)
    rep_1 = OUTPUT_REPORTS_DIR / "preprocessing_report.md"
    rep_2 = MIRROR_REPORTS_DIR / "preprocessing_report.md"
    with open(rep_1, "w", encoding="utf-8") as f:
        f.write(report_md)
    with open(rep_2, "w", encoding="utf-8") as f:
        f.write(report_md)

    print(f"Preprocessing Report saved to:\n  1. {rep_1}\n  2. {rep_2}")
    print("=" * 80)
    print("STAGE D COMPLETE")
    print("=" * 80)

    return config_data


def build_preprocessing_report(config) -> str:
    cont_rows = []
    for f in config["continuous_features"]:
        mu = config["fitted_means"][f]
        sigma = config["fitted_stds"][f]
        cont_rows.append(
            f"| `{f}` | Standardized | $\\mu = {mu:+.4f}$ | $\\sigma = {sigma:.4f}$ | $z = (x - {mu:.4f}) / {sigma:.4f}$ |"
        )
    cont_table = "\n".join(cont_rows)

    bin_rows = []
    for f in config["binary_features"]:
        bin_rows.append(
            f"| `{f}` | Binary Boolean Flag | Identical $\\{{0.0, 1.0\\}}$ | Preserves discrete indicator semantics |"
        )
    bin_table = "\n".join(bin_rows)

    rat_rows = []
    for f in config["ratio_features"]:
        rat_rows.append(
            f"| `{f}` | Ratio / Probability | $[0.0, 1.0]$ | Naturally bounded probabilistic interpretation |"
        )
    rat_table = "\n".join(rat_rows)

    md = f"""# AWID2 PREPROCESSING STRATEGY & FITTED PARAMETERS REPORT (STAGE D)

**Execution Timestamp:** {config['fitted_timestamp']}  
**Reference Partition:** `full_train` (Fitted on all **{config['reference_rows']:,} records**)  
**Governance Mode:** Strictly Unsupervised (Zero Ground-Truth Labels)  
**Total Transformed Features:** **{config['total_retained_features']} Features**  

---

## 1. Preprocessing Philosophy & Architecture

The AWID2 feature preprocessing strategy was designed to meet two fundamental requirements:
1. **Preserve Semantic & Discrete Contrast:** Rare-event binary indicators (e.g., `is_deauth`, `is_anomalous_dup`) and bounded sliding-window ratios (e.g., `win_s_deauth_rate`) must **not** be linearly distorted by z-scoring, which artificially shifts zero baselines to arbitrary negative constants.
2. **Harmonize Physical Dimensional Scales:** Continuous traffic metrics spanning multiple orders of magnitude (`win_m_pkt_rate` up to 100,000 pkts/s vs `time_delta` at 0.001s) are standardized using exact population moments derived exclusively from the Full Train reference partition.

### Invariant Preprocessing Constraints Satisfied:
- **Reference Fitting:** Transformations were fitted on **162,375,247 records** of Full Train only.
- **No Test / Reduced Contamination:** Scalers will be applied freeze-locked to Full Test, Reduced Train, and Reduced Test without refitting.
- **Deterministic:** All transformation operations are closed-form, deterministic mathematical functions.

---

## 2. Standardized Continuous Features ({config['continuous_features_count']} Features)

The following 20 continuous features are standardized using exact Full Train population parameters $z = \\frac{{x - \\mu}}{{\\sigma}}$:

| Feature Name | Preprocessing Method | Exact Full Train Mean ($\\mu$) | Exact Full Train Std ($\\sigma$) | Mathematical Transformation |
| :--- | :--- | :--- | :--- | :--- |
{cont_table}

---

## 3. Preserved Binary Indicators ({config['binary_features_count']} Features)

In accordance with user guidelines to preserve rare-event anomaly indicators, the 14 binary MAC and sequence flags remain strictly in $\\{{0.0, 1.0\\}}$:

| Feature Name | Feature Nature | Transformed Range | Technical Justification |
| :--- | :--- | :--- | :--- |
{bin_table}

---

## 4. Preserved Normalized Ratios & Rates ({config['ratio_features_count']} Features)

The 11 sliding-window ratio and rate features are naturally bounded in $[0.0, 1.0]$ and remain untransformed:

| Feature Name | Feature Nature | Transformed Range | Technical Justification |
| :--- | :--- | :--- | :--- |
{rat_table}

---

## 5. Artifacts and Model Deliverables

- **Fitted Preprocessor Object:** [`processed/awid2_filtered/preprocessing/preprocessor.joblib`](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/processed/awid2_filtered/preprocessing/preprocessor.joblib)
- **Fitted Parameters JSON:** [`processed/awid2_filtered/preprocessing/preprocessing_config.json`](file:///D:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/processed/awid2_filtered/preprocessing/preprocessing_config.json)
"""
    return md


if __name__ == "__main__":
    fit_preprocessing()
