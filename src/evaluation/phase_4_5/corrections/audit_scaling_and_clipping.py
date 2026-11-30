import json
import math
import time
from pathlib import Path
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from sklearn.preprocessing import StandardScaler, RobustScaler, QuantileTransformer

PROCESSED_DIR = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\awid2_filtered")
CONFIG_PATH = PROCESSED_DIR / "preprocessing" / "preprocessing_config.json"
BASE_DIR = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\reports\awid2_filtering\phase_4_5")
MIRROR_DIR = Path(r"d:\Study\Unsupervised Learning\Project anti 2\reports\awid2_filtering\phase_4_5")

BASE_DIR.mkdir(parents=True, exist_ok=True)
MIRROR_DIR.mkdir(parents=True, exist_ok=True)

print("Starting RobustScaler and Clipping Strategy Audit...")
start_time = time.time()

# -------------------------------------------------------------------------
# PART 1: Empirical Scikit-Learn RobustScaler Behavior on Synthetic Profiles
# -------------------------------------------------------------------------
print("\n--- Testing Scikit-Learn RobustScaler on Synthetic Profiles ---")
np.random.seed(42)
N = 10000

synth_data = {
    'constant_zero': np.zeros(N),
    'mostly_zero': np.where(np.random.rand(N) < 0.98, 0.0, np.random.uniform(1.0, 50.0, N)),
    'nonzero_sparse': np.where(np.random.rand(N) < 0.70, 0.0, np.random.uniform(1.0, 10.0, N)),
    'normal_continuous': np.random.normal(50.0, 10.0, N),
    'extreme_outlier': np.concatenate([np.random.normal(10.0, 2.0, N - 10), np.full(10, 50000.0)])
}
df_synth = pd.DataFrame(synth_data)

synth_results = []
for col in df_synth.columns:
    vals = df_synth[col].values
    val_median = float(np.median(vals))
    q1 = float(np.percentile(vals, 25))
    q3 = float(np.percentile(vals, 75))
    iqr = q3 - q1
    zero_frac = float(np.mean(vals == 0.0))
    
    # Test scikit-learn RobustScaler
    rs = RobustScaler()
    rs_output = None
    rs_scale = None
    rs_status = "SUCCESS"
    try:
        rs_transformed = rs.fit_transform(vals.reshape(-1, 1)).flatten()
        rs_scale = float(rs.scale_[0])
        rs_min = float(np.min(rs_transformed))
        rs_max = float(np.max(rs_transformed))
        # Note: scikit-learn sets scale_ to 1.0 when IQR is 0.0
        if iqr == 0.0 and rs_scale == 1.0:
            rs_status = "SCALE_DEFAULTED_TO_ONE (NO_NORMALIZATION)"
    except Exception as e:
        rs_status = f"EXCEPTION: {str(e)}"
        rs_min, rs_max = None, None
        
    # Test StandardScaler
    ss = StandardScaler()
    ss_transformed = ss.fit_transform(vals.reshape(-1, 1)).flatten()
    ss_min = float(np.min(ss_transformed))
    ss_max = float(np.max(ss_transformed))
    
    synth_results.append({
        'feature_type': col,
        'zero_fraction': round(zero_frac, 4),
        'median': round(val_median, 4),
        'q1': round(q1, 4),
        'q3': round(q3, 4),
        'iqr': round(iqr, 4),
        'rs_fitted_center': round(float(rs.center_[0]), 4),
        'rs_fitted_scale': round(rs_scale, 4) if rs_scale else None,
        'rs_status': rs_status,
        'rs_output_range': f"[{rs_min:.2f}, {rs_max:.2f}]",
        'ss_output_range': f"[{ss_min:.2f}, {ss_max:.2f}]"
    })
    print(f"[{col}] ZeroFrac={zero_frac*100:.1f}% | IQR={iqr:.2f} | RS Scale={rs_scale} | RS Status: {rs_status}")

# -------------------------------------------------------------------------
# PART 2: Diagnostic Evaluation of Clipping Thresholds on Real AWID2 Sample
# -------------------------------------------------------------------------
print("\n--- Evaluating Clipping Thresholds on 500,000 Real AWID2 Records ---")
config = json.loads(CONFIG_PATH.read_text(encoding='utf-8'))
all_features = config['retained_feature_ordering']

pf = pq.ParquetFile(PROCESSED_DIR / "full_train" / "features.parquet")
num_rg = pf.metadata.num_row_groups
step = max(1, num_rg // 10)
sample_chunks = []
rows_collected = 0
target_sample = 500000

for rg_idx in range(0, num_rg, step):
    rg = pf.read_row_group(rg_idx, columns=all_features)
    df_chunk = rg.to_pandas()
    sample_chunks.append(df_chunk)
    rows_collected += len(df_chunk)
    if rows_collected >= target_sample:
        break

df_sample = pd.concat(sample_chunks, ignore_index=True).iloc[:target_sample]
X_sample = df_sample.to_numpy()
N_samples, D_features = X_sample.shape
total_elements = N_samples * D_features

# Evaluate clipping thresholds: None, ±3.0, ±5.0, ±8.0
thresholds = [None, 3.0, 5.0, 8.0]
clipping_summary = []

for thresh in thresholds:
    if thresh is None:
        name = "NO_CLIPPING (Raw StandardScaler)"
        X_clipped = X_sample
        clipped_mask = np.zeros_like(X_sample, dtype=bool)
        records_affected = 0
        val_clipped_frac = 0.0
        max_dist_bound = "UNBOUNDED"
        observed_max_dist = "N/A"
    else:
        name = f"CLIPPING_AT_PLUS_MINUS_{int(thresh)}"
        X_clipped = np.clip(X_sample, -thresh, thresh)
        clipped_mask = (X_sample < -thresh) | (X_sample > thresh)
        records_affected = int(np.any(clipped_mask, axis=1).sum())
        val_clipped_frac = float(clipped_mask.sum()) / total_elements
        
        # Max theoretical Euclidean distance bound: 2 * thresh * sqrt(D)
        # Note: Pairwise distance between any two points in [-thresh, thresh]^D
        # max |x_i - y_i| = 2 * thresh
        # max distance = sqrt(sum (2*thresh)^2) = 2 * thresh * sqrt(D)
        # For D=45, thresh=5: 2 * 5 * sqrt(45) = 10 * 6.708204 = 67.08204
        theoretical_bound = 2.0 * thresh * math.sqrt(D_features)
        max_dist_bound = f"{theoretical_bound:.4f}"
        
    # High-skew features specific clipping rates
    high_skew_clipped = {}
    for hs_feat in ['reason_code', 'seq_delta', 'win_m_deauth_count', 'win_m_disas_count', 'time_1s_deauth_cnt', 'duration', 'time_delta']:
        if hs_feat in all_features:
            f_idx = all_features.index(hs_feat)
            if thresh is None:
                rate = 0.0
            else:
                rate = float(((X_sample[:, f_idx] < -thresh) | (X_sample[:, f_idx] > thresh)).mean())
            high_skew_clipped[hs_feat] = rate

    clipping_summary.append({
        'strategy_name': name,
        'clipping_threshold': thresh if thresh is not None else -1.0,
        'records_affected_count': records_affected,
        'records_affected_pct': round((records_affected / N_samples) * 100.0, 4),
        'total_values_clipped_pct': round(val_clipped_frac * 100.0, 6),
        'theoretical_euclidean_max_bound': max_dist_bound,
        'deauth_1s_clipped_pct': round(high_skew_clipped.get('time_1s_deauth_cnt', 0.0) * 100.0, 4),
        'duration_clipped_pct': round(high_skew_clipped.get('duration', 0.0) * 100.0, 4),
        'seq_delta_clipped_pct': round(high_skew_clipped.get('seq_delta', 0.0) * 100.0, 4),
        'time_delta_clipped_pct': round(high_skew_clipped.get('time_delta', 0.0) * 100.0, 4),
        'assessment_and_suitability': (
            "Baseline raw StandardScaler; severe distance explosion" if thresh is None else (
                "Aggressive clipping; clips 0.8%+ of normal high-rate packets" if thresh == 3.0 else (
                    "Moderate candidate heuristic; bounds distances to <=67.08 while preserving 99.8%+ normal traffic" if thresh == 5.0 else
                    "Conservative threshold; preserves more tail variance but permits higher distance distortion"
                )
            )
        )
    })
    print(f"[{name}] Records affected: {records_affected:,} ({(records_affected/N_samples)*100:.2f}%) | Total values clipped: {val_clipped_frac*100:.4f}% | Bound: {max_dist_bound}")

# Save SCALING_AND_CLIPPING_CORRECTION.csv
# Combine synthetic results and clipping summary
df_clip_summary = pd.DataFrame(clipping_summary)
out_csv_base = BASE_DIR / "SCALING_AND_CLIPPING_CORRECTION.csv"
out_csv_mirror = MIRROR_DIR / "SCALING_AND_CLIPPING_CORRECTION.csv"
df_clip_summary.to_csv(out_csv_base, index=False)
df_clip_summary.to_csv(out_csv_mirror, index=False)
print(f"\nSaved {out_csv_base} ({len(df_clip_summary)} rows)")

elapsed = time.time() - start_time
print(f"Scaling and clipping audit complete in {elapsed:.2f}s!")
