import os
import sys
import numpy as np
import pandas as pd
from scipy.stats import median_abs_deviation

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.data.dataset_loader import AWID3DatasetLoader
from src.features.preprocessor import WiFiFeaturePreprocessor
from src.models.iforest_model import WiFiIsolationForest

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"
MODELS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\models"

loader = AWID3DatasetLoader(PROCESSED_ROOT)
iforest = WiFiIsolationForest.load(os.path.join(MODELS_DIR, "iforest_baseline.joblib"))

# 1. Load Training and Validation Sets
splits_train = [
    ("1.Deauth", "Deauth_0"),
    ("2.Disas", "Disas_0"),
    ("4.Rogue_AP", "RogueAP_0"),
    ("5.Krack", "Krack_0"),
    ("12.Evil_Twin", "Evil_Twin_0")
]
splits_val = [
    ("1.Deauth", "Deauth_1"),
    ("2.Disas", "Disas_1"),
    ("4.Rogue_AP", "RogueAP_1"),
    ("5.Krack", "Krack_1"),
    ("12.Evil_Twin", "Evil_Twin_1")
]

X_train_df, _, _ = loader.load_splits_collection(splits_train)
X_val_df, _, _ = loader.load_splits_collection(splits_val)

preprocessor = WiFiFeaturePreprocessor(scaling_method="robust")
preprocessor.fit(X_train_df)

X_val_scaled = preprocessor.transform(X_val_df)
scores_val = iforest.score_samples(X_val_scaled)

print("=== 1. Validation Normal Score Distribution ===")
val_med = float(np.median(scores_val))
val_mad = float(median_abs_deviation(scores_val))
print(f"Validation Packets: {len(scores_val):,}")
print(f"Mean:   {scores_val.mean():.6f}")
print(f"Std:    {scores_val.std():.6f}")
print(f"Median: {val_med:.6f}")
print(f"MAD:    {val_mad:.6f}")
print("Percentiles:")
for p in [50, 75, 90, 95, 98, 99, 99.5, 99.9]:
    val_p = np.percentile(scores_val, p)
    print(f"  P{p:4.1f}: {val_p:.6f}")

print("\nRobust Thresholds on Normal Validation:")
for k in [2, 3, 4, 5]:
    r_thresh = val_med + k * 1.4826 * val_mad
    fpr_val = (scores_val >= r_thresh).mean()
    print(f"  Median + {k}*MAD = {r_thresh:.6f} (Validation FPR = {fpr_val*100:.3f}%)")

# 2. Check Threshold Stability across individual Normal Validation Files
print("\n=== 2. Threshold Stability Across Individual Normal Validation Files ===")
print(f"{'Category/Split':<25} | {'Mean Score':>12} | {'Median Score':>14} | {'99th Percentile':>16}")
print("-" * 75)
for cat, base in splits_val:
    X_v, _ = loader.load_single_split(cat, base)
    s_v = iforest.score_samples(preprocessor.transform(X_v))
    print(f"{cat+'/'+base:<25} | {s_v.mean():>12.6f} | {np.median(s_v):>14.6f} | {np.percentile(s_v, 99):>16.6f}")

# 3. Check Normal Calibration Split for Held-out Categories
print("\n=== 3. Per-Capture Normal Threshold for Held-out Categories (Using Split _0) ===")
print(f"{'Category':<22} | {'Calib Split':<18} | {'99th Pct Thresh':>16} | {'Median+3MAD':>14}")
print("-" * 78)
held_out_cats = [
    ("3.(Re)Assoc", "(Re)Assoc_0"),
    ("6.Kr00k", "Kr00k_0"),
    ("7.SSH", "SSH_0"),
    ("8.Botnet", "Botnet_0"),
    ("9.Malware", "Malware_0"),
    ("10.SQL_Injection", "SQL_Injection_0"),
    ("11.SSDP", "SSDP_0"),
    ("13.Website_spoofing", "Website_spoofing_8")
]
for cat, base in held_out_cats:
    X_c, y_c = loader.load_single_split(cat, base)
    s_c = iforest.score_samples(preprocessor.transform(X_c))
    p99_c = np.percentile(s_c, 99)
    med_c = np.median(s_c)
    mad_c = median_abs_deviation(s_c)
    r_c = med_c + 3 * 1.4826 * mad_c
    print(f"{cat:<22} | {base:<18} | {p99_c:>16.6f} | {r_c:>14.6f}")
