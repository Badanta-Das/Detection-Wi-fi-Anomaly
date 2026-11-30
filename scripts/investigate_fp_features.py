import os
import sys
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.data.dataset_loader import AWID3DatasetLoader
from src.features.preprocessor import WiFiFeaturePreprocessor
from src.models.iforest_model import WiFiIsolationForest

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"
MODELS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\models"

loader = AWID3DatasetLoader(PROCESSED_ROOT)
iforest = WiFiIsolationForest.load(os.path.join(MODELS_DIR, "iforest_baseline.joblib"))
thresh = iforest.threshold

splits = [
    ("1.Deauth", "Deauth_0"),
    ("2.Disas", "Disas_0"),
    ("4.Rogue_AP", "RogueAP_0"),
    ("5.Krack", "Krack_0"),
    ("12.Evil_Twin", "Evil_Twin_0")
]
X_train_df, _, _ = loader.load_splits_collection(splits)
preprocessor = WiFiFeaturePreprocessor(scaling_method="robust")
preprocessor.fit(X_train_df)

def inspect_fp_causes(cat, split_name, description):
    print(f"\n=======================================================")
    print(f"ANALYZING FP CAUSES FOR: {cat}/{split_name} ({description})")
    print(f"=======================================================")
    X_file, y_file = loader.load_single_split(cat, split_name)
    X_scaled = preprocessor.transform(X_file)
    scores = iforest.score_samples(X_scaled)
    preds = (scores >= thresh).astype(int)
    
    norm_mask = (y_file == 'Normal').values
    fp_mask = norm_mask & (preds == 1)
    tn_mask = norm_mask & (preds == 0)
    
    print(f"Total Normal: {norm_mask.sum():,} | FP: {fp_mask.sum():,} ({fp_mask.sum()/norm_mask.sum()*100:.2f}%) | TN: {tn_mask.sum():,}")
    
    if fp_mask.sum() == 0:
        print("No False Positives to analyze.")
        return
        
    X_fp = X_file[fp_mask]
    X_tn = X_file[tn_mask] if tn_mask.sum() > 0 else None
    
    # Compare mean feature values between FP and Training Normal
    diffs = []
    for col in X_file.columns:
        train_mean = float(X_train_df[col].mean())
        train_std = float(X_train_df[col].std()) if X_train_df[col].std() > 0 else 1.0
        fp_mean = float(X_fp[col].mean())
        
        # Standardized difference
        z_diff = abs(fp_mean - train_mean) / train_std
        diffs.append((col, z_diff, fp_mean, train_mean))
        
    diffs.sort(key=lambda x: x[1], reverse=True)
    
    print("\nTop 10 Features with Largest Deviation between FP Packets and Training Baseline:")
    print(f"{'Feature Name':<30} | {'Z-Deviation':>12} | {'FP Mean':>15} | {'Train Mean':>15}")
    print("-" * 80)
    for col, z, fp_m, tr_m in diffs[:10]:
        print(f"{col:<30} | {z:>12.2f} | {fp_m:>15.4f} | {tr_m:>15.4f}")

if __name__ == "__main__":
    # 1. Active Attack flood split
    inspect_fp_causes("1.Deauth", "Deauth_30", "Active Deauth Flood File")
    # 2. Active Disas flood split
    inspect_fp_causes("2.Disas", "Disas_34", "Active Disassociation Flood File")
    # 3. Held-out Pure Normal split
    inspect_fp_causes("10.SQL_Injection", "SQL_Injection_0", "Held-out Pure Normal File")
    # 4. Held-out Pure Normal split
    inspect_fp_causes("3.(Re)Assoc", "(Re)Assoc_0", "Held-out Pure Normal File")
