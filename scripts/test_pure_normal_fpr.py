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

# Load baseline model and preprocessor
loader = AWID3DatasetLoader(PROCESSED_ROOT)
iforest = WiFiIsolationForest.load(os.path.join(MODELS_DIR, "iforest_baseline.joblib"))
thresh = iforest.threshold

# Fit preprocessor on training data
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

# Pure normal files from HELD-OUT categories (categories with ZERO files in training or validation)
held_out_normal_splits = [
    ("3.(Re)Assoc", "(Re)Assoc_0"),
    ("6.Kr00k", "Kr00k_0"),
    ("7.SSH", "SSH_0"),
    ("8.Botnet", "Botnet_0"),
    ("9.Malware", "Malware_0"),
    ("10.SQL_Injection", "SQL_Injection_0"),
    ("11.SSDP", "SSDP_0"),
    ("13.Website_spoofing", "Website_spoofing_8")
]

print("=== Evaluating Baseline Model on HELD-OUT PURE NORMAL Files ===")
print("(Files from categories that were NEVER seen during training/validation and have 0 attacks)\n")
print(f"{'Category':<22} | {'Split':<20} | {'Total Rows':>10} | {'Normal':>10} | {'FP Count':>10} | {'FPR':>10}")
print("-" * 92)

for cat, base in held_out_normal_splits:
    X_file, y_file = loader.load_single_split(cat, base)
    X_scaled = preprocessor.transform(X_file)
    scores = iforest.score_samples(X_scaled)
    preds = (scores >= thresh).astype(int)
    
    n_norm = int((y_file == 'Normal').sum())
    fp = int((preds[y_file == 'Normal'] == 1).sum())
    fpr = fp / n_norm if n_norm > 0 else 0.0
    
    print(f"{cat:<22} | {base:<20} | {len(X_file):>10,} | {n_norm:>10,} | {fp:>10,} | {fpr*100:>9.2f}%")
