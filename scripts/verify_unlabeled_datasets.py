import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

import pandas as pd
import joblib
from src.dashboard.state_manager import DashboardStateManager
from src.models.iforest_model import WiFiIsolationForest
from src.evaluation.metrics import WiFiAnomalyEvaluator
from src.streaming.streaming_feature_engine import StreamingFeatureEngine

target_dir = r"D:\Study\Unsupervised Learning\Datasets for testing"
dsm = DashboardStateManager()
sfe = StreamingFeatureEngine()

test_files = [
    "unlabeled_dataset.csv",
    "awid3_unlabeled_benchmark_49feat.csv",
    "awid3_unlabeled_benchmark_42feat.csv",
    "awid3_unlabeled_extended_5k.csv",
    "awid3_unlabeled_multi_attack_10k.csv"
]

print("--- DATASET INSPECTION TEST ---")
for tf in test_files:
    p = os.path.join(target_dir, tf)
    insp = dsm.inspect_dataset_file(p, tf)
    print(f"{tf:<36} | Schema: {insp['schema_type']:<9} | Compatible: {insp['is_compatible']} | HasLabels: {insp['has_labels']} | Rows: {insp['row_count']}")

print("\n--- MODEL INFERENCE ON UNLABELED DATASET ---")
df = pd.read_csv(os.path.join(target_dir, "unlabeled_dataset.csv"))
model = WiFiIsolationForest.load("models/iforest_42feat.joblib")
scaler = joblib.load("models/preprocessor_42feat.joblib")

scaled = scaler.transform(df[sfe.level_a_columns].values)
scores = model.score_samples(scaled)
preds = (scores >= model.threshold).astype(int)

eval_res = WiFiAnomalyEvaluator.evaluate(
    y_true_labels=None,
    anomaly_scores=scores,
    binary_predictions=preds,
    threshold=model.threshold,
    model_name="AWID3_IForest_42feat",
    pipeline_type="LEVEL_A"
)

print("Evaluation Succeeded!")
print(f"Total records: {eval_res['total_records']}")
print(f"Anomaly count: {eval_res['anomaly_count']} ({eval_res['anomaly_pct']}%)")
print(f"Score Mean: {eval_res['score_statistics']['mean_score']:.4f}")
print(f"Score Median (P50): {eval_res['score_statistics']['p50']:.4f}")
print(f"Score Min: {eval_res['score_statistics']['min_score']:.4f}")
print(f"Score Max: {eval_res['score_statistics']['max_score']:.4f}")
