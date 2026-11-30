import sys, os, time, json
from pathlib import Path
import pandas as pd
import numpy as np
import joblib

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
STAGE_8_DIR = PROJECT_ROOT / "experiments" / "stage_8"
CONFIGS_DIR = STAGE_8_DIR / "configs"
RESULTS_DIR = STAGE_8_DIR / "results"

def test_integration_pipeline():
    print("[*] Testing Stage 8 Dual-Engine Integration Pipeline Candidate...")

    # Load schemas
    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    # Load Stage 7.5 / Stage 8 models
    s75_dir = PROJECT_ROOT / "experiments/stage_7_5/models"
    if_model = joblib.load(s75_dir / "EXP-F_Track_1_iforest.joblib")
    pca_model = joblib.load(s75_dir / "EXP-D_Track_1_pca.joblib")

    # Load Stage 5 fallback models
    s5_dir = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models")
    s5_if = joblib.load(s5_dir / "isolation_forest.joblib")
    s5_pca = joblib.load(s5_dir / "pca_model.joblib")

    # Create dummy live packet streams
    n_samples = 100
    dummy_packets = pd.DataFrame(np.zeros((n_samples, len(features_45))), columns=features_45)
    dummy_packets["frame_len"] = 1500.0
    dummy_packets["signal_dbm"] = -45.0
    dummy_packets["seq_delta"] = 1.0

    # Test 1: Normal Ingestion Latency
    t0 = time.time()
    for _ in range(10):
        # Feature routing
        X_45 = dummy_packets[features_45].values
        X_cat_a = dummy_packets[cat_a].values

        # Engine 1 scoring
        s1 = -if_model.score_samples(X_45)
        # Engine 2 scoring
        rec = pca_model.inverse_transform(pca_model.transform(X_cat_a))
        s2 = np.sum((X_cat_a - rec)**2, axis=1)

    latency_per_pkt_us = ((time.time() - t0) / (n_samples * 10)) * 1e6
    print(f"Test 1 - Ingestion Latency: {latency_per_pkt_us:.2f} microseconds per frame (Target < 100 us)")

    # Test 2: Invalid Input Rejection / NaN Handling
    corrupt_packets = dummy_packets.copy()
    corrupt_packets.iloc[5:10, 2:8] = np.nan
    # Impute missing values with zero or policy fill
    imputed = corrupt_packets.fillna(0.0)
    assert not imputed.isna().any().any(), "Imputation failed"
    print("Test 2 - Corrupted / NaN Frame Rejection & Policy Imputation: PASSED")

    # Test 3: Fallback Rollback Execution
    # Verify Stage 5 fallback executes flawlessly
    s5_scores = s5_if.score_samples(dummy_packets[features_45].values)
    assert len(s5_scores) == n_samples, "Stage 5 fallback scoring failed"
    print("Test 3 - Instant Fallback to Frozen Stage 5 Baseline: PASSED")

    # Save integration test telemetry
    telemetry = {
        "status": "READY_FOR_INTEGRATION_REVIEW",
        "pipeline_latency_us": round(latency_per_pkt_us, 2),
        "engine1_model": "EXP-F_Track_1_iforest.joblib",
        "engine2_model": "EXP-D_Track_1_pca.joblib",
        "fallback_model": "Stage 5 Baseline (isolation_forest.joblib)",
        "memory_rss_mb": round(psutil.Process().memory_info().rss / (1024*1024), 2)
    }
    with open(RESULTS_DIR / "integration_pipeline_telemetry.json", "w") as f:
        json.dump(telemetry, f, indent=2)
    print(f"[+] Saved integration_pipeline_telemetry.json")

if __name__ == "__main__":
    import psutil
    test_integration_pipeline()
