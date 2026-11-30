"""
Phase 3.1 Controlled Experiments Suite
Executes systematic controlled experiments investigating:
1. Feature ablation (No Windows, No PHY, No Time Windows)
2. Training diversity (Multi-capture diverse normal training)
3. Alternative Isolation Forest hyperparameters (max_samples, n_estimators)
4. Robust thresholding calibrations (P99, P99.5, P99.9, MAD-based)
Preserves baseline model and logs all comparative metrics.
"""

import os
import sys
import time
import json
from typing import Dict, List, Any, Tuple, Optional
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.data.dataset_loader import AWID3DatasetLoader
from src.data.split_manager import AWID3SplitManager
from src.features.preprocessor import WiFiFeaturePreprocessor
from src.models.iforest_model import WiFiIsolationForest
from src.evaluation.metrics import WiFiAnomalyEvaluator

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"
REPORTS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase3"

def run_experiment(
    exp_id: str,
    exp_name: str,
    train_splits: List[Tuple[str, str]],
    val_splits: List[Tuple[str, str]],
    test_splits: List[Tuple[str, str]],
    feature_cols: Optional[List[str]] = None,
    n_estimators: int = 150,
    max_samples: int = 256,
    contamination: float = 0.01,
    target_fpr: float = 0.01,
    threshold_method: str = "percentile",  # "percentile" or "mad3" or "mad4"
    max_train_rows_per_file: Optional[int] = None,
    loader: Optional[AWID3DatasetLoader] = None
) -> Dict[str, Any]:
    print(f"\n{'='*75}\nRUNNING EXPERIMENT: {exp_id} - {exp_name}\n{'='*75}")
    t0 = time.time()

    if loader is None:
        loader = AWID3DatasetLoader(PROCESSED_ROOT)

    # 1. Load Training Data
    X_train_df, y_train, _ = loader.load_splits_collection(train_splits, max_rows_per_file=max_train_rows_per_file)
    if feature_cols is not None:
        X_train_df = X_train_df[feature_cols]

    # Preprocessor
    preprocessor = WiFiFeaturePreprocessor(scaling_method="robust")
    preprocessor.fit(X_train_df)
    X_train_scaled = preprocessor.transform(X_train_df)

    # 2. Fit Isolation Forest
    iforest = WiFiIsolationForest(
        n_estimators=n_estimators,
        max_samples=max_samples,
        contamination=contamination,
        random_state=42,
        n_jobs=-1
    )
    t_fit_start = time.time()
    iforest.fit(X_train_scaled)
    t_fit = time.time() - t_fit_start

    # 3. Load Validation Data & Calibrate Threshold
    X_val_df, y_val, _ = loader.load_splits_collection(val_splits, max_rows_per_file=max_train_rows_per_file)
    if feature_cols is not None:
        X_val_df = X_val_df[feature_cols]
    X_val_scaled = preprocessor.transform(X_val_df)
    scores_val = iforest.score_samples(X_val_scaled)

    if threshold_method == "percentile":
        pct = (1.0 - target_fpr) * 100.0
        calib_thresh = float(np.percentile(scores_val, pct))
    elif threshold_method == "mad3":
        from scipy.stats import median_abs_deviation
        med = float(np.median(scores_val))
        mad = float(median_abs_deviation(scores_val))
        calib_thresh = med + 3 * 1.4826 * mad
    elif threshold_method == "mad4":
        from scipy.stats import median_abs_deviation
        med = float(np.median(scores_val))
        mad = float(median_abs_deviation(scores_val))
        calib_thresh = med + 4 * 1.4826 * mad
    elif threshold_method == "p99.9":
        calib_thresh = float(np.percentile(scores_val, 99.9))
    else:
        calib_thresh = float(np.percentile(scores_val, 99.0))

    val_fpr_actual = float((scores_val >= calib_thresh).mean())
    print(f"[✓] Calibrated Threshold ({threshold_method}): {calib_thresh:.6f} (Val FPR: {val_fpr_actual*100:.2f}%)")

    # 4. Evaluate on Test Set
    X_test_df, y_test, _ = loader.load_splits_collection(test_splits)
    if feature_cols is not None:
        X_test_df = X_test_df[feature_cols]
    X_test_scaled = preprocessor.transform(X_test_df)

    t_inf_start = time.time()
    scores_test = iforest.score_samples(X_test_scaled)
    preds_test = (scores_test >= calib_thresh).astype(int)
    t_inf = time.time() - t_inf_start

    # Global Evaluation
    eval_res = WiFiAnomalyEvaluator.evaluate(
        y_true_labels=y_test,
        anomaly_scores=scores_test,
        binary_predictions=preds_test,
        threshold=calib_thresh,
        model_name=exp_name
    )

    # Per-File FPR on Test Set
    per_file_fpr = {}
    for cat, base in test_splits:
        X_f, y_f = loader.load_single_split(cat, base)
        if feature_cols is not None:
            X_f = X_f[feature_cols]
        s_f = iforest.score_samples(preprocessor.transform(X_f))
        p_f = (s_f >= calib_thresh).astype(int)

        norm_m = (y_f == 'Normal').values
        att_m = (y_f != 'Normal') & (y_f != 'Unlabelled').values

        fp = int((p_f[norm_m] == 1).sum()) if norm_m.sum() > 0 else 0
        tp = int((p_f[att_m] == 1).sum()) if att_m.sum() > 0 else 0
        f_fpr = fp / norm_m.sum() if norm_m.sum() > 0 else 0.0
        f_rec = tp / att_m.sum() if att_m.sum() > 0 else 0.0

        per_file_fpr[f"{cat}/{base}"] = {
            "normal_packets": int(norm_m.sum()),
            "false_positives": fp,
            "fpr": round(f_fpr, 4),
            "attack_packets": int(att_m.sum()),
            "true_positives": tp,
            "recall": round(f_rec, 4)
        }

    total_time = time.time() - t0
    m = eval_res["metrics"]
    print(f"[{exp_id}] Results: Precision={m['precision']*100:.2f}%, Recall={m['recall']*100:.2f}%, F1={m['f1_score']*100:.2f}%, FPR={m['false_positive_rate']*100:.2f}%, ROC-AUC={m['roc_auc']:.4f}")

    return {
        "exp_id": exp_id,
        "exp_name": exp_name,
        "features_count": len(feature_cols) if feature_cols is not None else 49,
        "train_rows": len(X_train_df),
        "val_rows": len(X_val_df),
        "test_rows": len(X_test_df),
        "threshold": round(calib_thresh, 6),
        "threshold_method": threshold_method,
        "val_fpr": round(val_fpr_actual, 4),
        "train_seconds": round(t_fit, 2),
        "inference_seconds": round(t_inf, 2),
        "total_seconds": round(total_time, 2),
        "metrics": eval_res["metrics"],
        "confusion_matrix": eval_res["confusion_matrix"],
        "per_attack_metrics": eval_res["per_attack_metrics"],
        "per_file_fpr": per_file_fpr
    }

def main():
    loader = AWID3DatasetLoader(PROCESSED_ROOT)
    split_mgr = AWID3SplitManager(PROCESSED_ROOT)
    splits = split_mgr.get_standard_baseline_splits()

    ALL_49_COLS = loader.expected_features

    # Feature subsets
    # Sub-Exp A: No Windows (Frame & Sequence only: 27 features)
    NO_WINDOWS_COLS = [c for c in ALL_49_COLS if not (c.startswith("win_") or c.startswith("time_"))]
    # Sub-Exp B: No PHY (Drop signal_dbm, datarate, frame_len: 46 features)
    NO_PHY_COLS = [c for c in ALL_49_COLS if c not in ["signal_dbm", "datarate", "frame_len"]]
    # Sub-Exp C: Drop physical signal & rate only (47 features)
    DROP_SIGNAL_RATE_COLS = [c for c in ALL_49_COLS if c not in ["signal_dbm", "datarate"]]
    # Sub-Exp D: Frame & Count Windows only (No Multi-Second Time Windows: 42 features)
    NO_TIME_WINDOWS_COLS = [c for c in ALL_49_COLS if not c.startswith("time_")]

    # Multi-capture diverse training set (12 categories)
    DIVERSE_TRAIN_SPLITS = [
        ("1.Deauth", "Deauth_0"),
        ("2.Disas", "Disas_0"),
        ("3.(Re)Assoc", "(Re)Assoc_0"),
        ("4.Rogue_AP", "RogueAP_0"),
        ("5.Krack", "Krack_0"),
        ("6.Kr00k", "Kr00k_0"),
        ("7.SSH", "SSH_0"),
        ("8.Botnet", "Botnet_0"),
        ("9.Malware", "Malware_0"),
        ("10.SQL_Injection", "SQL_Injection_0"),
        ("11.SSDP", "SSDP_0"),
        ("12.Evil_Twin", "Evil_Twin_0")
    ]
    DIVERSE_VAL_SPLITS = [
        ("1.Deauth", "Deauth_1"),
        ("2.Disas", "Disas_1"),
        ("3.(Re)Assoc", "(Re)Assoc_1"),
        ("4.Rogue_AP", "RogueAP_1"),
        ("5.Krack", "Krack_1"),
        ("6.Kr00k", "Kr00k_1"),
        ("7.SSH", "SSH_1"),
        ("8.Botnet", "Botnet_1"),
        ("9.Malware", "Malware_1"),
        ("10.SQL_Injection", "SQL_Injection_1"),
        ("11.SSDP", "SSDP_1"),
        ("12.Evil_Twin", "Evil_Twin_1")
    ]

    experiments = []

    # EXP 1: Baseline Reference
    e1 = run_experiment(
        exp_id="EXP_1_BASELINE",
        exp_name="Baseline Isolation Forest (49 features, 5 train captures, P99)",
        train_splits=splits["train"],
        val_splits=splits["validation"],
        test_splits=splits["test"],
        feature_cols=ALL_49_COLS,
        n_estimators=150,
        max_samples=256,
        target_fpr=0.01,
        threshold_method="percentile",
        loader=loader
    )
    experiments.append(e1)

    # EXP 2A: Feature Ablation - No Windows (27 features)
    e2a = run_experiment(
        exp_id="EXP_2A_NO_WINDOWS",
        exp_name="Ablation: No Windows (Frame & Sequence only, 27 features)",
        train_splits=splits["train"],
        val_splits=splits["validation"],
        test_splits=splits["test"],
        feature_cols=NO_WINDOWS_COLS,
        n_estimators=150,
        max_samples=256,
        target_fpr=0.01,
        threshold_method="percentile",
        loader=loader
    )
    experiments.append(e2a)

    # EXP 2B: Feature Ablation - Drop Signal & Datarate (47 features)
    e2b = run_experiment(
        exp_id="EXP_2B_DROP_PHY_SIGNAL",
        exp_name="Ablation: Drop Signal & Datarate (47 features)",
        train_splits=splits["train"],
        val_splits=splits["validation"],
        test_splits=splits["test"],
        feature_cols=DROP_SIGNAL_RATE_COLS,
        n_estimators=150,
        max_samples=256,
        target_fpr=0.01,
        threshold_method="percentile",
        loader=loader
    )
    experiments.append(e2b)

    # EXP 2C: Feature Ablation - No Time Windows (42 features)
    e2c = run_experiment(
        exp_id="EXP_2C_NO_TIME_WINDOWS",
        exp_name="Ablation: No Time Windows (Count windows only, 42 features)",
        train_splits=splits["train"],
        val_splits=splits["validation"],
        test_splits=splits["test"],
        feature_cols=NO_TIME_WINDOWS_COLS,
        n_estimators=150,
        max_samples=256,
        target_fpr=0.01,
        threshold_method="percentile",
        loader=loader
    )
    experiments.append(e2c)

    # EXP 3: Diverse Multi-Capture Training Set (12 categories)
    e3 = run_experiment(
        exp_id="EXP_3_DIVERSE_TRAINING",
        exp_name="Training Diversity: 12 Categories Normal Baseline (49 features, P99)",
        train_splits=DIVERSE_TRAIN_SPLITS,
        val_splits=DIVERSE_VAL_SPLITS,
        test_splits=splits["test"],
        feature_cols=ALL_49_COLS,
        n_estimators=150,
        max_samples=256,
        max_train_rows_per_file=25000,  # 12 x 25k = 300,000 diverse normal packets
        target_fpr=0.01,
        threshold_method="percentile",
        loader=loader
    )
    experiments.append(e3)

    # EXP 4A: Hyperparameter Tuning - Deeper Trees (max_samples=1024, 250 trees)
    e4a = run_experiment(
        exp_id="EXP_4A_DEEP_TREES",
        exp_name="Hyperparameters: max_samples=1024, n_estimators=250 (49 features)",
        train_splits=splits["train"],
        val_splits=splits["validation"],
        test_splits=splits["test"],
        feature_cols=ALL_49_COLS,
        n_estimators=250,
        max_samples=1024,
        target_fpr=0.01,
        threshold_method="percentile",
        loader=loader
    )
    experiments.append(e4a)

    # EXP 5A: Thresholding - P99.9 (0.1% Val FPR Target)
    e5a = run_experiment(
        exp_id="EXP_5A_CALIB_P99_9",
        exp_name="Threshold Calibration: P99.9 on Normal Validation (0.1% Target FPR)",
        train_splits=splits["train"],
        val_splits=splits["validation"],
        test_splits=splits["test"],
        feature_cols=ALL_49_COLS,
        n_estimators=150,
        max_samples=256,
        threshold_method="p99.9",
        loader=loader
    )
    experiments.append(e5a)

    # EXP 5B: Thresholding - Robust MAD3
    e5b = run_experiment(
        exp_id="EXP_5B_CALIB_MAD3",
        exp_name="Threshold Calibration: Median + 3*MAD on Normal Validation",
        train_splits=splits["train"],
        val_splits=splits["validation"],
        test_splits=splits["test"],
        feature_cols=ALL_49_COLS,
        n_estimators=150,
        max_samples=256,
        threshold_method="mad3",
        loader=loader
    )
    experiments.append(e5b)

    # Save comprehensive experiment results
    out_file = os.path.join(REPORTS_DIR, "phase3_1_experiment_results.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(experiments, f, indent=2)

    print(f"\n[✓] All 8 Controlled Experiments Completed. Results saved to: {out_file}")

if __name__ == "__main__":
    main()
