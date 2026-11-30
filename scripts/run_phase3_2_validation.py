"""
Master Script: Phase 3.2 Validation & Dual-Level Architecture Design
Executes:
1. Multi-split validation of 42-feature Isolation Forest.
2. Sample size scaling analysis (50k to 500k).
3. LOF comparison on 42 features.
4. Channel-level anomaly detector on 7 time-based features.
5. Dual-level architecture evaluation (Packet + Channel Contextual Arbitration).
Saves comprehensive results to reports/phase3/phase3_2_results.json.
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
from src.models.lof_model import WiFiLocalOutlierFactor
from src.models.channel_detector import WiFiChannelAnomalyDetector, CHANNEL_7_FEATURES
from src.models.dual_detector import WiFiDualLevelDetector
from src.evaluation.metrics import WiFiAnomalyEvaluator

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"
REPORTS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase3"
MODELS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\models"


def main():
    print("=" * 85)
    print("PHASE 3.2: 42-FEATURE VALIDATION & DUAL-LEVEL DETECTION EXPERIMENTS")
    print("=" * 85)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(MODELS_DIR, exist_ok=True)

    loader = AWID3DatasetLoader(PROCESSED_ROOT)
    split_mgr = AWID3SplitManager(PROCESSED_ROOT)
    standard_splits = split_mgr.get_standard_baseline_splits()

    ALL_49_COLS = loader.expected_features
    COLS_42 = [c for c in ALL_49_COLS if c not in CHANNEL_7_FEATURES]
    COLS_7 = CHANNEL_7_FEATURES

    print(f"Features in Level A (Packet Model): {len(COLS_42)} features")
    print(f"Features in Level B (Channel Model): {len(COLS_7)} features")

    results_bundle = {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "multi_split_validation": {},
        "sample_size_scaling": {},
        "lof_42_comparison": {},
        "channel_detector_evaluation": {},
        "dual_level_evaluation": {}
    }

    # =========================================================================
    # PART 1: MULTI-SPLIT VALIDATION OF 42-FEATURE ISOLATION FOREST
    # =========================================================================
    print("\n" + "=" * 80)
    print("PART 1: MULTI-SPLIT VALIDATION (42-FEATURE ISOLATION FOREST)")
    print("=" * 80)

    # Split 1: Canonical Baseline Splits (splits _0 for train, _1 for val)
    split_configs = {
        "Split_1_Canonical": {
            "name": "Canonical Splits (splits _0 train, _1 val)",
            "train": standard_splits["train"],
            "val": standard_splits["validation"],
            "test": standard_splits["test"],
            "max_train_rows": None
        },
        "Split_2_Rotated": {
            "name": "Rotated Normal Splits (splits _2 train, _3 val)",
            "train": [
                ("1.Deauth", "Deauth_2"),
                ("2.Disas", "Disas_2"),
                ("4.Rogue_AP", "RogueAP_2"),
                ("5.Krack", "Krack_2"),
                ("12.Evil_Twin", "Evil_Twin_2")
            ],
            "val": [
                ("1.Deauth", "Deauth_3"),
                ("2.Disas", "Disas_3"),
                ("4.Rogue_AP", "RogueAP_3"),
                ("5.Krack", "Krack_3"),
                ("12.Evil_Twin", "Evil_Twin_3")
            ],
            "test": standard_splits["test"],
            "max_train_rows": None
        },
        "Split_3_Diverse12": {
            "name": "Broad Diversity 12-Category Splits (splits _0 train, _1 val)",
            "train": [
                ("1.Deauth", "Deauth_0"), ("2.Disas", "Disas_0"), ("3.(Re)Assoc", "(Re)Assoc_0"),
                ("4.Rogue_AP", "RogueAP_0"), ("5.Krack", "Krack_0"), ("6.Kr00k", "Kr00k_0"),
                ("7.SSH", "SSH_0"), ("8.Botnet", "Botnet_0"), ("9.Malware", "Malware_0"),
                ("10.SQL_Injection", "SQL_Injection_0"), ("11.SSDP", "SSDP_0"), ("12.Evil_Twin", "Evil_Twin_0")
            ],
            "val": [
                ("1.Deauth", "Deauth_1"), ("2.Disas", "Disas_1"), ("3.(Re)Assoc", "(Re)Assoc_1"),
                ("4.Rogue_AP", "RogueAP_1"), ("5.Krack", "Krack_1"), ("6.Kr00k", "Kr00k_1"),
                ("7.SSH", "SSH_1"), ("8.Botnet", "Botnet_1"), ("9.Malware", "Malware_1"),
                ("10.SQL_Injection", "SQL_Injection_1"), ("11.SSDP", "SSDP_1"), ("12.Evil_Twin", "Evil_Twin_1")
            ],
            "test": standard_splits["test"],
            "max_train_rows": 25000  # 12 x 25k = 300,000 rows
        }
    }

    # Pre-load Test Set (650k rows) once to save I/O
    print("[*] Pre-loading Test Set (650,000 rows across 13 categories)...")
    t_load_test = time.time()
    X_test_all, y_test_all, _ = loader.load_splits_collection(standard_splits["test"])
    print(f"[✓] Test Set loaded in {time.time()-t_load_test:.2f}s")

    for s_id, s_info in split_configs.items():
        print(f"\n--- Testing Split: {s_info['name']} ---")
        X_tr, _, _ = loader.load_splits_collection(s_info["train"], max_rows_per_file=s_info["max_train_rows"])
        X_tr_42 = X_tr[COLS_42]

        prep = WiFiFeaturePreprocessor(scaling_method="robust")
        prep.fit(X_tr_42)
        X_tr_sc = prep.transform(X_tr_42)

        if_mod = WiFiIsolationForest(n_estimators=150, max_samples=256, contamination=0.01, random_state=42)
        t_fit = time.time()
        if_mod.fit(X_tr_sc)
        fit_sec = time.time() - t_fit

        # Val
        X_va, _, _ = loader.load_splits_collection(s_info["val"], max_rows_per_file=s_info["max_train_rows"])
        X_va_42 = X_va[COLS_42]
        X_va_sc = prep.transform(X_va_42)
        thresh = if_mod.calibrate_threshold_on_validation(X_va_sc, target_false_positive_rate=0.01)

        # Test
        X_te_42 = X_test_all[COLS_42]
        X_te_sc = prep.transform(X_te_42)
        scores_te = if_mod.score_samples(X_te_sc)
        preds_te = (scores_te >= thresh).astype(int)

        eval_res = WiFiAnomalyEvaluator.evaluate(
            y_true_labels=y_test_all,
            anomaly_scores=scores_te,
            binary_predictions=preds_te,
            threshold=thresh,
            model_name=f"IF_42_{s_id}"
        )

        m = eval_res["metrics"]
        print(f"    Precision={m['precision']*100:.2f}%, Recall={m['recall']*100:.2f}%, F1={m['f1_score']*100:.2f}%, FPR={m['false_positive_rate']*100:.2f}%, ROC-AUC={m['roc_auc']:.4f}")

        results_bundle["multi_split_validation"][s_id] = {
            "name": s_info["name"],
            "train_rows": len(X_tr_42),
            "val_rows": len(X_va_42),
            "calibrated_threshold": round(thresh, 6),
            "train_seconds": round(fit_sec, 2),
            "metrics": m,
            "confusion_matrix": eval_res["confusion_matrix"],
            "per_attack_metrics": eval_res["per_attack_metrics"]
        }

    # =========================================================================
    # PART 2: TRAINING SAMPLE SIZE SCALING ANALYSIS (42 FEATURES)
    # =========================================================================
    print("\n" + "=" * 80)
    print("PART 2: TRAINING SAMPLE SIZE SCALING (50k to 500k rows)")
    print("=" * 80)

    # 10 pure normal files available for scaling
    all_normal_train_splits = [
        ("1.Deauth", "Deauth_0"), ("2.Disas", "Disas_0"), ("4.Rogue_AP", "RogueAP_0"),
        ("5.Krack", "Krack_0"), ("12.Evil_Twin", "Evil_Twin_0"), ("1.Deauth", "Deauth_2"),
        ("2.Disas", "Disas_2"), ("4.Rogue_AP", "RogueAP_2"), ("5.Krack", "Krack_2"),
        ("12.Evil_Twin", "Evil_Twin_2")
    ]
    val_scale_splits = standard_splits["validation"]

    sample_sizes = [50000, 100000, 250000, 500000]
    X_norm_large, _, _ = loader.load_splits_collection(all_normal_train_splits)
    X_norm_large_42 = X_norm_large[COLS_42]

    # Pre-load validation scaled
    prep_canonical = WiFiFeaturePreprocessor(scaling_method="robust")
    prep_canonical.fit(X_norm_large_42.iloc[:250000])

    X_val_large, _, _ = loader.load_splits_collection(val_scale_splits)
    X_val_sc = prep_canonical.transform(X_val_large[COLS_42])
    X_te_sc_canonical = prep_canonical.transform(X_test_all[COLS_42])

    for n_samples in sample_sizes:
        print(f"\n--- Training Sample Size: {n_samples:,} rows ---")
        X_sub = X_norm_large_42.iloc[:n_samples]
        X_sub_sc = prep_canonical.transform(X_sub)

        if_scale = WiFiIsolationForest(n_estimators=150, max_samples=256, contamination=0.01, random_state=42)
        t_tr = time.time()
        if_scale.fit(X_sub_sc)
        tr_sec = time.time() - t_tr

        thresh_sc = if_scale.calibrate_threshold_on_validation(X_val_sc, target_false_positive_rate=0.01)

        t_inf = time.time()
        s_te = if_scale.score_samples(X_te_sc_canonical)
        p_te = (s_te >= thresh_sc).astype(int)
        inf_sec = time.time() - t_inf

        eval_sc = WiFiAnomalyEvaluator.evaluate(
            y_true_labels=y_test_all,
            anomaly_scores=s_te,
            binary_predictions=p_te,
            threshold=thresh_sc,
            model_name=f"IF_42_N{n_samples}"
        )

        m = eval_sc["metrics"]
        print(f"    N={n_samples:,} | Train Time={tr_sec:.2f}s | Inf Throughput={len(X_test_all)/inf_sec:,.0f} pkts/s | Precision={m['precision']*100:.2f}%, Recall={m['recall']*100:.2f}%, F1={m['f1_score']*100:.2f}%, FPR={m['false_positive_rate']*100:.2f}%")

        results_bundle["sample_size_scaling"][f"N_{n_samples}"] = {
            "n_samples": n_samples,
            "train_seconds": round(tr_sec, 2),
            "inference_seconds": round(inf_sec, 2),
            "throughput_pkts_per_sec": round(len(X_test_all) / inf_sec, 1),
            "threshold": round(thresh_sc, 6),
            "metrics": m
        }

    # =========================================================================
    # PART 3: LOF ON 42 FEATURES (COMPARISON MODEL)
    # =========================================================================
    print("\n" + "=" * 80)
    print("PART 3: LOCAL OUTLIER FACTOR (LOF) ON 42 FEATURES")
    print("=" * 80)
    np.random.seed(42)
    lof_indices = np.random.choice(250000, size=15000, replace=False)
    X_train_lof_42 = prep_canonical.transform(X_norm_large_42.iloc[lof_indices])

    lof_42 = WiFiLocalOutlierFactor(n_neighbors=20, contamination=0.01, metric="euclidean", n_jobs=-1)
    t_lof_tr = time.time()
    lof_42.fit(X_train_lof_42)
    lof_tr_sec = time.time() - t_lof_tr
    print(f"[✓] LOF (42 features) fitted in {lof_tr_sec:.2f}s")

    # Calibrate on val sample
    val_indices = np.random.choice(len(X_val_sc), size=10000, replace=False)
    thresh_lof_42 = lof_42.calibrate_threshold_on_validation(X_val_sc[val_indices], target_false_positive_rate=0.01)
    print(f"[✓] Calibrated LOF (42 features) Threshold: {thresh_lof_42:.6f}")

    # Chunked inference on test
    lof_scores_list = []
    chunk_size = 50000
    for s_i in range(0, len(X_te_sc_canonical), chunk_size):
        e_i = min(s_i + chunk_size, len(X_te_sc_canonical))
        s_c = lof_42.score_samples(X_te_sc_canonical[s_i:e_i])
        lof_scores_list.append(s_c)

    lof_scores_42 = np.concatenate(lof_scores_list)
    lof_preds_42 = (lof_scores_42 >= thresh_lof_42).astype(int)

    eval_lof_42 = WiFiAnomalyEvaluator.evaluate(
        y_true_labels=y_test_all,
        anomaly_scores=lof_scores_42,
        binary_predictions=lof_preds_42,
        threshold=thresh_lof_42,
        model_name="LOF_42_Features"
    )
    m_lof = eval_lof_42["metrics"]
    print(f"    LOF 42-Feature Results: Precision={m_lof['precision']*100:.2f}%, Recall={m_lof['recall']*100:.2f}%, F1={m_lof['f1_score']*100:.2f}%, FPR={m_lof['false_positive_rate']*100:.2f}%, ROC-AUC={m_lof['roc_auc']:.4f}")

    results_bundle["lof_42_comparison"] = {
        "metrics": m_lof,
        "confusion_matrix": eval_lof_42["confusion_matrix"],
        "per_attack_metrics": eval_lof_42["per_attack_metrics"]
    }

    # =========================================================================
    # PART 4: CHANNEL-LEVEL ANOMALY DETECTOR (7 TIME-BASED FEATURES)
    # =========================================================================
    print("\n" + "=" * 80)
    print("PART 4: CHANNEL-LEVEL ANOMALY DETECTION (7 TIME-BASED FEATURES)")
    print("=" * 80)

    # Train channel detector on pure normal baseline traffic (250k)
    X_train_full_df, _, _ = loader.load_splits_collection(standard_splits["train"])
    X_val_full_df, _, _ = loader.load_splits_collection(standard_splits["validation"])

    prep_chan = WiFiFeaturePreprocessor(scaling_method="robust")
    prep_chan.fit(X_train_full_df[COLS_7])

    X_tr_chan_sc = prep_chan.transform(X_train_full_df[COLS_7])
    X_va_chan_sc = prep_chan.transform(X_val_full_df[COLS_7])

    chan_detector = WiFiChannelAnomalyDetector(n_estimators=100, contamination=0.01, random_state=42)
    t_ch_tr = time.time()
    chan_detector.fit(X_tr_chan_sc)
    ch_tr_sec = time.time() - t_ch_tr

    thresh_chan = chan_detector.calibrate_threshold(X_va_chan_sc, target_fpr=0.01)
    print(f"[✓] Channel Detector fitted in {ch_tr_sec:.2f}s. Calibrated Alert Threshold: {thresh_chan:.6f}")

    # Evaluate Channel States on Test Splits
    chan_model_path = os.path.join(MODELS_DIR, "channel_detector_7feat.joblib")
    chan_detector.save(chan_model_path)
    print(f"[✓] Saved Channel Detector model to: {chan_model_path}")

    # Test Channel States on each of the 13 test files
    channel_eval_per_file = {}
    print(f"\n{'Category/Split':<35} | {'Total Frames':>12} | {'Disrupted %':>12} | {'Dominant State':<22}")
    print("-" * 88)

    for cat, base in standard_splits["test"]:
        X_f, y_f = loader.load_single_split(cat, base)
        X_f_chan_sc = prep_chan.transform(X_f[COLS_7])
        c_states = chan_detector.detect_channel_state(X_f_chan_sc, raw_channel_df=X_f[COLS_7])

        disrupted_count = sum(1 for s in c_states if s["is_channel_disrupted"])
        pct_disrupted = (disrupted_count / len(X_f)) * 100.0

        state_counts = {}
        for s in c_states:
            st = s["channel_state"]
            state_counts[st] = state_counts.get(st, 0) + 1

        dom_state = max(state_counts.items(), key=lambda x: x[1])[0]

        channel_eval_per_file[f"{cat}/{base}"] = {
            "total_frames": len(X_f),
            "disrupted_frames": disrupted_count,
            "disrupted_percent": round(pct_disrupted, 2),
            "dominant_state": dom_state,
            "state_distribution": state_counts
        }

        print(f"{cat+'/'+base:<35} | {len(X_f):>12,} | {pct_disrupted:>11.2f}% | {dom_state:<22}")

    results_bundle["channel_detector_evaluation"] = {
        "channel_threshold": round(thresh_chan, 6),
        "per_file_channel_status": channel_eval_per_file
    }

    # =========================================================================
    # PART 5: DUAL-LEVEL ARCHITECTURE EVALUATION
    # =========================================================================
    print("\n" + "=" * 80)
    print("PART 5: DUAL-LEVEL SYSTEM EVALUATION (CONTEXTUAL ARBITRATION)")
    print("=" * 80)

    # Instantiate Level A (Isolation Forest 42 features)
    if_42_canonical = WiFiIsolationForest(n_estimators=150, max_samples=256, contamination=0.01, random_state=42)
    if_42_canonical.fit(prep_canonical.transform(X_norm_large_42.iloc[:250000]))
    thresh_42 = if_42_canonical.calibrate_threshold_on_validation(X_val_sc, target_false_positive_rate=0.01)

    dual_system = WiFiDualLevelDetector(
        packet_model=if_42_canonical,
        channel_model=chan_detector,
        feature_cols_42=COLS_42
    )

    X_te_chan_sc = prep_chan.transform(X_test_all[COLS_7])
    dual_output = dual_system.predict_dual_level(
        X_df=X_test_all,
        scaled_X_42=X_te_sc_canonical,
        scaled_X_7=X_te_chan_sc
    )

    is_attack_alert = dual_output["is_attack_alert"]
    is_victim_degraded = dual_output["is_victim_degraded"]

    print(f"Total Test Packets: {len(X_test_all):,}")
    print(f"Total Channel Flood Frames Active: {dual_output['channel_flood_count']:,} ({dual_output['channel_flood_count']/len(X_test_all)*100:.1f}%)")
    print(f"Total Malicious Attack Alerts Emitted: {is_attack_alert.sum():,}")
    print(f"Total Victim Background Frames Correctly Protected from False Alarm: {is_victim_degraded.sum():,}")

    eval_dual = WiFiAnomalyEvaluator.evaluate(
        y_true_labels=y_test_all,
        anomaly_scores=dual_output["packet_scores"],
        binary_predictions=is_attack_alert,
        threshold=thresh_42,
        model_name="Dual_Level_Detector"
    )

    m_dual = eval_dual["metrics"]
    print(f"\nDual-Level System Results:")
    print(f"  - Precision: {m_dual['precision']*100:.2f}% (vs Baseline: 18.77%)")
    print(f"  - Recall:    {m_dual['recall']*100:.2f}% (vs Baseline: 25.25%)")
    print(f"  - F1-Score:  {m_dual['f1_score']*100:.2f}% (vs Baseline: 21.53%)")
    print(f"  - FPR:       {m_dual['false_positive_rate']*100:.2f}% (vs Baseline: 38.70%)")
    print(f"  - Specificity: {m_dual['specificity']*100:.2f}%")

    results_bundle["dual_level_evaluation"] = {
        "metrics": m_dual,
        "confusion_matrix": eval_dual["confusion_matrix"],
        "per_attack_metrics": eval_dual["per_attack_metrics"],
        "victim_degraded_frames_protected": int(is_victim_degraded.sum()),
        "channel_flood_frames": int(dual_output['channel_flood_count'])
    }

    # Save complete JSON bundle
    out_file = os.path.join(REPORTS_DIR, "phase3_2_results.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results_bundle, f, indent=2)

    print(f"\n[✓] Phase 3.2 Experiments Completed. Results saved to: {out_file}")


if __name__ == "__main__":
    main()
