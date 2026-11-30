import os
import sys
import glob
import pandas as pd
import numpy as np
import joblib

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.models.iforest_model import WiFiIsolationForest
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.evaluation.metrics import WiFiAnomalyEvaluator
from src.inference.event_arbitrator import ContextualArbitrator
from src.capture.packet_capture import PacketRecord
from src.features.exp04_schema import EXP04SchemaValidator
from src.inference.experimental_model_runner import EXP04ModelRunner

DATASET_DIR = r"D:\Study\Unsupervised Learning\Dataset for testing 2"

def run_comprehensive_evaluation():
    sfe = StreamingFeatureEngine()
    level_a_cols = sfe.level_a_columns
    level_b_cols = sfe.level_b_columns
    combined_cols = level_a_cols + level_b_cols

    # 1. Load Level A model
    model_path_a = os.path.join(PROJECT_ROOT, "models", "iforest_42feat.joblib")
    prep_path_a = os.path.join(PROJECT_ROOT, "models", "preprocessor_42feat.joblib")
    model_a = WiFiIsolationForest.load(model_path_a)
    scaler_a = joblib.load(prep_path_a)
    thresh_a = float(model_a.threshold)

    # 2. Load Level B model
    model_path_b = os.path.join(PROJECT_ROOT, "models", "channel_detector_7feat.joblib")
    prep_path_b = os.path.join(PROJECT_ROOT, "models", "preprocessor_7feat.joblib")
    raw_b = joblib.load(model_path_b)
    model_b = raw_b["model"] if isinstance(raw_b, dict) else raw_b
    thresh_b = float(raw_b["threshold"] if isinstance(raw_b, dict) else -0.112306)
    scaler_b = joblib.load(prep_path_b)

    # 3. Load EXP-04 Shadow Runner
    exp_runner = EXP04ModelRunner()
    exp_runner.initialize()

    csv_files = sorted(glob.glob(os.path.join(DATASET_DIR, "*.csv")))
    results = []

    for fpath in csv_files:
        fname = os.path.basename(fpath)
        df = pd.read_csv(fpath)
        total_rows = len(df)
        cols_set = set(df.columns)

        if not all(c in cols_set for c in level_a_cols) or not all(c in cols_set for c in level_b_cols):
            print(f"Skipping non-feature file: {fname}\n")
            continue

        # Pipeline A: Level A 42-feat Isolation Forest
        X_a = scaler_a.transform(df[level_a_cols].fillna(0.0).values)
        scores_a = model_a.score_samples(X_a)
        preds_a = (scores_a >= thresh_a).astype(int)
        anom_a = int(preds_a.sum())
        pct_a = anom_a / total_rows * 100.0

        # Pipeline B: Level B 7-feat Channel Detector
        X_b = scaler_b.transform(df[level_b_cols].fillna(0.0).values)
        scores_b = model_b.score_samples(X_b)
        preds_b = (scores_b >= thresh_b).astype(int)
        anom_b = int(preds_b.sum())
        pct_b = anom_b / total_rows * 100.0

        # Pipeline C: Combined Dual-Detector (Contextual Arbitration)
        arbitrator = ContextualArbitrator()
        arbitrated_alerts = []
        arbitration_decisions = []

        for i in range(total_rows):
            sa = float(scores_a[i])
            sb = float(scores_b[i])
            is_chan = bool(sb >= thresh_b)

            d1s = float(df.iloc[i].get("time_1s_deauth_cnt", 0.0))
            d10s = float(df.iloc[i].get("time_10s_deauth_cnt", 0.0))
            dis1s = float(df.iloc[i].get("time_1s_disas_cnt", 0.0))
            mgmt1s = float(df.iloc[i].get("time_1s_mgmt_cnt", 0.0))

            if is_chan:
                if d10s > 50 or d1s > 10:
                    chan_st = "DEAUTH_FLOOD"
                elif dis1s > 10:
                    chan_st = "DISAS_FLOOD"
                elif mgmt1s > 100:
                    chan_st = "MANAGEMENT_BURST"
                else:
                    chan_st = "SUSPICIOUS_FLOOD"
            else:
                chan_st = "NORMAL"

            in_out = {
                "score_a": sa,
                "is_level_a_anom": bool(sa >= thresh_a),
                "threshold_a": thresh_a,
                "score_b": sb,
                "is_channel_disrupted": is_chan,
                "channel_state": chan_st,
                "threshold_b": thresh_b
            }
            pkt_rec = PacketRecord(
                timestamp=float(i * 0.001),
                frame_len=int(df.iloc[i].get("frame.len", 64)),
                fc_type=int(df.iloc[i].get("fc.type", 0)),
                fc_subtype=int(df.iloc[i].get("fc.subtype", 0)),
                seq=None,
                ta=None,
                signal_dbm=-50.0,
                datarate=54.0
            )
            f_dict = {
                "is_mgmt": float(df.iloc[i].get("is_mgmt", 0.0)),
                "is_deauth": float(df.iloc[i].get("is_deauth", 0.0)),
                "is_disas": float(df.iloc[i].get("is_disas", 0.0)),
                "is_data": float(df.iloc[i].get("is_data", 0.0)),
                "is_anom_dup": float(df.iloc[i].get("is_anomalous_dup", 0.0)),
                "has_disconnect_reason": float(df.iloc[i].get("has_disconnect_reason", 0.0)),
                "is_reason_code_7": float(df.iloc[i].get("is_reason_code_7", 0.0))
            }
            arb_ev, _ = arbitrator.arbitrate(
                packet_id=i + 1,
                pkt=pkt_rec,
                feat_dict=f_dict,
                inference_out=in_out
            )
            arbitrated_alerts.append(1 if arb_ev.is_attack_alert else 0)
            arbitration_decisions.append(arb_ev.arbitration_decision)

        anom_dual = sum(arbitrated_alerts)
        pct_dual = anom_dual / total_rows * 100.0

        # Pipeline D: EXP-04 Shadow Runner (36 features)
        df_36 = EXP04SchemaValidator.extract_from_42_features(df)
        scores_exp, preds_exp, _ = exp_runner.score_batch(df_36)
        anom_exp = int(preds_exp.sum())
        pct_exp = anom_exp / total_rows * 100.0

        dec_counts = pd.Series(arbitration_decisions).value_counts().to_dict()

        res = {
            "filename": fname,
            "total_rows": total_rows,
            "dual_anomalies": anom_dual,
            "dual_rate": pct_dual,
            "level_a_anomalies": anom_a,
            "level_a_rate": pct_a,
            "level_a_mean": float(scores_a.mean()),
            "level_a_median": float(np.median(scores_a)),
            "level_a_min": float(scores_a.min()),
            "level_a_max": float(scores_a.max()),
            "level_b_anomalies": anom_b,
            "level_b_rate": pct_b,
            "level_b_mean": float(scores_b.mean()),
            "exp04_anomalies": anom_exp,
            "exp04_rate": pct_exp,
            "exp04_mean": float(scores_exp.mean()),
            "decisions": dec_counts
        }
        results.append(res)

        print(f"Dataset: {fname} ({total_rows:,} rows)")
        print(f"  - Combined Dual (Arbitrated):  {anom_dual:>5} / {total_rows:,} ({pct_dual:>6.2f}%)")
        print(f"  - Level A (42-feat IForest):   {anom_a:>5} / {total_rows:,} ({pct_a:>6.2f}%) | Mean: {scores_a.mean():.4f}")
        print(f"  - EXP-04 (36-feat Ablated):    {anom_exp:>5} / {total_rows:,} ({pct_exp:>6.2f}%) | Mean: {scores_exp.mean():.4f}")
        print(f"  - Level B (7-feat Channel):    {anom_b:>5} / {total_rows:,} ({pct_b:>6.2f}%) | Mean: {scores_b.mean():.4f}")
        print(f"  - Decisions: {dec_counts}\n")

    return results

if __name__ == "__main__":
    run_comprehensive_evaluation()
