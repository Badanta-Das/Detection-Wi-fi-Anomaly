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

DATASET_DIR = r"D:\Study\Unsupervised Learning\Dataset for testing 2"

def evaluate_all():
    sfe = StreamingFeatureEngine()
    level_a_cols = sfe.level_a_columns
    level_b_cols = sfe.level_b_columns
    combined_cols = level_a_cols + level_b_cols

    # Load Level A model
    model_path_a = os.path.join(PROJECT_ROOT, "models", "iforest_42feat.joblib")
    prep_path_a = os.path.join(PROJECT_ROOT, "models", "preprocessor_42feat.joblib")
    model_a = WiFiIsolationForest.load(model_path_a)
    scaler_a = joblib.load(prep_path_a)
    thresh_a = float(model_a.threshold)

    # Load Level B model
    model_path_b = os.path.join(PROJECT_ROOT, "models", "channel_detector_7feat.joblib")
    prep_path_b = os.path.join(PROJECT_ROOT, "models", "preprocessor_7feat.joblib")
    raw_b = joblib.load(model_path_b)
    model_b = raw_b["model"] if isinstance(raw_b, dict) else raw_b
    thresh_b = float(raw_b["threshold"] if isinstance(raw_b, dict) else -0.112306)
    scaler_b = joblib.load(prep_path_b)

    csv_files = sorted(glob.glob(os.path.join(DATASET_DIR, "*.csv")))
    print(f"Found {len(csv_files)} CSV datasets in {DATASET_DIR}\n")

    summary_rows = []

    for fpath in csv_files:
        fname = os.path.basename(fpath)
        df = pd.read_csv(fpath)
        total_rows = len(df)
        cols_set = set(df.columns)

        has_a = all(c in cols_set for c in level_a_cols)
        has_b = all(c in cols_set for c in level_b_cols)
        has_49 = all(c in cols_set for c in combined_cols)

        if not has_a or not has_b:
            print(f"Skipping non-feature file: {fname}\n")
            continue

        # 1. Level A scoring
        X_a = scaler_a.transform(df[level_a_cols].fillna(0.0).values)
        scores_a = model_a.score_samples(X_a)
        preds_a = (scores_a >= thresh_a).astype(int)
        anom_a_cnt = int(preds_a.sum())
        anom_a_pct = round(anom_a_cnt / total_rows * 100, 2)

        # 2. Level B scoring
        X_b = scaler_b.transform(df[level_b_cols].fillna(0.0).values)
        scores_b = model_b.score_samples(X_b)
        preds_b = (scores_b >= thresh_b).astype(int)
        anom_b_cnt = int(preds_b.sum())
        anom_b_pct = round(anom_b_cnt / total_rows * 100, 2)

        # 3. Contextual Arbitration (Combined Dual Pipeline)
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

        anom_dual_cnt = sum(arbitrated_alerts)
        anom_dual_pct = round(anom_dual_cnt / total_rows * 100, 2)

        # Decision breakdown
        dec_counts = pd.Series(arbitration_decisions).value_counts().to_dict()

        summary_rows.append({
            "filename": fname,
            "total_rows": total_rows,
            "level_a_anomalies": anom_a_cnt,
            "level_a_rate": anom_a_pct,
            "level_a_mean_score": round(float(scores_a.mean()), 4),
            "level_b_anomalies": anom_b_cnt,
            "level_b_rate": anom_b_pct,
            "level_b_mean_score": round(float(scores_b.mean()), 4),
            "dual_arbitrated_anomalies": anom_dual_cnt,
            "dual_arbitrated_rate": anom_dual_pct,
            "decisions": dec_counts
        })

        print(f"=== {fname} ({total_rows:,} rows) ===")
        print(f"  Level A (42-feat IForest):      {anom_a_cnt:>5} / {total_rows:,} ({anom_a_pct:>5.2f}%) | Mean Score: {scores_a.mean():.4f}")
        print(f"  Level B (7-feat Channel):       {anom_b_cnt:>5} / {total_rows:,} ({anom_b_pct:>5.2f}%) | Mean Score: {scores_b.mean():.4f}")
        print(f"  Combined Dual (Arbitrated):     {anom_dual_cnt:>5} / {total_rows:,} ({anom_dual_pct:>5.2f}%)")
        print(f"  Arbitration Decisions:          {dec_counts}\n")

if __name__ == "__main__":
    evaluate_all()
