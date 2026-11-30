"""
Feature Equivalence Verification Test Suite
Proves numerical equivalence between the offline Phase 2 feature engineering
pipeline (AWID3FeatureEngineer) and the Phase 4 incremental streaming engine
(StreamingFeatureEngine) across all 49 features.
"""

import os
import sys
import json
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.preprocessing.feature_engineering import AWID3FeatureEngineer
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.capture.packet_capture import PacketRecord


def run_feature_equivalence_test(
    csv_path: str = r"D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV\1.Deauth\Deauth_0.csv",
    num_frames: int = 5000,
    tolerance: float = 1e-3
) -> pd.DataFrame:
    print(f"[*] Running Feature Equivalence Test on {num_frames:,} frames from {csv_path}...")
    df_raw = pd.read_csv(csv_path, nrows=num_frames, low_memory=False)

    # 1. Offline Pipeline
    fe_offline = AWID3FeatureEngineer()
    df_offline, _ = fe_offline.transform_chunk(df_raw)

    # 2. Streaming Engine
    fe_stream = StreamingFeatureEngine()
    stream_records = []

    for idx, row in df_raw.iterrows():
        t_epoch = float(row.get('frame.time_epoch', 0.0))
        frame_len = int(float(row.get('frame.len', 0)))
        fc_type = int(float(row.get('wlan.fc.type', -1)))
        fc_subtype = int(float(row.get('wlan.fc.subtype', -1)))
        fc_retry = int(float(row.get('wlan.fc.retry', 0)))
        fc_protected = int(float(row.get('wlan.fc.protected', 0)))
        duration = float(row.get('wlan.duration', 0.0))

        seq_raw = row.get('wlan.seq', None)
        seq = float(seq_raw) if (seq_raw is not None and not pd.isna(seq_raw)) else None

        t_delta_raw = row.get('frame.time_delta', None)
        time_delta = float(t_delta_raw) if (t_delta_raw is not None and not pd.isna(t_delta_raw)) else None

        ta = str(row.get('wlan.ta', '')) if not pd.isna(row.get('wlan.ta', None)) else None
        sa = str(row.get('wlan.sa', '')) if not pd.isna(row.get('wlan.sa', None)) else None
        da = str(row.get('wlan.da', '')) if not pd.isna(row.get('wlan.da', None)) else None

        sig_raw = row.get('wlan_radio.signal_dbm', row.get('radiotap.dbm_antsignal', -65.0))
        if pd.isna(sig_raw): sig_raw = -65.0
        sig_str = str(sig_raw)
        if '-' in sig_str:
            try: signal_dbm = float('-' + sig_str.split('-')[-1])
            except: signal_dbm = -65.0
        else:
            try: signal_dbm = float(sig_raw)
            except: signal_dbm = -65.0

        rate_raw = row.get('wlan_radio.data_rate', row.get('radiotap.datarate', 24.0))
        try: datarate = float(rate_raw) if not pd.isna(rate_raw) else 24.0
        except: datarate = 24.0

        reason_code = int(float(row.get('wlan.fixed.reason_code', 0))) if not pd.isna(row.get('wlan.fixed.reason_code', 0)) else 0

        pkt = PacketRecord(
            timestamp=t_epoch,
            frame_len=frame_len,
            fc_type=fc_type,
            fc_subtype=fc_subtype,
            fc_retry=fc_retry,
            fc_protected=fc_protected,
            duration=duration,
            seq=seq,
            time_delta=time_delta,
            ta=ta,
            sa=sa,
            da=da,
            signal_dbm=signal_dbm,
            datarate=datarate,
            reason_code=reason_code
        )
        _, _, feat_dict = fe_stream.process_packet(pkt)
        stream_records.append(feat_dict)

    df_stream = pd.DataFrame(stream_records)

    results = []
    columns = list(df_offline.columns)

    for col in columns:
        v_off = df_offline[col].values
        v_str = df_stream[col].values

        diff = np.abs(v_off - v_str)
        max_d = float(np.max(diff))
        mean_d = float(np.mean(diff))
        is_equiv = max_d <= tolerance

        results.append({
            "feature": col,
            "tier": "Level B (7)" if col.startswith("time_") and col != "time_delta" else "Level A (42)",
            "max_absolute_difference": max_d,
            "mean_absolute_difference": mean_d,
            "equivalent": is_equiv
        })

    res_df = pd.DataFrame(results)
    return res_df


if __name__ == "__main__":
    res = run_feature_equivalence_test()
    all_passed = res["equivalent"].all()
    max_err = res["max_absolute_difference"].max()
    print(f"\n[✓] Feature Equivalence Complete across {len(res)} features.")
    print(f"    All features equivalent within tolerance: {all_passed}")
    print(f"    Max difference across all 49 features: {max_err:.8f}")
    if not all_passed:
        failed = res[~res["equivalent"]]
        print("Failed features:\n", failed)
        sys.exit(1)
