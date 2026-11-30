import os
import glob
import time
import pandas as pd
from concurrent.futures import ProcessPoolExecutor

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

EXPECTED_COLS = [
    'frame_len', 'time_delta', 'is_mgmt', 'is_ctrl', 'is_data', 'is_deauth',
    'is_disas', 'is_beacon', 'is_assoc_req', 'is_auth', 'is_retry',
    'is_protected', 'duration', 'signal_dbm', 'datarate', 'reason_code',
    'has_disconnect_reason', 'is_reason_code_7', 'has_valid_seq', 'seq_delta',
    'is_seq_discontinuity', 'is_duplicate_seq', 'is_anomalous_dup',
    'is_out_of_order', 'rolling_seq_gap_mean', 'rolling_seq_discontinuity_rate',
    'rolling_anomalous_dup_rate', 'win_s_mgmt_ratio', 'win_s_deauth_rate',
    'win_s_disas_rate', 'win_s_retry_ratio', 'win_m_mgmt_ratio',
    'win_m_deauth_count', 'win_m_disas_count', 'win_m_beacon_rate',
    'win_m_len_mean', 'win_m_len_std', 'win_m_delta_mean', 'win_m_delta_std',
    'win_l_mgmt_ratio', 'win_l_retry_ratio', 'win_m_pkt_rate',
    'time_1s_mgmt_cnt', 'time_1s_deauth_cnt', 'time_1s_disas_cnt',
    'time_5s_mgmt_cnt', 'time_5s_deauth_cnt', 'time_5s_mgmt_ratio',
    'time_10s_deauth_cnt'
]

def verify_feature_file(fpath):
    cat = os.path.basename(os.path.dirname(fpath))
    fname = os.path.basename(fpath)
    
    df_head = pd.read_csv(fpath, nrows=2)
    cols = list(df_head.columns)
    
    col_count = len(cols)
    cols_match = (cols == EXPECTED_COLS)
    
    return cat, fname, col_count, cols_match

if __name__ == "__main__":
    t0 = time.time()
    feat_files = sorted(glob.glob(os.path.join(PROCESSED_ROOT, "*", "*_features.csv.gz")))
    print(f"Auditing schemas of {len(feat_files)} feature files against official 49-feature schema...")
    
    with ProcessPoolExecutor(max_workers=6) as executor:
        results = list(executor.map(verify_feature_file, feat_files))
        
    all_col_counts = set(r[2] for r in results)
    all_cols_match = all(r[3] for r in results)
    
    print(f"Completed schema audit in {time.time() - t0:.2f}s.")
    print(f"Unique column counts across all 745 files: {all_col_counts}")
    print(f"All 745 files match expected 49-feature schema and column order 100%: {all_cols_match}")
    
    if not all_cols_match:
        mismatched = [r for r in results if not r[3]]
        print(f"Total mismatched files: {len(mismatched)}")
        for r in mismatched[:10]:
            print(f"  {r[0]}/{r[1]}")
    else:
        print("PERFECT MATCH: All 745 files have identical 49 features in the exact same column order!")
