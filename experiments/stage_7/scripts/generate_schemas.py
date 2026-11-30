"""
Generates the standardized JSON schemas for AWID2, AWID3, and the Stage 7 Common Feature Set.
"""

import json
from pathlib import Path

SCHEMA_DIR = Path(r"D:\Study\Unsupervised Learning\Project anti 2\experiments\stage_7\schemas")
SCHEMA_DIR.mkdir(parents=True, exist_ok=True)

# 49 Full Feature Definitions with metadata
FULL_FEATURES = {
    "frame_len": {"tier": "Tier 1: Physical", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "bytes", "desc": "Length of the 802.11 frame in bytes"},
    "time_delta": {"tier": "Tier 1: Timing", "dtype": "float32", "cat": "Category B", "transform": "log1p_robust", "unit": "seconds", "desc": "Inter-arrival time from previous frame"},
    "is_mgmt": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame type is Management (type=0)"},
    "is_ctrl": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame type is Control (type=1)"},
    "is_data": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame type is Data (type=2)"},
    "is_deauth": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame subtype is Deauthentication (type=0, subtype=12)"},
    "is_disas": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame subtype is Disassociation (type=0, subtype=10)"},
    "is_beacon": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame subtype is Beacon (type=0, subtype=8)"},
    "is_assoc_req": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame subtype is Association Request (type=0, subtype=0)"},
    "is_auth": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Frame subtype is Authentication (type=0, subtype=11)"},
    "is_retry": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Retry flag set in frame control field"},
    "is_protected": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Protected frame flag set in frame control field"},
    "duration": {"tier": "Tier 1: Physical", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "microseconds", "desc": "MAC Duration / NAV field value"},
    "signal_dbm": {"tier": "Tier 1: Physical", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "dBm", "desc": "Radio tap antenna signal strength in dBm"},
    "datarate": {"tier": "Tier 1: Physical", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "Mbps", "desc": "Radio tap physical transmission rate in Mbps"},
    "reason_code": {"tier": "Tier 1: Header", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "integer", "desc": "Deauth/Disas fixed parameter reason code"},
    "has_disconnect_reason": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category C", "transform": "pruned_collinear", "unit": "binary", "desc": "Indicator that reason code > 0 (collinear with reason_code)"},
    "is_reason_code_7": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category C", "transform": "pruned_collinear", "unit": "binary", "desc": "Indicator that reason code == 7 (collinear with reason_code)"},
    "has_valid_seq": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category C", "transform": "pruned_collinear", "unit": "binary", "desc": "Indicator that sequence number is valid (collinear with seq_delta)"},
    "seq_delta": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "integer", "desc": "Difference between current and previous frame sequence numbers modulo 4096"},
    "is_seq_discontinuity": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Indicator that sequence delta > 1 and not duplicate"},
    "is_duplicate_seq": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Indicator that sequence delta == 0 with identical BSSID"},
    "is_anomalous_dup": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Duplicate sequence number without retry bit set"},
    "is_out_of_order": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "binary", "desc": "Sequence number decrease without wrap-around"},
    "rolling_seq_gap_mean": {"tier": "Tier 2: Sequence", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "float", "desc": "Mean sequence gap over rolling window of 100 packets"},
    "rolling_seq_discontinuity_rate": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "ratio", "desc": "Proportion of sequence discontinuities in rolling window"},
    "rolling_anomalous_dup_rate": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "ratio", "desc": "Proportion of anomalous duplicates in rolling window"},
    "win_s_mgmt_ratio": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Proportion of management frames in small window (100 pkts)"},
    "win_s_deauth_rate": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Proportion of deauth frames in small window (100 pkts)"},
    "win_s_disas_rate": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "ratio", "desc": "Proportion of disas frames in small window (100 pkts)"},
    "win_s_retry_ratio": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Proportion of retry frames in small window (100 pkts)"},
    "win_m_mgmt_ratio": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Proportion of management frames in medium window (500 pkts)"},
    "win_m_deauth_count": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "count", "desc": "Count of deauth frames in medium window (500 pkts)"},
    "win_m_disas_count": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "count", "desc": "Count of disas frames in medium window (500 pkts)"},
    "win_m_beacon_rate": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Proportion of beacon frames in medium window (500 pkts)"},
    "win_m_len_mean": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "bytes", "desc": "Mean frame length in medium window (500 pkts)"},
    "win_m_len_std": {"tier": "Tier 3: Rolling Window", "dtype": "float32", "cat": "Category A", "transform": "robust_scale", "unit": "bytes", "desc": "Standard deviation of frame length in medium window (500 pkts)"},
    "win_m_delta_mean": {"tier": "Tier 4: Long Window", "dtype": "float32", "cat": "Category B", "transform": "log1p_robust", "unit": "seconds", "desc": "Mean time delta in medium window (500 pkts)"},
    "win_m_delta_std": {"tier": "Tier 4: Long Window", "dtype": "float32", "cat": "Category B", "transform": "log1p_robust", "unit": "seconds", "desc": "Standard deviation of time delta in medium window (500 pkts)"},
    "win_l_mgmt_ratio": {"tier": "Tier 4: Long Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Proportion of management frames in large window (2000 pkts)"},
    "win_l_retry_ratio": {"tier": "Tier 4: Long Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Proportion of retry frames in large window (2000 pkts)"},
    "win_m_pkt_rate": {"tier": "Tier 4: Long Window", "dtype": "float32", "cat": "Category B", "transform": "log1p_robust", "unit": "pkts/sec", "desc": "Instantaneous packet arrival rate in medium window"},
    "time_1s_mgmt_cnt": {"tier": "Tier 4: Time Window", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "count", "desc": "Count of management frames in past 1 second"},
    "time_1s_deauth_cnt": {"tier": "Tier 4: Time Window", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "count", "desc": "Count of deauth frames in past 1 second"},
    "time_1s_disas_cnt": {"tier": "Tier 4: Time Window", "dtype": "float32", "cat": "Category A", "transform": "identity", "unit": "count", "desc": "Count of disas frames in past 1 second"},
    "time_5s_mgmt_cnt": {"tier": "Tier 4: Time Window", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "count", "desc": "Count of management frames in past 5 seconds"},
    "time_5s_deauth_cnt": {"tier": "Tier 4: Time Window", "dtype": "float32", "cat": "Category B", "transform": "robust_scale", "unit": "count", "desc": "Count of deauth frames in past 5 seconds"},
    "time_5s_mgmt_ratio": {"tier": "Tier 4: Time Window", "dtype": "float32", "cat": "Category B", "transform": "identity", "unit": "ratio", "desc": "Ratio of management frames to total packets in past 5 seconds"},
    "time_10s_deauth_cnt": {"tier": "Tier 4: Time Window", "dtype": "float32", "cat": "Category C", "transform": "pruned_collinear", "unit": "count", "desc": "Count of deauth frames in past 10 seconds (collinear with time_5s_deauth_cnt)"}
}

# 45 Retained Common Features (excluding the 4 pruned collinear features)
COMMON_45_FEATURES = [k for k, v in FULL_FEATURES.items() if v["cat"] != "Category C"]

def generate_schemas():
    # 1. AWID2 Schema (45 Retained Features in awid2_filtered, 49 in raw processed)
    awid2_schema = {
        "dataset": "AWID2",
        "standard": "IEEE 802.11a/b/g/n",
        "total_features_available": 49,
        "production_baseline_features": 45,
        "collinear_pruned_features": ["has_disconnect_reason", "is_reason_code_7", "has_valid_seq", "time_10s_deauth_cnt"],
        "metadata_columns": ["row_id", "session_id", "timestamp"],
        "label_columns": ["label_cls", "label_atk"],
        "features": {k: v for k, v in FULL_FEATURES.items()}
    }

    # 2. AWID3 Schema (49 Features)
    awid3_schema = {
        "dataset": "AWID3",
        "standard": "IEEE 802.11ac",
        "total_features_available": 49,
        "production_baseline_features": 49,
        "metadata_columns": ["row_id", "session_id", "timestamp"],
        "label_columns": ["label"],
        "features": {k: v for k, v in FULL_FEATURES.items()}
    }

    # 3. Common Feature Schema (45 Harmonized Features)
    common_schema = {
        "schema_name": "Stage7_CrossDataset_Common_45",
        "description": "Standardized 45-feature schema compatible across AWID2, AWID3, and Stage 5 production baseline detectors",
        "feature_count": len(COMMON_45_FEATURES),
        "retained_feature_list": COMMON_45_FEATURES,
        "category_breakdown": {
            "Category A (Directly Compatible)": [k for k, v in FULL_FEATURES.items() if v["cat"] == "Category A"],
            "Category B (Compatible with Transformation)": [k for k, v in FULL_FEATURES.items() if v["cat"] == "Category B"],
            "Category C (Dataset-Specific Pruned)": [k for k, v in FULL_FEATURES.items() if v["cat"] == "Category C"],
            "Category D (Incompatible - Excluded)": ["bssid", "ssid", "radiotap_raw", "wep_iv", "eapol_key"]
        },
        "features": {k: FULL_FEATURES[k] for k in COMMON_45_FEATURES}
    }

    with open(SCHEMA_DIR / "awid2_schema.json", "w", encoding="utf-8") as f:
        json.dump(awid2_schema, f, indent=2)

    with open(SCHEMA_DIR / "awid3_schema.json", "w", encoding="utf-8") as f:
        json.dump(awid3_schema, f, indent=2)

    with open(SCHEMA_DIR / "common_feature_schema.json", "w", encoding="utf-8") as f:
        json.dump(common_schema, f, indent=2)

    print(f"[+] Successfully wrote 3 schema files to {SCHEMA_DIR}")

if __name__ == "__main__":
    generate_schemas()
