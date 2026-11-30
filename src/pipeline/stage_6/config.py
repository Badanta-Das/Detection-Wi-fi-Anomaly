"""
src/pipeline/stage_6/config.py
==============================
Master configuration module for Stage 6:
End-to-End Evaluation, Traffic Source Validation & Model Performance Investigation.
Enforces non-negotiable safety rules, baseline immutability, and explicit source taxonomies.
"""

from pathlib import Path
from typing import Dict, Any, List

# Authoritative Root Paths
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent.parent
DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
STAGE_5_EXP_DIR = DATASET_ROOT / "experiments" / "stage_5_baseline_50k"
STAGE_5_MODELS_DIR = STAGE_5_EXP_DIR / "models"
STAGE_6_EXP_DIR = PROJECT_ROOT / "experiments" / "stage_6"
STAGE_6_REPORTS_DIR = PROJECT_ROOT / "reports" / "stage_6"

# Model Artifact Paths
IFOREST_MODEL_PATH = STAGE_5_MODELS_DIR / "isolation_forest.joblib"
PCA_MODEL_PATH = STAGE_5_MODELS_DIR / "pca_model.joblib"
PCA_SCALER_PATH = STAGE_5_MODELS_DIR / "pca_scaler.joblib"

# Authoritative Stage 5 Hashes
STAGE_5_HASHES = {
    "isolation_forest.joblib": "ef6532f362ed68f52a7918d8bbd1eb25af5a65e2f11b0558a0d36839d45d8a3b",
    "pca_model.joblib": "e39a300de460ec91104bae6f9a6512b3453f86b757568abe3cd93675365237ee",
    "pca_scaler.joblib": "a84b0adec7fadb5cc4311373a08c176efa768aae76f82eec6f4d7a10855221b0"
}

# Canonical 45-Feature Schema in Exact Training Sequence
STAGE_6_FEATURES: List[str] = [
    'frame_len', 'time_delta', 'is_mgmt', 'is_ctrl', 'is_data', 'is_deauth',
    'is_disas', 'is_beacon', 'is_assoc_req', 'is_auth', 'is_retry', 'is_protected',
    'duration', 'signal_dbm', 'datarate', 'reason_code', 'seq_delta',
    'is_seq_discontinuity', 'is_duplicate_seq', 'is_anomalous_dup', 'is_out_of_order',
    'rolling_seq_gap_mean', 'rolling_seq_discontinuity_rate', 'rolling_anomalous_dup_rate',
    'win_s_mgmt_ratio', 'win_s_deauth_rate', 'win_s_disas_rate', 'win_s_retry_ratio',
    'win_m_mgmt_ratio', 'win_m_deauth_count', 'win_m_disas_count', 'win_m_beacon_rate',
    'win_m_len_mean', 'win_m_len_std', 'win_m_delta_mean', 'win_m_delta_std',
    'win_l_mgmt_ratio', 'win_l_retry_ratio', 'win_m_pkt_rate', 'time_1s_mgmt_cnt',
    'time_1s_deauth_cnt', 'time_1s_disas_cnt', 'time_5s_mgmt_cnt', 'time_5s_deauth_cnt',
    'time_5s_mgmt_ratio'
]

METADATA_COLUMNS: List[str] = ["row_id", "session_id", "timestamp"]

# AWID2 Filtered Dataset Paths
AWID2_FILTERED_DIR = DATASET_ROOT / "processed" / "awid2_filtered"
FULL_TRAIN_DIR = AWID2_FILTERED_DIR / "full_train"
REDUCED_TEST_DIR = AWID2_FILTERED_DIR / "reduced_test"
FULL_TEST_DIR = AWID2_FILTERED_DIR / "full_test"

# Calibrated Stage 5 Training-Derived Thresholds
TRAIN_THRESHOLDS = {
    "isolation_forest": {
        "default_zero": 0.0,
        "train_p90": 0.088647,
        "train_p95": 0.098488,
        "train_p99": 0.117282,
        "train_p99_5": 0.125672
    },
    "pca_detector": {
        "train_p90": 1.155709,
        "train_p95": 1.638549,
        "train_p99": 3.424424,
        "train_p99_5": 4.542261
    }
}

# Traffic Source Taxonomies
TRAFFIC_SOURCES = [
    "LIVE_CAPTURE_80211",
    "LIVE_CAPTURE_ETHERNET",
    "PCAP_REPLAY",
    "AWID2_REPLAY",
    "SIMULATION",
    "IDLE",
    "CAPTURE_UNAVAILABLE"
]

RANDOM_SEED = 42
