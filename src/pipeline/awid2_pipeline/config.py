"""
AWID2 Processing Pipeline Configuration Module
Defines storage paths, chunk sizes, Parquet specifications, schema contracts,
and memory bounds for Stage 2 processing.
"""

from pathlib import Path
from typing import Dict, List, Any

# Base Directory Paths
SOURCE_BASE_DIR = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\DATASET")
DEST_BASE_DIR = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
PROCESSED_BASE_DIR = DEST_BASE_DIR / "processed"
REPORTS_BASE_DIR = DEST_BASE_DIR / "reports"
METADATA_BASE_DIR = PROCESSED_BASE_DIR / "metadata"

# Execution Parameters
DEFAULT_CHUNK_SIZE: int = 20000
MAX_MEMORY_RSS_MB: float = 2500.0  # Hard ceiling for OOM safety
WARNING_MEMORY_RSS_MB: float = 2000.0

# Parquet Storage Specifications
PARQUET_COMPRESSION_CODEC: str = "ZSTD"
PARQUET_COMPRESSION_LEVEL: int = 7
PARQUET_ROW_GROUP_SIZE: int = 50000

# Truncation Sentinel
TRUNCATION_SENTINEL: str = "UNKNOWN_TRUNCATED"

# Partition Mapping
PARTITIONS_CONFIG: Dict[str, Dict[str, Any]] = {
    "reduced_test": {
        "cls_dir": SOURCE_BASE_DIR / "AWID-CLS-R-Tst" / "AWID-CLS-R-Tst",
        "atk_dir": SOURCE_BASE_DIR / "AWID-ATK-R-Tst" / "AWID-ATK-R-Tst",
        "files": ["1"],
        "expected_rows": 575643,
        "is_nested": True,
        "output_dir": PROCESSED_BASE_DIR / "reduced_test"
    },
    "reduced_train": {
        "cls_dir": SOURCE_BASE_DIR / "AWID-CLS-R-Trn" / "AWID-CLS-R-Trn",
        "atk_dir": SOURCE_BASE_DIR / "AWID-ATK-R-Trn" / "AWID-ATK-R-Trn",
        "files": ["1"],
        "expected_rows": 1795575,
        "is_nested": True,
        "output_dir": PROCESSED_BASE_DIR / "reduced_train"
    },
    "full_test": {
        "cls_dir": SOURCE_BASE_DIR / "AWID-CLS-F-Tst" / "AWID-CLS-F-Tst",
        "atk_dir": SOURCE_BASE_DIR / "AWID-ATK-F-Tst" / "AWID-ATK-F-Tst",
        "files": [str(i) for i in range(1, 13)],
        "expected_cls_rows": 48524866,
        "expected_atk_rows": 47207733,
        "unmatched_rows": 1317133,
        "truncated_file_id": "9",
        "truncation_row_idx": 3211471,
        "is_nested": True,
        "output_dir": PROCESSED_BASE_DIR / "full_test"
    },
    "full_train": {
        "cls_dir": SOURCE_BASE_DIR / "AWID-CLS-F-Trn" / "AWID-CLS-F-Trn",
        "atk_dir": SOURCE_BASE_DIR / "AWID-ATK-F-Trn" / "AWID-ATK-F-Trn",
        "files": [str(i) for i in range(1, 97)],
        "expected_rows": 162375247,
        "is_nested": True,
        "output_dir": PROCESSED_BASE_DIR / "full_train"
    }
}

# The Frozen 49 Feature Schema List (in exact production order)
FEATURE_NAMES: List[str] = [
    # Level A: Frame Level (18 features)
    "frame_len",
    "time_delta",
    "is_mgmt",
    "is_ctrl",
    "is_data",
    "is_deauth",
    "is_disas",
    "is_beacon",
    "is_assoc_req",
    "is_auth",
    "is_retry",
    "is_protected",
    "duration",
    "signal_dbm",
    "datarate",
    "reason_code",
    "has_disconnect_reason",
    "is_reason_code_7",
    # Level A: Sequence Level (9 features)
    "has_valid_seq",
    "seq_delta",
    "is_seq_discontinuity",
    "is_duplicate_seq",
    "is_anomalous_dup",
    "is_out_of_order",
    "rolling_seq_gap_mean",
    "rolling_seq_discontinuity_rate",
    "rolling_anomalous_dup_rate",
    # Level A: Count Windows (15 features)
    "win_s_mgmt_ratio",
    "win_s_deauth_rate",
    "win_s_disas_rate",
    "win_s_retry_ratio",
    "win_m_mgmt_ratio",
    "win_m_deauth_count",
    "win_m_disas_count",
    "win_m_beacon_rate",
    "win_m_len_mean",
    "win_m_len_std",
    "win_m_delta_mean",
    "win_m_delta_std",
    "win_l_mgmt_ratio",
    "win_l_retry_ratio",
    "win_m_pkt_rate",
    # Level B: Genuine Time-Based Sliding Windows (7 features)
    "time_1s_mgmt_cnt",
    "time_1s_deauth_cnt",
    "time_1s_disas_cnt",
    "time_5s_mgmt_cnt",
    "time_5s_deauth_cnt",
    "time_5s_mgmt_ratio",
    "time_10s_deauth_cnt"
]

INDEX_COLUMNS: List[str] = ["row_id", "session_id", "timestamp"]
PROVENANCE_COLUMNS: List[str] = ["source_file", "source_row_index"]
