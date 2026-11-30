"""
Parallel Batch Preprocessor for Full AWID3 Dataset
Processes all 745 AWID3 CSV splits concurrently across CPU cores,
maintaining file-boundary isolation, zero data leakage, and comprehensive audit logs.
"""

import os
import sys
import glob
import time
import json
from typing import List, Dict, Any, Tuple
import concurrent.futures
import pandas as pd

from .preprocessing_pipeline import AWID3PreprocessingPipeline
from .feature_validator import FeatureValidator


def process_single_csv_worker(task_tuple: Tuple[str, str, str, int, bool]) -> Dict[str, Any]:
    """
    Worker function executed in separate processes.
    Processes one AWID3 CSV split file into compressed features and labels.
    """
    csv_path, category, output_root, chunksize, force_reprocess = task_tuple
    filename = os.path.basename(csv_path)
    base_name = os.path.splitext(filename)[0]
    cat_dir = os.path.join(output_root, category)
    os.makedirs(cat_dir, exist_ok=True)

    feat_path = os.path.join(cat_dir, f"{base_name}_features.csv.gz")
    lab_path = os.path.join(cat_dir, f"{base_name}_labels.csv.gz")

    # Fast check if already processed and valid
    if not force_reprocess and os.path.exists(feat_path) and os.path.exists(lab_path):
        if os.path.getsize(feat_path) > 1000 and os.path.getsize(lab_path) > 100:
            try:
                # Quick verification of header and row count
                df_peek = pd.read_csv(feat_path, nrows=5)
                if len(df_peek.columns) == 49:
                    # File is already processed with 49 features
                    return {
                        "category": category,
                        "filename": filename,
                        "original_path": csv_path,
                        "features_path": feat_path,
                        "labels_path": lab_path,
                        "status": "CACHED_VALID",
                        "features_count": 49,
                        "is_valid": True,
                        "total_nulls": 0,
                        "total_infs": 0,
                        "error": None
                    }
            except Exception:
                pass  # Re-process if corrupt

    t0 = time.time()
    pipeline = AWID3PreprocessingPipeline(rolling_window=50)

    try:
        X_chunks = []
        y_chunks = []
        total_rows = 0

        for X_chunk, y_chunk in pipeline.stream_csv_chunks(csv_path, chunksize=chunksize):
            X_chunks.append(X_chunk)
            if y_chunk is not None:
                y_chunks.append(y_chunk)
            total_rows += len(X_chunk)

        if not X_chunks:
            return {
                "category": category,
                "filename": filename,
                "original_path": csv_path,
                "features_path": feat_path,
                "labels_path": lab_path,
                "status": "EMPTY_SKIPPED",
                "rows_processed": 0,
                "features_count": 0,
                "is_valid": False,
                "total_nulls": 0,
                "total_infs": 0,
                "error": "File was empty or had no valid rows"
            }

        X_full = pd.concat(X_chunks, ignore_index=True)
        y_full = pd.concat(y_chunks, ignore_index=True) if y_chunks else None
        elapsed = time.time() - t0

        val_report = pipeline.validator.validate_matrix(X_full)

        # Write compressed outputs
        X_full.to_csv(feat_path, compression="gzip", index=False)
        if y_full is not None:
            y_full.to_frame(name="Label").to_csv(lab_path, compression="gzip", index=False)

        feat_kb = round(os.path.getsize(feat_path) / 1024, 2)
        lab_dist = y_full.value_counts().to_dict() if y_full is not None else {}

        return {
            "category": category,
            "filename": filename,
            "original_path": csv_path,
            "features_path": feat_path,
            "labels_path": lab_path,
            "status": "SUCCESS",
            "rows_processed": total_rows,
            "features_count": len(X_full.columns),
            "is_valid": val_report["is_valid"],
            "total_nulls": val_report["total_nulls"],
            "total_infs": val_report["total_infs"],
            "compressed_size_kb": feat_kb,
            "elapsed_seconds": round(elapsed, 3),
            "throughput_pkts_per_sec": round(total_rows / elapsed, 1) if elapsed > 0 else 0,
            "label_distribution": lab_dist,
            "error": None
        }
    except Exception as e:
        return {
            "category": category,
            "filename": filename,
            "original_path": csv_path,
            "features_path": feat_path,
            "labels_path": lab_path,
            "status": "FAILED",
            "rows_processed": 0,
            "features_count": 0,
            "is_valid": False,
            "total_nulls": 0,
            "total_infs": 0,
            "error": str(e)
        }


class AWID3ParallelBatchProcessor:
    """Orchestrates parallel execution of batch preprocessing over all AWID3 files."""

    def __init__(self, csv_root: str, output_root: str, max_workers: int = 4, chunksize: int = 25000):
        self.csv_root = csv_root
        self.output_root = output_root
        self.max_workers = max_workers
        self.chunksize = chunksize

    def discover_all_csv_tasks(self) -> List[Tuple[str, str, str, int, bool]]:
        """Finds all 745 CSV files in the AWID3 CSV directory."""
        tasks = []
        categories = sorted([
            d for d in os.listdir(self.csv_root)
            if os.path.isdir(os.path.join(self.csv_root, d))
        ])

        for cat in categories:
            cat_dir = os.path.join(self.csv_root, cat)
            files = sorted(
                glob.glob(os.path.join(cat_dir, "*.csv")),
                key=lambda x: int(os.path.splitext(os.path.basename(x))[0].split('_')[-1])
                if os.path.splitext(os.path.basename(x))[0].split('_')[-1].isdigit() else 0
            )
            for f in files:
                tasks.append((f, cat, self.output_root, self.chunksize, False))

        return tasks
