"""
Batch Preprocessor for AWID3 Telemetry
Processes full AWID3 CSV files memory-efficiently in chunks, isolates labels,
and exports compressed feature matrices and label vectors to data/processed/.
"""

import os
import sys
import glob
import time
import json
from typing import List, Dict, Any, Optional
import pandas as pd

from .preprocessing_pipeline import AWID3PreprocessingPipeline


class AWID3BatchProcessor:
    """
    Manages batch processing across AWID3 categories and capture files.
    Ensures memory efficiency, file-boundary isolation, and audit trail logging.
    """

    def __init__(self, csv_root: str, output_root: str, rolling_window: int = 50, chunksize: int = 15000):
        self.csv_root = csv_root
        self.output_root = output_root
        self.chunksize = chunksize
        self.pipeline = AWID3PreprocessingPipeline(rolling_window=rolling_window)
        self.manifest_path = os.path.join(output_root, "processing_manifest.json")
        self.processed_records: List[Dict[str, Any]] = []

    def get_categories(self) -> List[str]:
        """Discovers all valid category directories in CSV root."""
        return sorted([
            d for d in os.listdir(self.csv_root)
            if os.path.isdir(os.path.join(self.csv_root, d))
        ])

    def get_files_for_category(self, category: str) -> List[str]:
        """Lists and sorts all CSV split files for a specific category."""
        cat_dir = os.path.join(self.csv_root, category)
        return sorted(
            glob.glob(os.path.join(cat_dir, "*.csv")),
            key=lambda x: int(os.path.splitext(os.path.basename(x))[0].split('_')[-1])
            if os.path.splitext(os.path.basename(x))[0].split('_')[-1].isdigit() else 0
        )

    def process_file(self, csv_path: str, category: str, max_rows: Optional[int] = None) -> Dict[str, Any]:
        """
        Processes an individual CSV file, exports X and y as compressed CSVs,
        and logs performance and validation metrics.
        """
        filename = os.path.basename(csv_path)
        base_name = os.path.splitext(filename)[0]
        cat_out_dir = os.path.join(self.output_root, category)
        os.makedirs(cat_out_dir, exist_ok=True)

        x_out_path = os.path.join(cat_out_dir, f"{base_name}_features.csv.gz")
        y_out_path = os.path.join(cat_out_dir, f"{base_name}_labels.csv.gz")

        t0 = time.time()
        self.pipeline.reset()

        X_chunks = []
        y_chunks = []
        total_rows = 0

        for X_chunk, y_chunk in self.pipeline.stream_csv_chunks(csv_path, chunksize=self.chunksize, max_rows=max_rows):
            X_chunks.append(X_chunk)
            if y_chunk is not None:
                y_chunks.append(y_chunk)
            total_rows += len(X_chunk)

        X_full = pd.concat(X_chunks, ignore_index=True)
        y_full = pd.concat(y_chunks, ignore_index=True) if y_chunks else None
        elapsed = time.time() - t0

        # Validate
        val_report = self.pipeline.validator.validate_matrix(X_full)

        # Save compressed outputs
        X_full.to_csv(x_out_path, compression="gzip", index=False)
        if y_full is not None:
            y_full.to_frame(name="Label").to_csv(y_out_path, compression="gzip", index=False)

        x_size_kb = round(os.path.getsize(x_out_path) / 1024, 2)
        label_dist = y_full.value_counts().to_dict() if y_full is not None else {}

        record = {
            "category": category,
            "filename": filename,
            "original_path": csv_path,
            "features_path": x_out_path,
            "labels_path": y_out_path,
            "rows_processed": total_rows,
            "features_count": len(X_full.columns),
            "is_valid": val_report["is_valid"],
            "total_nulls": val_report["total_nulls"],
            "total_infs": val_report["total_infs"],
            "compressed_size_kb": x_size_kb,
            "elapsed_seconds": round(elapsed, 3),
            "throughput_pkts_per_sec": round(total_rows / elapsed, 1) if elapsed > 0 else 0,
            "label_distribution": label_dist
        }
        self.processed_records.append(record)
        return record

    def save_manifest(self):
        """Saves cumulative processing manifest to disk."""
        with open(self.manifest_path, "w", encoding="utf-8") as f:
            json.dump({
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "total_files_processed": len(self.processed_records),
                "total_rows_processed": sum(r["rows_processed"] for r in self.processed_records),
                "records": self.processed_records
            }, f, indent=2)
        print(f"[✓] Saved processing manifest to: {self.manifest_path}")
