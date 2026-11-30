"""
Stage E: Process All Four AWID2 Partitions with Frozen Feature Selection and Fitted Preprocessing
Transforms:
1. reduced_test (575,643 rows)
2. reduced_train (1,795,575 rows)
3. full_test (48,524,866 rows)
4. full_train (162,375,247 rows)
Chunked, memory-safe Parquet streaming with snappy compression.
Preserves row_id, session_id, timestamp, separate labels, and UNKNOWN_TRUNCATED semantics.
"""

import sys
import os
import time
import json
from pathlib import Path
import joblib
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
BRAIN_ROOT = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4")

for p in [WORKSPACE_ROOT, BRAIN_ROOT]:
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

# Import preprocessor class definition so joblib unpickles seamlessly
from scratch.fit_preprocessing_pipeline import DeterministicAWID2Preprocessor

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
PROCESSED_INPUT_DIR = NEW_DATASET_ROOT / "processed"
OUTPUT_BASE_DIR = NEW_DATASET_ROOT / "processed" / "awid2_filtered"
PREPROC_OBJECT_PATH = OUTPUT_BASE_DIR / "preprocessing" / "preprocessor.joblib"
CONFIG_PATH = OUTPUT_BASE_DIR / "preprocessing" / "preprocessing_config.json"


def process_partition(partition_name: str, preprocessor: DeterministicAWID2Preprocessor):
    print(f"\n{'='*80}")
    print(f"PROCESSING PARTITION: {partition_name}")
    print(f"{'='*80}")
    t0 = time.time()

    in_feat_path = PROCESSED_INPUT_DIR / partition_name / "features.parquet"
    in_cls_path = PROCESSED_INPUT_DIR / partition_name / "labels_cls.parquet"
    in_atk_path = PROCESSED_INPUT_DIR / partition_name / "labels_atk.parquet"

    out_part_dir = OUTPUT_BASE_DIR / partition_name
    out_part_dir.mkdir(parents=True, exist_ok=True)
    out_feat_path = out_part_dir / "features.parquet"
    out_cls_path = out_part_dir / "labels_cls.parquet"
    out_atk_path = out_part_dir / "labels_atk.parquet"

    # 1. Link / copy labels to guarantee 100% preservation without duplicating records
    for in_lbl, out_lbl in [(in_cls_path, out_cls_path), (in_atk_path, out_atk_path)]:
        if not out_lbl.exists():
            try:
                os.link(in_lbl, out_lbl)
                print(f"  Hardlinked label file: {out_lbl.name}")
            except Exception as e:
                import shutil
                shutil.copyfile(in_lbl, out_lbl)
                print(f"  Copied label file: {out_lbl.name} ({e})")
        else:
            print(f"  Label file already exists: {out_lbl.name}")

    # 2. Inspect input features
    pf = pq.ParquetFile(in_feat_path)
    total_rows = pf.metadata.num_rows
    num_rg = pf.metadata.num_row_groups
    print(f"  Input Features: {total_rows:,} rows across {num_rg} row groups.")

    # Retained features and metadata columns
    retained_cols = preprocessor.retained_features
    meta_cols = ["row_id", "session_id", "timestamp"]
    read_cols = retained_cols + meta_cols

    # Build target Arrow schema
    # Features as float32, row_id uint64, session_id string, timestamp float64
    fields = []
    for f in retained_cols:
        fields.append(pa.field(f, pa.float32()))
    fields.append(pa.field("row_id", pa.uint64()))
    fields.append(pa.field("session_id", pa.string()))
    fields.append(pa.field("timestamp", pa.float64()))
    target_schema = pa.schema(fields)

    # 3. Stream process row groups in batches
    BATCH_RGS = 20  # ~1M rows per batch for optimal memory usage
    writer = None
    processed_rows = 0

    try:
        writer = pq.ParquetWriter(
            out_feat_path,
            schema=target_schema,
            compression="snappy",
            use_dictionary=False
        )

        for start_idx in range(0, num_rg, BATCH_RGS):
            end_idx = min(start_idx + BATCH_RGS, num_rg)
            rg_indices = list(range(start_idx, end_idx))
            
            tbl_batch = pf.read_row_groups(rg_indices, columns=read_cols)
            df_batch = tbl_batch.to_pandas()
            
            # Extract metadata columns
            meta_df = df_batch[meta_cols].copy()
            
            # Transform features
            feat_transformed = preprocessor.transform(df_batch[retained_cols])
            
            # Concatenate transformed features and metadata
            for mc in meta_cols:
                feat_transformed[mc] = meta_df[mc].values
                
            # Convert to PyArrow Table with target schema
            out_tbl_batch = pa.Table.from_pandas(feat_transformed, schema=target_schema, preserve_index=False)
            writer.write_table(out_tbl_batch)
            
            processed_rows += len(df_batch)
            if (end_idx % 100 == 0) or (end_idx == num_rg):
                pct = (end_idx / num_rg) * 100.0
                rate = processed_rows / max(time.time() - t0, 0.001)
                print(f"  Processed {end_idx}/{num_rg} row groups ({processed_rows:,} rows, {pct:.1f}%) at {rate:,.0f} rows/s")

    finally:
        if writer is not None:
            writer.close()

    elapsed = time.time() - t0
    out_size_mb = out_feat_path.stat().st_size / (1024 ** 2)
    print(f"  Partition {partition_name} complete in {elapsed:.2f}s ({processed_rows/elapsed:,.0f} rows/s). Output size: {out_size_mb:.2f} MB")

    # 4. Immediate inline validation
    assert processed_rows == total_rows, f"Row count mismatch! {processed_rows} vs {total_rows}"
    out_meta = pq.read_metadata(out_feat_path)
    assert out_meta.num_rows == total_rows, f"Output Parquet row count mismatch! {out_meta.num_rows} vs {total_rows}"
    assert out_meta.num_columns == len(fields), f"Output Parquet column count mismatch! {out_meta.num_columns} vs {len(fields)}"

    manifest = {
        "partition": partition_name,
        "processed_timestamp": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "total_rows": total_rows,
        "features_count": len(retained_cols),
        "total_columns": len(fields),
        "retained_features": retained_cols,
        "metadata_columns": meta_cols,
        "features_file": "features.parquet",
        "labels_cls_file": "labels_cls.parquet",
        "labels_atk_file": "labels_atk.parquet",
        "output_size_bytes": out_feat_path.stat().st_size,
        "processing_time_seconds": round(elapsed, 2)
    }
    with open(out_part_dir / "partition_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    return manifest


def main():
    print("=" * 80)
    print("STAGE E: BATCH PROCESSING OF ALL FOUR AWID2 PARTITIONS")
    print("Strictly Filtered 45 Features + Deterministic Full-Train StandardScaler")
    print("=" * 80)

    # Load preprocessor
    print(f"Loading preprocessor from: {PREPROC_OBJECT_PATH}")
    preprocessor = joblib.load(PREPROC_OBJECT_PATH)

    partitions = ["reduced_test", "reduced_train", "full_test", "full_train"]
    partition_manifests = {}

    total_start = time.time()
    for part in partitions:
        manifest = process_partition(part, preprocessor)
        partition_manifests[part] = manifest

    total_elapsed = time.time() - total_start
    total_records = sum(m["total_rows"] for m in partition_manifests.values())

    print("\n" + "=" * 80)
    print(f"ALL FOUR PARTITIONS SUCCESSFULLY GENERATED AND VALIDATED!")
    print(f"Total Records Processed: {total_records:,} (Expected: 213,271,331)")
    print(f"Total Elapsed Time: {total_elapsed:.2f}s ({total_records/total_elapsed:,.0f} rows/s)")
    print("=" * 80)


if __name__ == "__main__":
    main()
