"""
src/pipeline/awid2_pipeline/stage_5_sampler.py
==============================================
Deterministic, memory-efficient sampling module for Stage 5 AWID2 50k Experiment.
Selects exactly 50,000 unique records from Full Train without loading 162M records into RAM.
Selects exactly 50,000 unique records from Reduced Test for evaluation.
Strictly preserves feature-row identity (row_id, session_id, timestamp).
Zero label consultation during sampling.
"""

import time
import os
import psutil
from pathlib import Path
from typing import Dict, Tuple, Any, List
import numpy as np
import pandas as pd
import pyarrow as pa
import pyarrow.parquet as pq


def get_process_memory_mb() -> float:
    """Returns current process RSS memory in MB."""
    process = psutil.Process(os.getpid())
    return process.memory_info().rss / (1024 * 1024)


def sample_full_train_deterministic(
    features_parquet_path: Path,
    sample_size: int = 50000,
    seed: int = 42
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    Selects sample_size unique records from full_train features.parquet
    using deterministic random row index selection without loading the entire dataset into memory.
    """
    start_time = time.time()
    mem_start = get_process_memory_mb()
    peak_mem = mem_start

    pf = pq.ParquetFile(features_parquet_path)
    total_rows = pf.metadata.num_rows
    num_row_groups = pf.metadata.num_row_groups

    if sample_size > total_rows:
        raise ValueError(f"Sample size {sample_size} exceeds total rows {total_rows}")

    print(f"[*] Full Train source rows: {total_rows:,} across {num_row_groups} row groups.")
    print(f"[*] Generating {sample_size:,} deterministic unique row indices with seed={seed}...")

    # 1. Deterministic uniform random choice of row indices
    rng = np.random.default_rng(seed)
    sampled_indices = rng.choice(total_rows, size=sample_size, replace=False)
    sampled_indices.sort()  # Sort to allow single-pass sequential scanning

    # 2. Map global row indices to row groups
    rg_row_counts = [pf.metadata.row_group(i).num_rows for i in range(num_row_groups)]
    rg_cumulative = np.cumsum([0] + rg_row_counts)

    # Dictionary mapping row_group_index -> list of local indices within that row group
    rg_to_local_indices: Dict[int, List[int]] = {}
    current_rg = 0
    for g_idx in sampled_indices:
        while g_idx >= rg_cumulative[current_rg + 1]:
            current_rg += 1
        local_idx = int(g_idx - rg_cumulative[current_rg])
        if current_rg not in rg_to_local_indices:
            rg_to_local_indices[current_rg] = []
        rg_to_local_indices[current_rg].append(local_idx)

    print(f"[*] Targeted {len(rg_to_local_indices)} row groups containing sampled records.")

    # 3. Read only relevant row groups and slice local indices
    sampled_tables = []
    for rg_idx, local_indices in rg_to_local_indices.items():
        rg_table = pf.read_row_group(rg_idx)
        sub_table = rg_table.take(pa.array(local_indices, type=pa.int64()))
        sampled_tables.append(sub_table)
        
        cur_mem = get_process_memory_mb()
        if cur_mem > peak_mem:
            peak_mem = cur_mem

    combined_table = pa.concat_tables(sampled_tables)
    df_sample = combined_table.to_pandas()

    elapsed = time.time() - start_time
    peak_mem = max(peak_mem, get_process_memory_mb())

    assert len(df_sample) == sample_size, f"Expected {sample_size} records, got {len(df_sample)}"

    # Ensure row_ids are unique
    unique_row_ids = df_sample["row_id"].nunique()
    assert unique_row_ids == sample_size, f"Non-unique row_ids found: {unique_row_ids} vs {sample_size}"

    metadata_info = {
        "random_seed": seed,
        "sampling_algorithm": "uniform_random_choice_without_replacement",
        "source_partition": "full_train",
        "source_total_rows": total_rows,
        "sample_row_count": sample_size,
        "row_groups_read": len(rg_to_local_indices),
        "total_row_groups": num_row_groups,
        "sampling_duration_seconds": round(elapsed, 3),
        "peak_memory_mb": round(peak_mem, 2),
        "memory_delta_mb": round(peak_mem - mem_start, 2)
    }

    print(f"[+] Full Train sampling complete: {sample_size:,} records in {elapsed:.2f}s (Peak RSS: {peak_mem:.1f} MB)")
    return df_sample, metadata_info


def sample_reduced_test_deterministic(
    features_parquet_path: Path,
    sample_size: int = 50000,
    seed: int = 42
) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    Selects sample_size unique records from reduced_test features.parquet
    using deterministic random row index selection.
    """
    start_time = time.time()
    mem_start = get_process_memory_mb()

    pf = pq.ParquetFile(features_parquet_path)
    total_rows = pf.metadata.num_rows

    if sample_size > total_rows:
        raise ValueError(f"Sample size {sample_size} exceeds total rows {total_rows}")

    print(f"[*] Reduced Test source rows: {total_rows:,}.")
    print(f"[*] Generating {sample_size:,} deterministic unique row indices with seed={seed}...")

    rng = np.random.default_rng(seed)
    sampled_indices = rng.choice(total_rows, size=sample_size, replace=False)
    sampled_indices.sort()

    # Reduced test has 1 row group
    table = pf.read()
    sub_table = table.take(pa.array(sampled_indices, type=pa.int64()))
    df_sample = sub_table.to_pandas()

    elapsed = time.time() - start_time
    peak_mem = get_process_memory_mb()

    assert len(df_sample) == sample_size, f"Expected {sample_size} records, got {len(df_sample)}"
    assert df_sample["row_id"].nunique() == sample_size, "Non-unique row_ids found in test sample"

    metadata_info = {
        "random_seed": seed,
        "sampling_algorithm": "uniform_random_choice_without_replacement",
        "source_partition": "reduced_test",
        "source_total_rows": total_rows,
        "sample_row_count": sample_size,
        "sampling_duration_seconds": round(elapsed, 3),
        "peak_memory_mb": round(peak_mem, 2),
        "memory_delta_mb": round(peak_mem - mem_start, 2)
    }

    print(f"[+] Reduced Test sampling complete: {sample_size:,} records in {elapsed:.2f}s (Peak RSS: {peak_mem:.1f} MB)")
    return df_sample, metadata_info
