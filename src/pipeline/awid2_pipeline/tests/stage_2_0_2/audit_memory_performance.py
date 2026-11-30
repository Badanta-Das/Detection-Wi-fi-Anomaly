"""
Stage 2.0.2 Independent Memory & Performance Audit Script
Measures parent RSS, child processes RSS, and total process-tree memory using psutil.
Verifies memory boundedness, absence of memory leaks across 50 repeated chunks (100,000 rows),
and adherence to the 2.5 GB / 8.0 GB memory budget ceilings.

Outputs: memory_performance_measurements.json
"""

import sys
import os
import gc
import json
from pathlib import Path
from typing import Dict, Any, List
import psutil
import numpy as np
import pandas as pd

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
if str(NEW_DATASET_ROOT) not in sys.path:
    sys.path.insert(0, str(NEW_DATASET_ROOT))

from pipeline.config import MAX_MEMORY_RSS_MB, WARNING_MEMORY_RSS_MB, FEATURE_NAMES
from pipeline.mapper import AWID2RawMapper
from pipeline.engine import AWID2FeaturePipelineEngine
from pipeline.tests.fixtures import generate_synthetic_stream


def get_process_tree_memory_mb() -> Dict[str, float]:
    """Returns memory usage in MB for the current process and any children."""
    proc = psutil.Process(os.getpid())
    parent_rss = proc.memory_info().rss / (1024 * 1024)
    child_rss = sum(c.memory_info().rss / (1024 * 1024) for c in proc.children(recursive=True))
    total_rss = parent_rss + child_rss
    return {
        "parent_rss_mb": round(parent_rss, 2),
        "child_rss_mb": round(child_rss, 2),
        "total_tree_rss_mb": round(total_rss, 2)
    }


def execute_memory_performance_audit() -> Dict[str, Any]:
    gc.collect()
    baseline_mem = get_process_tree_memory_mb()

    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)
    engine.start_new_session("audit_memory_session")

    # Generate a reusable synthetic chunk of 2,000 packets
    chunk_size = 2000
    num_iterations = 50
    total_frames = chunk_size * num_iterations # 100,000 frames

    raw_chunk = generate_synthetic_stream(num_packets=chunk_size, start_time=1000.0, time_delta=0.001)
    mapped_chunk = mapper.map_raw_chunk(raw_chunk)

    telemetry: List[Dict[str, Any]] = []
    peak_tree_rss = baseline_mem["total_tree_rss_mb"]

    # Process 50 repeated chunks in sequence
    for iteration in range(1, num_iterations + 1):
        df_out = engine.process_chunk(mapped_chunk)
        
        # Sample memory every 5 iterations
        if iteration % 5 == 0 or iteration == 1 or iteration == num_iterations:
            current_mem = get_process_tree_memory_mb()
            if current_mem["total_tree_rss_mb"] > peak_tree_rss:
                peak_tree_rss = current_mem["total_tree_rss_mb"]
            telemetry.append({
                "iteration": iteration,
                "cumulative_frames": iteration * chunk_size,
                "parent_rss_mb": current_mem["parent_rss_mb"],
                "total_tree_rss_mb": current_mem["total_tree_rss_mb"]
            })

    gc.collect()
    final_mem = get_process_tree_memory_mb()

    # Calculate memory growth between iteration 10 and 50 (after warm-up)
    iter_10_mem = next(t["total_tree_rss_mb"] for t in telemetry if t["iteration"] == 10)
    iter_50_mem = next(t["total_tree_rss_mb"] for t in telemetry if t["iteration"] == 50)
    growth_after_warmup_mb = iter_50_mem - iter_10_mem

    # Assertions
    is_bounded = (growth_after_warmup_mb < 50.0) # Less than 50 MB drift over 80,000 frames
    below_ceiling = (peak_tree_rss <= MAX_MEMORY_RSS_MB)
    below_warning = (peak_tree_rss <= WARNING_MEMORY_RSS_MB)

    report = {
        "title": "Stage 2.0.2 Memory Boundedness and Leak Prevention Audit",
        "benchmark_parameters": {
            "chunk_size": chunk_size,
            "iterations": num_iterations,
            "total_frames_processed": total_frames,
            "configured_max_memory_mb": MAX_MEMORY_RSS_MB,
            "configured_warning_memory_mb": WARNING_MEMORY_RSS_MB
        },
        "baseline_memory_mb": baseline_mem,
        "peak_tree_memory_mb": round(peak_tree_rss, 2),
        "final_memory_mb": final_mem,
        "growth_after_warmup_mb": round(growth_after_warmup_mb, 2),
        "telemetry_samples": telemetry,
        "checks": {
            "memory_bounded_no_linear_growth": bool(is_bounded),
            "below_hard_ceiling_2500mb": bool(below_ceiling),
            "below_warning_threshold_2000mb": bool(below_warning)
        },
        "overall_memory_verdict": "PASS" if (is_bounded and below_ceiling) else "FAIL"
    }

    return report


if __name__ == "__main__":
    report = execute_memory_performance_audit()
    print(f"=== MEMORY PERFORMANCE AUDIT: {report['overall_memory_verdict']} ===")
    print(f"Baseline RSS: {report['baseline_memory_mb']['total_tree_rss_mb']} MB")
    print(f"Peak RSS: {report['peak_tree_memory_mb']} MB (Budget: {report['benchmark_parameters']['configured_max_memory_mb']} MB)")
    print(f"Post-warmup Growth: {report['growth_after_warmup_mb']} MB")

    scratch_path = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4\scratch\memory_performance_measurements.json")
    scratch_path.parent.mkdir(parents=True, exist_ok=True)
    with open(scratch_path, "w") as f:
        json.dump(report, f, indent=2)
    print(f"Measurements written to scratch: {scratch_path}")

    if report["overall_memory_verdict"] != "PASS":
        sys.exit(1)
