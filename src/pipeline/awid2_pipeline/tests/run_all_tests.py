"""
Master Test Runner for AWID2 Pipeline Stage 2.0.1 Verification
Executes all test suites in sequence, aggregates results, and generates a unified execution log.
"""

import sys
import io
import time
from pathlib import Path

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
if str(NEW_DATASET_ROOT) not in sys.path:
    sys.path.insert(0, str(NEW_DATASET_ROOT))

from pipeline.tests.test_49_features import run_49_feature_tests
from pipeline.tests.test_temporal_logic import run_all_temporal_tests
from pipeline.tests.test_validation_gates import run_all_gate_tests
from pipeline.tests.test_parallel_reliability import run_all_parallel_tests


def run_full_verification() -> bool:
    start_time = time.time()
    log_lines = []

    def log(msg: str):
        print(msg)
        log_lines.append(msg)

    log("=" * 80)
    log("AWID2 PIPELINE STAGE 2.0.1 — COMPLETE SYNTHETIC VERIFICATION EXECUTION")
    log(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    log("=" * 80)

    # 1. 49-Feature Verification
    log("\n[1/4] EXECUTING 49-FEATURE INDEPENDENT VERIFICATION SUITE...")
    feat_matrix, feat_summary = run_49_feature_tests()
    log(f"  Passed: {feat_summary['features_passed']}/{feat_summary['total_features_tested']} ({feat_summary['pass_rate_pct']}%)")
    log(f"  Failed: {feat_summary['features_failed']}")
    if feat_summary["features_failed"] > 0:
        log("  FAIL: Feature verification encountered failures!")
        return False

    # 2. Temporal & Sequence Logic
    log("\n[2/4] EXECUTING TEMPORAL & SEQUENCE LOGIC SUITE...")
    temp_summary = run_all_temporal_tests()
    log(f"  Passed: {temp_summary['passed_count']}/{temp_summary['total_tests']}")
    log(f"  Failed: {temp_summary['failed_count']}")
    for t_name, t_res in temp_summary["test_details"].items():
        st = "PASS" if t_res["passed"] else f"FAIL ({t_res['error']})"
        log(f"    [{st}] {t_name}")
    if not temp_summary["all_passed"]:
        log("  FAIL: Temporal logic verification encountered failures!")
        return False

    # 3. 13 Quality Validation Gates
    log("\n[3/4] EXECUTING 13 QUALITY VALIDATION GATES SUITE...")
    gate_summary = run_all_gate_tests()
    log(f"  Passed: {gate_summary['passed_count']}/{gate_summary['total_tests']}")
    log(f"  Failed: {gate_summary['failed_count']}")
    for g_name, g_res in gate_summary["test_details"].items():
        st = "PASS" if g_res["passed"] else f"FAIL ({g_res['error']})"
        log(f"    [{st}] {g_name}")
    if not gate_summary["all_passed"]:
        log("  FAIL: Quality gate verification encountered failures!")
        return False

    # 4. Parallelism & Reliability
    log("\n[4/4] EXECUTING PARALLELISM & RELIABILITY SUITE...")
    par_summary = run_all_parallel_tests()
    log(f"  Passed: {par_summary['passed_count']}/{par_summary['total_tests']}")
    log(f"  Failed: {par_summary['failed_count']}")
    for p_name, p_res in par_summary["test_details"].items():
        st = "PASS" if p_res["passed"] else f"FAIL ({p_res['error']})"
        log(f"    [{st}] {p_name}")
    if not par_summary["all_passed"]:
        log("  FAIL: Parallelism & reliability verification encountered failures!")
        return False

    elapsed = time.time() - start_time
    log("\n" + "=" * 80)
    log(f"ALL TEST SUITES PASSED CLEANLY IN {elapsed:.2f} SECONDS!")
    log("STAGE 2.0.1 SYNTHETIC VERIFICATION COMPLETED WITH ZERO DEFECTS.")
    log("=" * 80)

    # Save log lines to scratch
    scratch_log = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4\scratch\test_execution.log")
    scratch_log.parent.mkdir(parents=True, exist_ok=True)
    scratch_log.write_text("\n".join(log_lines), encoding="utf-8")
    return True


if __name__ == "__main__":
    success = run_full_verification()
    if not success:
        sys.exit(1)
