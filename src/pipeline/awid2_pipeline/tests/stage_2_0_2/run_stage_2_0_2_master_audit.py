"""
Stage 2.0.2 Master Audit Runner
Executes all Stage 2.0.2 audit test suites and unit tests sequentially,
aggregates all telemetry and validation results, and generates stage_2_0_2_execution.log.
"""

import sys
import subprocess
import time
from pathlib import Path

WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
VENV_PYTHON = Path(r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe")

AUDIT_DIR = NEW_DATASET_ROOT / "pipeline" / "tests" / "stage_2_0_2"
UNIT_TEST_DIR = NEW_DATASET_ROOT / "pipeline" / "tests"
SCRATCH_DIR = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4\scratch")

AUDIT_SCRIPTS = [
    # Stage 2.0.2 Dedicated Independent Audit Suites
    ("Stage 2.0.2 Independent 49-Feature Audit", AUDIT_DIR / "audit_49_features.py"),
    ("Stage 2.0.2 13 Quality Gates Corruption Audit", AUDIT_DIR / "audit_gate_corruption.py"),
    ("Stage 2.0.2 Temporal & Sequence Logic Audit", AUDIT_DIR / "audit_temporal_sequence.py"),
    ("Stage 2.0.2 Source Compatibility & Path Resolution Audit", AUDIT_DIR / "audit_source_compatibility.py"),
    ("Stage 2.0.2 Memory Boundedness & Performance Telemetry", AUDIT_DIR / "audit_memory_performance.py"),
    ("Stage 2.0.2 Reliability, Isolation & Checkpoint Audit", AUDIT_DIR / "audit_reliability_checkpoint.py"),
    # Existing Baseline Unit Test Suites
    ("Baseline 49-Feature Engine Tests", UNIT_TEST_DIR / "test_49_features.py"),
    ("Baseline Validation Gates Tests", UNIT_TEST_DIR / "test_validation_gates.py"),
    ("Baseline Temporal Logic Tests", UNIT_TEST_DIR / "test_temporal_logic.py"),
    ("Baseline Parallel & Reliability Tests", UNIT_TEST_DIR / "test_parallel_reliability.py")
]


def run_master_audit():
    log_lines = []
    log_lines.append("=" * 80)
    log_lines.append("AWID2 STAGE 2.0.2 MASTER AUDIT EXECUTION LOG")
    log_lines.append(f"Timestamp: {time.strftime('%Y-%m-%d %H:%M:%S')}")
    log_lines.append(f"Interpreter: {VENV_PYTHON}")
    log_lines.append("=" * 80)
    log_lines.append("")

    all_passed = True
    start_total = time.time()

    for title, script_path in AUDIT_SCRIPTS:
        log_lines.append("-" * 80)
        log_lines.append(f"STARTING: {title}")
        log_lines.append(f"Target: {script_path}")
        log_lines.append("-" * 80)
        t0 = time.time()

        res = subprocess.run(
            [str(VENV_PYTHON), str(script_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace"
        )
        elapsed = time.time() - t0

        log_lines.append(f"Exit Code: {res.returncode} (Elapsed: {elapsed:.2f}s)")
        log_lines.append("STDOUT:")
        log_lines.append(res.stdout.strip())
        if res.stderr.strip():
            log_lines.append("STDERR:")
            log_lines.append(res.stderr.strip())

        if res.returncode == 0:
            log_lines.append(f"RESULT: PASS [{title}]")
        else:
            log_lines.append(f"RESULT: FAIL [{title}]")
            all_passed = False

        log_lines.append("")

    total_elapsed = time.time() - start_total
    log_lines.append("=" * 80)
    log_lines.append(f"MASTER AUDIT COMPLETED in {total_elapsed:.2f}s")
    log_lines.append(f"OVERALL STAGE 2.0.2 VERDICT: {'ALL SUITES PASSED' if all_passed else 'FAILURES DETECTED'}")
    log_lines.append("=" * 80)

    log_content = "\n".join(log_lines)
    print(log_content)

    scratch_log = SCRATCH_DIR / "stage_2_0_2_execution.log"
    scratch_log.parent.mkdir(parents=True, exist_ok=True)
    with open(scratch_log, "w", encoding="utf-8") as f:
        f.write(log_content)
    print(f"Log written to: {scratch_log}")

    if not all_passed:
        sys.exit(1)


if __name__ == "__main__":
    run_master_audit()
