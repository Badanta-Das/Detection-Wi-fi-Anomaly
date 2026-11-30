"""
Central Unified Test Runner
Wi-Fi Network Anomaly Detection System (Phases 1 - 5.6)

Discovers, isolates, and executes tests organized by category:
  1. unit          - Core pipelines, backend CRUD, model evaluation, investigation engine
  2. integration   - Live monitoring SSE, telemetry streaming, PCAP replay, dataset lab
  3. security      - Adversarial event immutability, custody ledger, tamper detection, encapsulation
  4. compatibility - Windows Npcap adapter discovery, elevated capture harness, host capture
  5. frontend      - Dashboard HTML rendering, navigation pages, DOM elements, static assets

Features:
  - Discovers all registered test suites across organized folders.
  - Runs each test suite in isolation.
  - Continues running remaining suites even if an earlier suite fails.
  - Displays a clean tabular summary of passed, failed, errored, and skipped tests.
  - Shows detailed failure diagnostics and tracebacks.
  - Returns a non-zero exit code if any test fails.
  - Supports filtering by category or running individual suites.
"""

import sys
import os
import time
import argparse
import unittest
from typing import Dict, List, Any

# Ensure project root is in sys.path
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

TESTS_DIR = os.path.join(PROJECT_ROOT, "tests")

CATEGORIES = {
    "unit": {
        "name": "Unit Tests",
        "dir": os.path.join(TESTS_DIR, "unit"),
        "description": "Streaming pipeline, backend CRUD, model evaluation, investigation manager",
    },
    "integration": {
        "name": "Integration Tests",
        "dir": os.path.join(TESTS_DIR, "integration"),
        "description": "Live monitoring telemetry, SSE broadcast, PCAP replay, dataset laboratory",
    },
    "security": {
        "name": "Security & Forensic Tests",
        "dir": os.path.join(TESTS_DIR, "security"),
        "description": "Adversarial integrity, event immutability, tamper detection, PCAP encapsulation",
    },
    "compatibility": {
        "name": "Compatibility Tests",
        "dir": os.path.join(TESTS_DIR, "compatibility"),
        "description": "Windows Npcap discovery, Wi-Fi Direct filtering, host capture acceptance",
    },
    "frontend": {
        "name": "Frontend Tests",
        "dir": os.path.join(TESTS_DIR, "frontend"),
        "description": "Dashboard routes, DOM structure, static assets, page containers",
    },
}


class DetailedTestResult(unittest.TextTestResult):
    """Custom TestResult that preserves execution details per suite."""

    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.successes = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.successes.append(test)


def run_category(cat_key: str, cat_info: Dict[str, Any], verbose: bool = False) -> Dict[str, Any]:
    """Execute all tests in a category directory in isolation."""
    cat_dir = cat_info["dir"]
    cat_name = cat_info["name"]

    print(f"\n{'='*78}")
    print(f"RUNNING SUITE: {cat_name} ({cat_key})")
    print(f"Directory:     {cat_dir}")
    print(f"Description:   {cat_info['description']}")
    print(f"{'='*78}")

    if not os.path.isdir(cat_dir):
        print(f"[!] Directory missing: {cat_dir}")
        return {
            "key": cat_key,
            "name": cat_name,
            "total": 0,
            "passed": 0,
            "failed": 0,
            "errors": 1,
            "skipped": 0,
            "duration": 0.0,
            "failure_details": [("ConfigurationError", f"Directory missing: {cat_dir}")],
            "status": "FAIL",
        }

    loader = unittest.TestLoader()
    suite = loader.discover(start_dir=cat_dir, pattern="test_*.py", top_level_dir=PROJECT_ROOT)
    total_discovered = suite.countTestCases()

    if total_discovered == 0:
        print(f"[!] Warning: No tests discovered in {cat_dir}")

    runner = unittest.TextTestRunner(
        verbosity=2 if verbose else 1,
        resultclass=DetailedTestResult
    )

    t_start = time.time()
    result = runner.run(suite)
    duration = time.time() - t_start

    passed = len(result.successes)
    failed = len(result.failures)
    errors = len(result.errors)
    skipped = len(result.skipped)

    failure_details = []
    for test, err in result.failures:
        failure_details.append((str(test), "FAILURE", err))
    for test, err in result.errors:
        failure_details.append((str(test), "ERROR", err))

    status = "PASS" if (failed == 0 and errors == 0) else "FAIL"

    return {
        "key": cat_key,
        "name": cat_name,
        "total": total_discovered,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "duration": duration,
        "failure_details": failure_details,
        "status": status,
    }


def main():
    parser = argparse.ArgumentParser(
        description="Unified Test Runner for Wi-Fi Anomaly Detection System."
    )
    parser.add_argument(
        "category",
        nargs="?",
        default="all",
        choices=["all"] + list(CATEGORIES.keys()),
        help="Test category to run (default: 'all')",
    )
    parser.add_argument(
        "-c", "--category-flag",
        dest="cat_flag",
        choices=list(CATEGORIES.keys()),
        help="Alternative flag to select test category",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Run tests with verbose output",
    )
    parser.add_argument(
        "-l", "--list",
        action="store_true",
        help="List all registered test categories and exit",
    )
    args = parser.parse_args()

    if args.list:
        print("\nRegistered Test Categories:")
        print(f"{'Category':<15} | {'Name':<28} | {'Description'}")
        print("-" * 78)
        for k, v in CATEGORIES.items():
            print(f"{k:<15} | {v['name']:<28} | {v['description']}")
        sys.exit(0)

    selected_category = args.cat_flag if args.cat_flag else args.category
    targets = (
        list(CATEGORIES.keys())
        if selected_category == "all"
        else [selected_category]
    )

    print("=" * 78)
    print("WI-FI NETWORK ANOMALY DETECTION SYSTEM — UNIFIED TEST RUNNER")
    print(f"Target Selection: {selected_category.upper()}")
    print(f"Categories to run: {', '.join(targets)}")
    print("=" * 78)

    t_global_start = time.time()
    results = []

    for cat_key in targets:
        cat_info = CATEGORIES[cat_key]
        try:
            res = run_category(cat_key, cat_info, verbose=args.verbose)
            results.append(res)
        except Exception as e:
            print(f"[!] Unhandled exception running category {cat_key}: {e}")
            results.append({
                "key": cat_key,
                "name": cat_info["name"],
                "total": 0,
                "passed": 0,
                "failed": 0,
                "errors": 1,
                "skipped": 0,
                "duration": 0.0,
                "failure_details": [(cat_key, "EXCEPTION", str(e))],
                "status": "FAIL",
            })

    global_duration = time.time() - t_global_start

    # Print Summary Table
    print("\n" + "=" * 78)
    print("TEST EXECUTION SUMMARY")
    print("=" * 78)
    print(f"{'Category':<16} | {'Total':<6} | {'Passed':<6} | {'Failed':<6} | {'Errors':<6} | {'Skipped':<7} | {'Duration':<8} | {'Status'}")
    print("-" * 78)

    grand_total = 0
    grand_passed = 0
    grand_failed = 0
    grand_errors = 0
    grand_skipped = 0

    all_failures = []

    for r in results:
        grand_total += r["total"]
        grand_passed += r["passed"]
        grand_failed += r["failed"]
        grand_errors += r["errors"]
        grand_skipped += r["skipped"]
        status_str = f"[\033[92mPASS\033[0m]" if r["status"] == "PASS" else f"[\033[91mFAIL\033[0m]"
        # Plain text status if ANSI colors not supported
        status_plain = f"[{r['status']}]"
        print(f"{r['name']:<16} | {r['total']:<6} | {r['passed']:<6} | {r['failed']:<6} | {r['errors']:<6} | {r['skipped']:<7} | {r['duration']:<7.2f}s | {status_plain}")

        if r["failure_details"]:
            all_failures.extend(r["failure_details"])

    print("-" * 78)
    overall_status = "PASS" if (grand_failed == 0 and grand_errors == 0) else "FAIL"
    print(f"{'TOTAL':<16} | {grand_total:<6} | {grand_passed:<6} | {grand_failed:<6} | {grand_errors:<6} | {grand_skipped:<7} | {global_duration:<7.2f}s | [{overall_status}]")
    print("=" * 78)

    # Detailed Failure Diagnostics
    if all_failures:
        print("\n" + "!" * 78)
        print(f"FAILURE AND ERROR DIAGNOSTICS ({len(all_failures)} issues)")
        print("!" * 78)
        for idx, (test_name, kind, err_trace) in enumerate(all_failures, 1):
            print(f"\n[{idx}] {kind}: {test_name}")
            print("-" * 78)
            print(err_trace.strip())
        print("!" * 78)

    # Exit code determination
    if overall_status == "PASS":
        print(f"\n[SUCCESS] All {grand_total} tests executed and PASSED cleanly.")
        sys.exit(0)
    else:
        print(f"\n[FAILURE] Suite execution failed: {grand_failed} failures, {grand_errors} errors.")
        sys.exit(1)


if __name__ == "__main__":
    main()
