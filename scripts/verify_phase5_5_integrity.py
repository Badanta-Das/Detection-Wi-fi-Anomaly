#!/usr/bin/env python3
"""
scripts/verify_phase5_5_integrity.py

Read-only verification script for Phase 5.5 permanent integrity baseline.
Verifies SHA-256 hashes, file sizes, existence, deployed thresholds,
and feature-schema definitions against reports/phase5/phase5_5_integrity_manifest.json.

Exit code:
  0: All artifacts, hashes, sizes, thresholds, and schema metadata match exactly.
  1: Verification failure (hash mismatch, missing file, size deviation, or metadata drift).

NOTE: This script is strictly READ-ONLY. It never overwrites the baseline automatically.
"""

import os
import sys
import json
import hashlib
from typing import Dict, Any

MANIFEST_PATH = os.path.join(
    os.path.dirname(__file__), "..", "reports", "phase5", "phase5_5_integrity_manifest.json"
)
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def compute_sha256(filepath: str) -> str:
    """Computes exact hex SHA-256 hash of a file."""
    sha = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(65536):
            sha.update(chunk)
    return sha.hexdigest().lower()


def verify_integrity(manifest_path: str = MANIFEST_PATH) -> bool:
    """
    Verifies all artifacts and metadata listed in the manifest.
    Returns True if 100% verified, False otherwise.
    """
    print("=" * 80)
    print("PHASE 5.5 PERMANENT INTEGRITY VERIFICATION AUDIT")
    print("=" * 80)
    print(f"Target Manifest: {os.path.abspath(manifest_path)}")

    if not os.path.isfile(manifest_path):
        print(f"[FAIL] Manifest file does not exist: {manifest_path}")
        return False

    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    artifacts = manifest.get("artifacts", [])
    if not artifacts:
        print("[FAIL] No artifacts declared in manifest.")
        return False

    all_passed = True

    print("\n--- 1. ARTIFACT INTEGRITY (SHA-256 & FILE SIZE) ---")
    for art in artifacts:
        rel_path = art["relative_path"]
        expected_hash = art["sha256"].lower()
        expected_size = art["size_bytes"]
        full_path = os.path.join(BASE_DIR, rel_path)

        if not os.path.isfile(full_path):
            print(f"[FAIL] Missing artifact: {rel_path} (full path: {full_path})")
            all_passed = False
            continue

        actual_size = os.path.getsize(full_path)
        actual_hash = compute_sha256(full_path)

        size_ok = (actual_size == expected_size)
        hash_ok = (actual_hash == expected_hash)

        if size_ok and hash_ok:
            print(f"[PASS] {rel_path}")
            print(f"       SHA-256: {actual_hash}")
            print(f"       Size:    {actual_size} bytes")
        else:
            all_passed = False
            print(f"[FAIL] Integrity violation in: {rel_path}")
            if not size_ok:
                print(f"       Size mismatch: expected {expected_size}, got {actual_size}")
            if not hash_ok:
                print(f"       Hash mismatch:")
                print(f"         Expected: {expected_hash}")
                print(f"         Actual:   {actual_hash}")

    print("\n--- 2. SCHEMA & THRESHOLD METADATA VERIFICATION ---")
    meta = manifest.get("system_metadata", {})
    expected_meta = {
        "level_a_features_count": 42,
        "level_b_features_count": 7,
        "combined_features_count": 49,
        "host_ip_features_count": 19,
        "level_a_deployed_threshold": -0.089914,
        "level_b_deployed_threshold": -0.112306,
        "feature_schema_version": "1.0-AWID3"
    }

    for key, exp_val in expected_meta.items():
        act_val = meta.get(key)
        if act_val == exp_val:
            print(f"[PASS] Metadata '{key}': {act_val}")
        else:
            all_passed = False
            print(f"[FAIL] Metadata mismatch for '{key}': expected {exp_val}, got {act_val}")

    print("=" * 80)
    if all_passed:
        print("[SUCCESS] All Phase 5.5 artifacts, hashes, sizes, thresholds, and schemas VERIFIED.")
        return True
    else:
        print("[ERROR] Integrity verification FAILED. One or more artifacts or metadata mismatched.")
        print("Note: Automatic overwrite is disabled. Requires manual verification and remediation.")
        return False


if __name__ == "__main__":
    success = verify_integrity()
    sys.exit(0 if success else 1)
