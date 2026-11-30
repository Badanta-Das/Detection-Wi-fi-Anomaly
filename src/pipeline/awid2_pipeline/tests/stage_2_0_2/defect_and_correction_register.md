# AWID2 Stage 2.0.2 — Defect and Correction Register

## 1. Overview & Quality Governance

This register documents all confirmed implementation anomalies, architectural mismatches, and test stub defects identified and permanently remediated during Stages 2.0.1 and 2.0.2. Every entry includes confirmed root cause, exact files and line numbers affected, remediation action, and post-fix empirical verification.

| Defect ID | Component | Severity | Description | Status |
| :--- | :--- | :--- | :--- | :--- |
| **DEFECT-001** | `pipeline/config.py` | MAJOR | Nested directory structure caused path resolution failure | **VERIFIED RESOLVED** |
| **DEFECT-002** | `pipeline/orchestrator.py` | MAJOR | Inter-file session reset violated continuous capture semantics | **VERIFIED RESOLVED** |
| **DEFECT-003** | `pipeline/validator.py`, `test_validation_gates.py` | CRITICAL | GATE-13 test stub incompleteness & boundary hardening | **VERIFIED RESOLVED** |
| **DEFECT-004** | `feature_validation_matrix_49.csv` | MINOR | Typo in workspace mirror line 50 | **VERIFIED RESOLVED** |
| **DEFECT-005** | `test_validation_gates.py` | MINOR | Missing `Tuple` type annotation import | **VERIFIED RESOLVED** |

---

## 2. Detailed Defect Investigations & Resolutions

### DEFECT-001: Nested Directory Structure Path Resolution Error
- **Component**: [config.py](file:///d:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/pipeline/config.py)
- **Severity**: MAJOR
- **Discovery**: An initial inspection command attempting to read `D:\Study\Unsupervised Learning\Datasets for projects\DATASET\AWID-CLS-R-Tst\1` threw `FileNotFoundError: [Errno 2] No such file or directory`. This triggered a false concern that columns 46 (`datarate`) and 60 (`signal`) were missing.
- **Root Cause**: The uncompressed AWID2 archives in Drive D unpack into a nested directory layout (`AWID-CLS-R-Tst/AWID-CLS-R-Tst/1`).
- **Remediation**:
  1. Updated `PARTITIONS_CONFIG` in `config.py` to target the verified nested directory structure.
  2. Implemented `is_nested: True` attribute.
  3. Added `audit_source_compatibility.py` verifying all 110 file pairs (220 CSV files) exist and are 100% accessible.
  4. Verified that Col 46 contains IEEE 802.11 rates in Mbps (`54`, `24`, `1`, etc.) and Col 60 contains antenna dBm signal powers (`-25`, `-26`, `-65`, etc.).
- **Verification Evidence**: `source_compatibility_report.json` confirmed 220/220 files present with 155 intact columns.

---

### DEFECT-002: Capture Session Continuity vs Per-File Reset Assumption
- **Component**: [orchestrator.py](file:///d:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/pipeline/orchestrator.py#L57-L103)
- **Severity**: MAJOR
- **Discovery**: Initial pipeline design assumed each numbered CSV file represented a separate, isolated capture session and called `engine.start_new_session()` between files.
- **Root Cause**: Empirical analysis of frame epoch timestamps across Full Test (files 1–12) and Full Train (files 1–96) proved that consecutive files are seamless 1-hour ($3600.0\text{s}$) segments of a single continuous Wi-Fi capture session. The inter-file timestamp delta between the last frame of file $k$ and first frame of file $k+1$ is $+21\,\mu\text{s}$ to $+31\,\text{ms}$ with zero timestamp regressions.
- **Remediation**:
  1. Changed `reset_between_files` default parameter to `False` in `PipelineOrchestrator.process_partition()`.
  2. Preserved sequence tracker state dictionaries, rolling window deques, and time window buffers continuously across sequential files within a partition.
  3. Reset state strictly at partition boundaries.
- **Verification Evidence**: `audit_temporal_sequence.py` verified rolling window and sequence tracking continuity across multiple chunks and simulated sequential files.

---

### DEFECT-003: GATE-13 Sentinel Test Stub Incompleteness & Boundary Hardening
- **Component**: [validator.py](file:///d:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/pipeline/validator.py#L327-L380), [test_validation_gates.py](file:///d:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/pipeline/tests/test_validation_gates.py#L225-L290)
- **Severity**: CRITICAL
- **Discovery**: `test_gate_13_sentinel_rule` in `test_validation_gates.py` had an unasserted return statement for Full Test (`return True` without asserting boundary condition), and `validator.py` lacked granular checks by `source_row_index` for Session 9.
- **Root Cause**: Sentinel validation was only checking global sentinel counts rather than enforcing exact row-level index placement ($source\_row\_index \ge 3,211,471$).
- **Remediation**:
  1. Hardened `validator.py` with 5 strict rules:
     - Rule 1: `labels_cls` must NEVER contain `UNKNOWN_TRUNCATED`.
     - Rule 2: Files other than Session 9 in Full Test must have 0 sentinels.
     - Rule 3: Session 9 must have 0 sentinels for $source\_row\_index < 3,211,471$ and 100% sentinels for $source\_row\_index \ge 3,211,471$.
     - Rule 4: If full partition size is audited, total sentinels must equal exact unmatched rows ($1,317,133$).
     - Rule 5: Intact partitions (Full Train, Reduced Train, Reduced Test) must have 0 sentinels.
  2. Rewrote `test_gate_13_sentinel_rule` with 5 adversarial test cases.
  3. Added 5 corruption tests (TEST-13A to TEST-13E) in `audit_gate_corruption.py`.
- **Verification Evidence**: All 5 corruption scenarios fail-closed; clean test passes 100%.

---

### DEFECT-004: Typo in Workspace Mirror of Feature Validation Matrix
- **Component**: `src/pipeline/awid2_pipeline/reports/feature_validation_matrix_49.csv`
- **Severity**: MINOR
- **Discovery**: Stage 2.0.1 directory synchronization check flagged a 1-character discrepancy on line 50.
- **Root Cause**: Stray character introduced during manual file inspection.
- **Remediation**: Overwrote mirror with verified clean copy. Generated independent ground-truth verification script `audit_49_features.py` producing `stage_2_0_2_feature_audit_matrix_49.csv`.
- **Verification Evidence**: `stage_2_0_2_feature_audit_matrix_49.csv` passed 49/49 features with zero discrepancies.

---

### DEFECT-005: Missing Tuple Type Annotation Import
- **Component**: [test_validation_gates.py](file:///d:/Study/Unsupervised%20Learning/Datasets%20for%20projects/New%20dataset/pipeline/tests/test_validation_gates.py#L25)
- **Severity**: MINOR
- **Discovery**: Syntax error `NameError: name 'Tuple' is not defined` occurred during strict type checking.
- **Root Cause**: Missing `Tuple` in `from typing import ...`.
- **Remediation**: Added `Tuple` to typing imports.
- **Verification Evidence**: All tests in `test_validation_gates.py` execute without error.
