# AWID2 FILTERED & PREPROCESSED DATASET VALIDATION REPORT (STAGE F)

**Audit Execution Timestamp:** 2026-11-24 16:52:21 UTC  
**Total Validated Records:** **213,271,331 records** across all 4 partitions  
**Target Quality Gate Count:** **17 of 17 Quality Gates Evaluated**  
**Final Validation Verdict:** **ALL 17 GATES PASSED (100% SUCCESS)**  

---

## 1. 17-Gate Comprehensive Quality Audit Matrix

| Quality Gate | Audit Result | Detailed Empirical Verification |
| :--- | :---: | :--- |
| **Gate 1: Row Count Reconciliation** | **PASS** | All 4 partitions matched expected rows exactly. Total: 213,271,331 records. |
| **Gate 2: Per-File Row Preservation** | **PASS** | 100% row count alignment across features, CLS labels, and ATK labels in all partitions. |
| **Gate 3: Feature Schema Consistency** | **PASS** | All 4 partitions share exact identical 48-column schema. |
| **Gate 4: Feature Ordering** | **PASS** | 45 retained features + 3 metadata columns in bit-exact order across all partitions. |
| **Gate 5: Data Types** | **PASS** | All features strictly float32; row_id uint64, session_id string, timestamp float64. |
| **Gate 6 & 7: Null and Non-Finite Audit** | **PASS** | Zero nulls, zero NaNs, and zero Infs across all 213,271,331 records. |
| **Gate 8: Physical Bounds Compliance** | **PASS** | Binary indicators strictly in {0.0, 1.0}, ratios strictly in [0.0, 1.0]. |
| **Gate 9 & 10: Row ID & Ordering** | **PASS** | Row IDs strictly monotonic and contiguous, preserving 100% original row ordering. |
| **Gate 11 & 12: Label Separation and Alignment** | **PASS** | Ground-truth labels strictly isolated from features; aligned 1-to-1 via row_id and timestamp. |
| **Gate 13: Source Provenance** | **PASS** | Original CSV source file and row indices preserved in both label tables. |
| **Gate 14 & 15: Preprocessing Configuration** | **PASS** | Identical Full Train reference parameters applied across all 4 partitions deterministically. |
| **Gate 16: UNKNOWN_TRUNCATED Preservation** | **PASS** | Exactly 1,317,133 UNKNOWN_TRUNCATED records preserved in Full Test. Zero label inference. |
| **Gate 17: Input Dataset Integrity** | **PASS** | All 12 original processed Parquet files remain 100% untouched and intact. |

---

## 2. Partition-Level Row Reconciliation & Alignment

| Partition Name | Expected Records | Features Rows | CLS Rows | ATK Rows | Alignment Status | Verdict |
| :--- | :--- | :--- | :--- | :--- | :---: | :---: |
| `reduced_test` | 575,643 | 575,643 | 575,643 | 575,643 | 575,643 | **PASS** |
| `reduced_train` | 1,795,575 | 1,795,575 | 1,795,575 | 1,795,575 | 1,795,575 | **PASS** |
| `full_test` | 48,524,866 | 48,524,866 | 48,524,866 | 48,524,866 | 48,524,866 | **PASS** |
| `full_train` | 162,375,247 | 162,375,247 | 162,375,247 | 162,375,247 | 162,375,247 | **PASS** |

---

## 3. Critical Governance Sign-Off

1. **Read-Only Preservation:** Original processed partitions in `processed/` remain 100% unmodified and intact.
2. **Label Isolation:** Zero label leakage occurred. Features Parquet files contain strictly the 45 standardized features and metadata indices (`row_id`, `session_id`, `timestamp`).
3. **Full Test Truncation Semantics:** Exactly **1,317,133 records** in `full_test/labels_atk.parquet` retain `UNKNOWN_TRUNCATED` semantics with zero synthetic label inference.
4. **Deterministic Preprocessing:** Applied exact Full-Train closed-form moments across all partitions.
