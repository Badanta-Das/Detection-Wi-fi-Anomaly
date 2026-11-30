# AWID2 — REDUCED_TRAIN PROCESSING & VALIDATION REPORT

**Status:** `COMPLETED_AND_VALIDATED`  
**Verdict:** **PASSED** (Passed 13 / 13 Quality Gates)  
**Processed Rows:** `1,795,575` / `1,795,575` (100.00%)  
**Total Runtime:** `68.93` seconds (`26,049.1` rows/sec)  
**Peak Process-Tree RSS:** `464.71` MB  

---

## 1. Parquet Storage Artifacts

| Artifact | Size on Disk | SHA-256 Digest |
| :--- | :--- | :--- |
| `features.parquet` | 71,154,363 bytes | `5673feca264f7d72012980824d4c5ffaee69a822ec9fb42662217c344a59df1f` |
| `labels_cls.parquet` | 17,833,680 bytes | `6cf154d396581e0d9658dc1f5607ceb17e4d61fe2901b27f3748aa66d2e4c98d` |
| `labels_atk.parquet` | 17,834,142 bytes | `2692f4cfc44d40bb0909b8f22192a3a77a00696344d57a2f4a74253831cbb675` |

---

## 2. Ground-Truth Label Distribution

### CLS (Macro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 1,633,190 | 90.96% |
| `injection` | 65,379 | 3.64% |
| `impersonation` | 48,522 | 2.70% |
| `flooding` | 48,484 | 2.70% |

### ATK (Micro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 1,633,190 | 90.96% |
| `arp` | 64,609 | 3.60% |
| `cafe_latte` | 45,889 | 2.56% |
| `amok` | 31,180 | 1.74% |
| `deauthentication` | 10,447 | 0.58% |
| `authentication_request` | 3,500 | 0.19% |
| `evil_twin` | 2,633 | 0.15% |
| `beacon` | 1,799 | 0.10% |
| `probe_response` | 1,558 | 0.09% |
| `fragmentation` | 770 | 0.04% |

---

## 3. Quality Gate Evaluation (13 / 13 Passed)

| Gate ID | Verdict |
| :--- | :--- |
| `GATE-01_row_count_preservation` | **PASS** |
| `GATE-02_per_file_reconciliation` | **PASS** |
| `GATE-03_feature_schema` | **PASS** |
| `GATE-04_float32_dtypes` | **PASS** |
| `GATE-05_null_and_nan_separation` | **PASS** |
| `GATE-06_infinity_detection` | **PASS** |
| `GATE-07_physical_feature_bounds` | **PASS** |
| `GATE-08_feature_label_separation` | **PASS** |
| `GATE-09_unique_continuous_row_ids` | **PASS** |
| `GATE-10_cross_file_row_correspondence` | **PASS** |
| `GATE-11_source_provenance` | **PASS** |
| `GATE-12_timestamp_session_validation` | **PASS** |
| `GATE-13_sentinel_truncation_rule` | **PASS** |

---

## 4. Per-File Reconciliation & Throughput

| File ID | Rows Processed | Runtime | Throughput |
| :--- | :--- | :--- | :--- |
| File `1` | 1,795,575 | 68.81s | 26,093.3 r/s |
