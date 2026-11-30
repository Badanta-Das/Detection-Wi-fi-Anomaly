# AWID2 — REDUCED_TEST PROCESSING & VALIDATION REPORT

**Status:** `COMPLETED_AND_VALIDATED`  
**Verdict:** **PASSED** (Passed 13 / 13 Quality Gates)  
**Processed Rows:** `575,643` / `575,643` (100.00%)  
**Total Runtime:** `21.90` seconds (`26,289.5` rows/sec)  
**Peak Process-Tree RSS:** `394.82` MB  

---

## 1. Parquet Storage Artifacts

| Artifact | Size on Disk | SHA-256 Digest |
| :--- | :--- | :--- |
| `features.parquet` | 23,749,343 bytes | `3154133aff8ae2b7c155735d15ac61a49fa1bfc2b1a427b1090753269c46f482` |
| `labels_cls.parquet` | 5,716,150 bytes | `710a9cabf7527643a97cba285ff58cfe43de4ecab77c6612e421c3d4de6703cb` |
| `labels_atk.parquet` | 5,717,553 bytes | `21d22f68b2c74a59557d9a8c8e0f88122f6b6bb5bafec686bda24967286f154b` |

---

## 2. Ground-Truth Label Distribution

### CLS (Macro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 530,785 | 92.21% |
| `impersonation` | 20,079 | 3.49% |
| `injection` | 16,682 | 2.90% |
| `flooding` | 8,097 | 1.41% |

### ATK (Micro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 530,785 | 92.21% |
| `hirte` | 19,089 | 3.32% |
| `arp` | 13,644 | 2.37% |
| `deauthentication` | 4,445 | 0.77% |
| `chop_chop` | 2,871 | 0.50% |
| `cts` | 1,759 | 0.31% |
| `evil_twin` | 611 | 0.11% |
| `beacon` | 599 | 0.10% |
| `amok` | 477 | 0.08% |
| `cafe_latte` | 379 | 0.07% |
| `probe_request` | 369 | 0.06% |
| `rts` | 199 | 0.03% |
| `fragmentation` | 167 | 0.03% |
| `power_saving` | 165 | 0.03% |
| `disassociation` | 84 | 0.01% |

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
| File `1` | 575,643 | 21.90s | 26,289.5 r/s |
