# AWID2 — FULL_TEST PROCESSING & VALIDATION REPORT

**Status:** `COMPLETED_AND_VALIDATED`  
**Verdict:** **PASSED** (Passed 13 / 13 Quality Gates)  
**Processed Rows:** `48,524,866` / `48,524,866` (100.00%)  
**Total Runtime:** `1526.71` seconds (`31,784.0` rows/sec)  
**Peak Process-Tree RSS:** `625.12` MB  

---

## 1. Parquet Storage Artifacts

| Artifact | Size on Disk | SHA-256 Digest |
| :--- | :--- | :--- |
| `features.parquet` | 1,723,131,862 bytes | `f2c83ebf90c109ff1806c4474260b77184769f773a49b2febeb51989e5a4855f` |
| `labels_cls.parquet` | 459,713,919 bytes | `b264e2aa5603f4216eb561a64282ea9f7ae72c69342fec4f8268df3a9778b64b` |
| `labels_atk.parquet` | 459,694,543 bytes | `557c32752daf2755532a7a2a2a70aaad120ecf53417ecb18c12d1cd1d678188c` |

---

## 2. Ground-Truth Label Distribution

### CLS (Macro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 47,325,477 | 97.53% |
| `injection` | 523,942 | 1.08% |
| `impersonation` | 477,514 | 0.98% |
| `flooding` | 197,933 | 0.41% |

### ATK (Micro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 46,020,090 | 94.84% |
| `UNKNOWN_TRUNCATED` | 1,317,133 | 2.71% |
| `arp` | 500,823 | 1.03% |
| `hirte` | 433,750 | 0.89% |
| `cts` | 38,359 | 0.08% |
| `disassociation` | 34,871 | 0.07% |
| `authentication_request` | 34,833 | 0.07% |
| `deauthentication` | 33,362 | 0.07% |
| `chop_chop` | 22,879 | 0.05% |
| `cafe_latte` | 16,719 | 0.03% |
| `evil_twin` | 15,807 | 0.03% |
| `power` | 13,551 | 0.03% |
| `rts` | 13,536 | 0.03% |
| `probe_request` | 10,981 | 0.02% |
| `probe_response` | 8,578 | 0.02% |
| `beacon` | 5,498 | 0.01% |
| `amok` | 3,856 | 0.01% |
| `fragmentation` | 240 | 0.00% |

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
| File `1` | 2,407,772 | 86.68s | 27,778.1 r/s |
| File `2` | 1,805,989 | 74.15s | 24,355.3 r/s |
| File `3` | 5,010,018 | 151.97s | 32,967.6 r/s |
| File `4` | 3,304,609 | 85.47s | 38,662.1 r/s |
| File `5` | 2,070,288 | 71.58s | 28,922.7 r/s |
| File `6` | 1,664,832 | 58.66s | 28,379.3 r/s |
| File `7` | 3,070,335 | 110.54s | 27,776.9 r/s |
| File `8` | 3,807,535 | 121.48s | 31,343.4 r/s |
| File `9` | 4,528,604 | 88.84s | 50,974.0 r/s |
| File `10` | 3,771,420 | 74.75s | 50,450.7 r/s |
| File `11` | 10,864,190 | 196.94s | 55,165.6 r/s |
| File `12` | 6,219,274 | 401.76s | 15,480.1 r/s |
