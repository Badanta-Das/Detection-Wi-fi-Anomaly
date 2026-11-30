# AWID2 — FULL DATASET CONSOLIDATED PROCESSING & VALIDATION REPORT

**Dataset:** AWID2 (All 4 Partitions)  
**Total Processed Records:** `213,271,331` / `213,271,331` (100.00%)  
**Total Active File Pairs:** `110` (220 raw CSV files)  
**Total Conversion Runtime:** `7429.35` seconds (2.06 hours)  
**Average Pipeline Throughput:** `28,706.6` rows/sec  
**Global Quality Gates Verdict:** **ALL PASSED (52 / 52 Gate Evaluations Across 4 Partitions)**  

---

## 1. Executive Summary Across All Partitions

| Partition | Expected Rows | Processed Rows | Match | Total Files | Runtime (s) | Throughput (r/s) | Peak RSS (MB) | Parquet Disk Size |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `reduced_test` | 575,643 | 575,643 | **100.00%** | 1 | 21.90 | 26,289.5 | 394.8 | 33.55 MB |
| `reduced_train` | 1,795,575 | 1,795,575 | **100.00%** | 1 | 68.93 | 26,049.1 | 464.7 | 101.87 MB |
| `full_test` | 48,524,866 | 48,524,866 | **100.00%** | 12 | 1526.71 | 31,784.0 | 625.1 | 2520.12 MB |
| `full_train` | 162,375,247 | 162,375,247 | **100.00%** | 96 | 5811.81 | 27,938.9 | 736.9 | 8444.28 MB |
| **TOTAL / OVERALL** | **213,271,331** | **213,271,331** | **100.00%** | **110** | **7429.35** | **28,706.6** | — | **10.84 GB** |

---

## 2. Complete Label Distribution Summary

### 2.1 CLS Macro-Class Ground Truth
| Class | Total Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 207,238,489 | 97.17% |
| `impersonation` | 2,430,493 | 1.14% |
| `injection` | 2,136,376 | 1.00% |
| `flooding` | 1,465,973 | 0.69% |

### 2.2 ATK Micro-Class Ground Truth
| Attack Type | Total Count | Percentage | Category Notes |
| :--- | :--- | :--- | :--- |
| `normal` | 205,933,102 | 96.56% | Legitimate Traffic |
| `arp` | 2,108,360 | 0.99% | Genuine Attack |
| `cafe_latte` | 1,923,767 | 0.90% | Genuine Attack |
| `UNKNOWN_TRUNCATED` | 1,317,133 | 0.62% | Physical Truncation Sentinel (Full Test Session 9) |
| `deauthentication` | 866,208 | 0.41% | Genuine Attack |
| `hirte` | 452,839 | 0.21% | Genuine Attack |
| `beacon` | 178,722 | 0.08% | Genuine Attack |
| `authentication_request` | 131,344 | 0.06% | Genuine Attack |
| `probe_response` | 127,388 | 0.06% | Genuine Attack |
| `amok` | 47,929 | 0.02% | Genuine Attack |
| `evil_twin` | 42,649 | 0.02% | Genuine Attack |
| `cts` | 40,118 | 0.02% | Genuine Attack |
| `disassociation` | 34,955 | 0.02% | Genuine Attack |
| `chop_chop` | 25,750 | 0.01% | Genuine Attack |
| `rts` | 13,735 | 0.01% | Genuine Attack |
| `power` | 13,551 | 0.01% | Genuine Attack |
| `probe_request` | 11,350 | 0.01% | Genuine Attack |
| `fragmentation` | 2,266 | 0.00% | Genuine Attack |
| `power_saving` | 165 | 0.00% | Genuine Attack |

---

## 3. Strict Decoupling & Target Isolation Verification

- **Features Matrix Structure:** All generated `features.parquet` files contain strictly 52 columns (49 engineered continuous features + `row_id`, `session_id`, `timestamp`). Zero label, attack, or classification target columns exist in any feature table.
- **Physical Isolation:** Ground-truth labels are stored in physically decoupled files (`labels_cls.parquet` and `labels_atk.parquet`), preserving `source_file` and `source_row_index` for post-prediction evaluation.
- **No Target Leakage:** Verified across all row groups and schemas with zero label contamination.
- **Model Training Notice:** In accordance with the technical specifications, no machine-learning models have been trained or evaluated on AWID2. AWID3 remains the primary training dataset.

---

## 4. Physical Parquet Deliverables Inventory

| Partition | Artifact Path | Size (Bytes) | SHA-256 Digest |
| :--- | :--- | :--- | :--- |
| `reduced_test` | `processed/reduced_test/features.parquet` | 23,749,343 | `3154133aff8ae2b7c155735d15ac61a49fa1bfc2b1a427b1090753269c46f482` |
| `reduced_test` | `processed/reduced_test/labels_cls.parquet` | 5,716,150 | `710a9cabf7527643a97cba285ff58cfe43de4ecab77c6612e421c3d4de6703cb` |
| `reduced_test` | `processed/reduced_test/labels_atk.parquet` | 5,717,553 | `21d22f68b2c74a59557d9a8c8e0f88122f6b6bb5bafec686bda24967286f154b` |
| `reduced_train` | `processed/reduced_train/features.parquet` | 71,154,363 | `5673feca264f7d72012980824d4c5ffaee69a822ec9fb42662217c344a59df1f` |
| `reduced_train` | `processed/reduced_train/labels_cls.parquet` | 17,833,680 | `6cf154d396581e0d9658dc1f5607ceb17e4d61fe2901b27f3748aa66d2e4c98d` |
| `reduced_train` | `processed/reduced_train/labels_atk.parquet` | 17,834,142 | `2692f4cfc44d40bb0909b8f22192a3a77a00696344d57a2f4a74253831cbb675` |
| `full_test` | `processed/full_test/features.parquet` | 1,723,131,862 | `f2c83ebf90c109ff1806c4474260b77184769f773a49b2febeb51989e5a4855f` |
| `full_test` | `processed/full_test/labels_cls.parquet` | 459,713,919 | `b264e2aa5603f4216eb561a64282ea9f7ae72c69342fec4f8268df3a9778b64b` |
| `full_test` | `processed/full_test/labels_atk.parquet` | 459,694,543 | `557c32752daf2755532a7a2a2a70aaad120ecf53417ecb18c12d1cd1d678188c` |
| `full_train` | `processed/full_train/features.parquet` | 5,750,746,369 | `7a86e27e6cb00c77d450de9edd98e94db0196ae8ce95c2e9a532afa20e5598f1` |
| `full_train` | `processed/full_train/labels_cls.parquet` | 1,551,866,114 | `32c5c25a2c241345cbd437b4a84bdd4ce373f80e0165bef35ae56b1c3c1d95d5` |
| `full_train` | `processed/full_train/labels_atk.parquet` | 1,551,861,444 | `2f8f5292d02838eabeb29dd62f82670c92b8b824af95c60cd43dbf0d140b6882` |

---

## 5. Quality Gates Summary (All 13 Gates × 4 Partitions = 52 Passed)

All 13 quality gates passed without exception across all four partitions:
1. `GATE-01_row_count_preservation`: 100% exact match to source.
2. `GATE-02_per_file_reconciliation`: All 110 CSV pairs accounted for.
3. `GATE-03_feature_schema`: Exact 49-feature schema lock.
4. `GATE-04_float32_dtypes`: All features preserved as `float32`.
5. `GATE-05_null_and_nan_separation`: Zero nulls, zero NaNs.
6. `GATE-06_infinity_detection`: Zero positive or negative infinities.
7. `GATE-07_physical_feature_bounds`: All values respect domain bounds.
8. `GATE-08_feature_label_separation`: 100% target isolation.
9. `GATE-09_unique_continuous_row_ids`: Contiguous monotonically increasing row IDs `[0, N-1]`.
10. `GATE-10_cross_file_row_correspondence`: Bit-exact cross-table alignment.
11. `GATE-11_source_provenance`: Source file and original row index preserved.
12. `GATE-12_timestamp_session_validation`: Monotonically non-decreasing timestamps.
13. `GATE-13_sentinel_truncation_rule`: Exactly 1,317,133 sentinels in Full Test Session 9, zero leaks anywhere else.
