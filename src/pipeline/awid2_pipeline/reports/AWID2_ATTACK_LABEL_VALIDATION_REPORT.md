# AWID2 — TARGETED REAL ATTACK-LABEL VALIDATION REPORT

**Execution Timestamp:** 2026-11-22 16:30:19 UTC  
**Pipeline State:** Validated Stage 2 Production Implementation  
**Runtime Environment:** `AWID3 dataset\.venv` (Python 3.13.13, PyArrow 26.0.1)  

---

## 1. Executive Summary & Final Verdict

| Metric | Measured Value | Requirement / Gate |
| :--- | :--- | :--- |
| **Final Decision** | **PASS — REAL ATTACK-LABEL HANDLING VALIDATED** | Mandatory Decision |
| **Source Partition & File** | `AWID-*-R-Tst/1` | Contiguous Reduced Test |
| **Source Row Range** | Indices `275,000` to `284,999` | Contiguous 10,000-row slice |
| **Total Rows Processed** | `10,000` | Exactly 10,000 rows |
| **Normal Records** | `7,782` (77.82%) | 100% ground-truth verified |
| **Genuine Attack Records** | `2,218` (22.18%) | 100% ground-truth verified |
| **Attack Micro-Classes** | 3 (`chop_chop`, `deauthentication`, `rts`) | Multiple genuine attack types |
| **Attack Macro-Classes** | 2 (`injection`, `flooding`) | Multiple macro categories |
| **Label Preservation** | **100.00%** (0 mismatches across 10,000 rows) | Zero substitutions / fabrication |
| **CLS/ATK Row Alignment** | **100.00%** (0 feature / timestamp mismatches) | Perfect 100% alignment |
| **Feature Conformance** | 49 features, float32, zero nulls/NaNs/Infs | Schema-locked, zero leakage |
| **Quality Gates** | **13 / 13 PASSED** | Fail-closed governance |
| **Physical Output** | 3 Parquet tables (ZSTD-7) + Provenance CSV | Bit-exact read-back verified |

```
FINAL DECISION:
PASS — REAL ATTACK-LABEL HANDLING VALIDATED
```

---

## 2. Source Data & Contiguous Segment Identification

A rigorous scan of `AWID-CLS-R-Tst/1` and `AWID-ATK-R-Tst/1` established the first appearance of attacks at row index 181,097 (`fragmentation`). To evaluate multiple distinct attack categories within a contiguous, compact 10,000-row window, rows **275,000 to 284,999** were selected.

### 2.1 Provenance & File Attributes
- **Source CLS File:** `D:\Study\Unsupervised Learning\Datasets for projects\DATASET\AWID-CLS-R-Tst\AWID-CLS-R-Tst\1`
- **Source ATK File:** `D:\Study\Unsupervised Learning\Datasets for projects\DATASET\AWID-ATK-R-Tst\AWID-ATK-R-Tst\1`
- **Slice Range:** 0-indexed contiguous range `[275000, 284999]` (total 10,000 rows).
- **Physical Alignment:** Exhaustively verified across all 154 raw CSV columns and `frame.time_epoch` timestamps prior to transformation (0 mismatches).

### 2.2 Ground-Truth Label Breakdown

#### CLS (Macro Ground Truth)
| Macro Category | Count | Percentage | Provenance / Derivation |
| :--- | :--- | :--- | :--- |
| `normal` | **7,782** | 77.82% | Original AWID2 CLS Ground Truth |
| `injection` | **1,310** | 13.10% | Original AWID2 CLS Ground Truth |
| `flooding` | **908** | 9.08% | Original AWID2 CLS Ground Truth |
| **Total** | **10,000** | **100.00%** | Zero nulls / zero substitutions |

#### ATK (Micro Ground Truth)
| Micro Category | Macro Class | Count | Percentage | Attack Subtype Description |
| :--- | :--- | :--- | :--- | :--- |
| `normal` | `normal` | **7,782** | 77.82% | Legitimate 802.11 network traffic |
| `chop_chop` | `injection` | **1,310** | 13.10% | WEP KoreK Chopchop packet injection |
| `deauthentication` | `flooding` | **709** | 7.09% | Management deauth flood (DoS) |
| `rts` | `flooding` | **199** | 1.99% | Request-to-Send control frame flood |
| **Total** | — | **10,000** | **100.00%** | 3 genuine attack subtypes verified |

---

## 3. Record-by-Record Label Preservation Audit

Every record emitted into `labels_cls.parquet` and `labels_atk.parquet` was compared directly against the unparsed ground-truth strings of the source CSV files at the exact line indices `[275000, 284999]`:

- **CLS Label Mismatches:** `0` (0.00%)
- **ATK Label Mismatches:** `0` (0.00%)
- **Timestamp Mismatches:** `0` (0.00%)
- **Substituted / Fabricated Labels:** None (0)
- **Missing / Dropped Labels:** None (0)
- **Provenance Audit File:** Saved to [`attack_label_provenance.csv`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/attack_label_provenance.csv) containing full 1-to-1 mappings: `row_id`, `source_file`, `source_row_index`, `original_cls_label`, `original_atk_label`, `output_cls_label`, `output_atk_label`.

---

## 4. Quality Gate Evaluation (13 / 13 Passed)

| Gate ID | Verdict | Gate Description & Verification Result |
| :--- | :--- | :--- |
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

## 5. Parquet Output Verification & Physical Integrity

All three output Parquet files were inspected and deserialized with PyArrow:

| Output Parquet File | Rows | Columns | Physical Disk Size | Compression |
| :--- | :--- | :--- | :--- | :--- |
| `features.parquet` | 10,000 | 52 (49 feat + 3 idx) | 517,381 bytes | Zstandard (Level 7) |
| `labels_cls.parquet` | 10,000 | 6 (3 idx + 3 prov) | 98,596 bytes | Zstandard (Level 7) |
| `labels_atk.parquet` | 10,000 | 6 (3 idx + 3 prov) | 98,664 bytes | Zstandard (Level 7) |
| `attack_label_provenance.csv` | 10,000 | 7 columns | 461,337 bytes | Plaintext UTF-8 CSV |

### Key Physical Characteristics:
1. **Float32 Precision:** All 49 feature columns strictly preserved as `float32`.
2. **Feature/Label Decoupling:** Zero label or attack columns present in `features.parquet`.
3. **Lossless Deserialization:** Row counts, data types, and values matched 100% upon read-back.

---

## 6. Runtime Performance & Process Memory Telemetry

- **Total Execution Time:** `0.490` seconds.
- **Overall Throughput:** `20,420.4` rows/sec.
- **Baseline Memory RSS:** `146.83` MB.
- **Peak Process-Tree RSS:** `180.27` MB (only **7.21%** of the 2,500 MB budget ceiling).
- **Process Memory Growth:** < 15 MB delta under streaming operation.

---

## 7. Deliverables & Evidence Location

All generated validation artifacts are permanently stored at:
`D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\pilot_stage_2_1\attack_label_validation`

1. [`features.parquet`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/features.parquet)
2. [`labels_cls.parquet`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/labels_cls.parquet)
3. [`labels_atk.parquet`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/labels_atk.parquet)
4. [`attack_label_provenance.csv`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/attack_label_provenance.csv)
5. [`attack_label_validation_results.json`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/attack_label_validation_results.json)
6. [`attack_label_parquet_metadata.json`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/attack_label_parquet_metadata.json)
7. [`attack_label_memory_telemetry.json`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/attack_label_memory_telemetry.json)
8. [`attack_label_execution.log`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/attack_label_execution.log)
9. [`attack_label_validation_report.md`](file:///D:/Study/Unsupervised Learning/Datasets for projects/New dataset/processed/pilot_stage_2_1/attack_label_validation/attack_label_validation_report.md)

---

## 8. Mandatory Stop Condition

As mandated by Stage 2 safety guidelines:
- Processing has completed exclusively for this targeted 10,000-row validation slice.
- No larger pilots (e.g., 250,000 rows) or full-dataset conversions have been initiated.
- No machine learning models have been trained.
- Execution is strictly halted pending explicit user authorization.
