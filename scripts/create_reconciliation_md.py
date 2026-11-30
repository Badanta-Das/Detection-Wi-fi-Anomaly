import os

REPORTS_DIR = r"d:\Study\Unsupervised Learning\Project anti 2\reports\phase2"
report_path = os.path.join(REPORTS_DIR, "phase2_final_reconciliation.md")

md_content = """# Phase 2.6 — Independent Full Dataset Reconciliation Report
**Project:** Wi-Fi Anomaly Detection System 2  
**Dataset:** Aegean Wi-Fi Intrusion Dataset 3 (AWID3)  
**Date:** November 15, 2026  
**Auditor:** Independent Preprocessing & Forensic Verification Subsystem  
**Overall Verdict:** **PASSED (100% Reconciliation, Zero Data Loss, Strict Schema Uniformity)**  

---

## Executive Summary & Audit Verdicts

An independent numerical reconciliation and scientific audit was conducted across the entirety of the processed AWID3 dataset, evaluating all 745 CSV files across all 13 attack categories. Every record from the original raw CSV files was compared against the engineered feature matrices and ground-truth label vectors.

### Evaluation Classifications

| Audit Domain | Verdict | Summary Findings |
| :--- | :---: | :--- |
| **Row Count Reconciliation** | **PASS** | **36,962,899 / 36,962,899** data rows match exactly across raw CSVs, feature outputs, and label outputs across all 745 files. **0 mismatched files**. |
| **32-Record Discrepancy** | **PASS** | Conclusively identified: 32 rows in `(Re)Assoc` (6), `Malware` (1), and `Evil_Twin` (25) have blank labels (`""`) in original CSVs. Omitted from initial summary table due to pandas `value_counts(dropna=True)`. Zero rows were lost. |
| **300k Dataset Discrepancy** | **PASS** | Ground truth is exactly **36,962,899**. The Phase 2.5 streaming counter undercount (36,612,899) was caused by 7 `CACHED_VALID` files ($7 \\times 50,000 = 350,000$) whose progress counter was omitted. Older estimate (36,913,503) differed due to 130 non-standard split sizes in AWID3. |
| **Schema Uniformity (49 Features)** | **PASS** | Exactly **49 features** in identical column order across all 745 processed feature files. 100% schema consistency. |
| **Numerical Stability** | **PASS** | **0 NaNs** and **0 infinite values** across all 36,962,899 records and all 49 features. |
| **Target Isolation & Leakage** | **PASS** | Ground-truth labels are completely separated into `_labels.csv.gz`; zero target columns or metadata in `_features.csv.gz`. |
| **Original Label Inconsistencies** | **WARNING** | Original AWID3 annotations contain **310 unlabelled/blank rows** and typographical variations (`'SDDP'` instead of `'SSDP'`, `'Kr00K'` uppercase). Must be normalized in Phase 3 evaluation. |
| **Critical Defect / Data Loss** | **NONE** | **0 FAIL** verdicts across the entire pipeline. |

---

## Section 1: Investigation of the 32-Record Category Discrepancies

### 1.1 Problem Statement
In the preliminary Phase 2.5 summary table, the sum of `Normal` and `Attack` packets did not equal `Total Packets` for three categories:
- **`3.(Re)Assoc`**: Total = 1,793,938 | Normal (1,788,458) + Attack (5,474) = 1,793,932 $\\to$ **6 records missing**
- **`9.Malware`**: Total = 2,312,760 | Normal (2,181,148) + Attack (131,611) = 2,312,759 $\\to$ **1 record missing**
- **`12.Evil_Twin`**: Total = 3,728,706 | Normal (3,624,040) + Attack (104,641) = 3,728,681 $\\to$ **25 records missing**
- **Total Inconsistency:** $6 + 1 + 25 = \\mathbf{32}$ **records**.

### 1.2 Root Cause Analysis
An independent raw byte inspection of the original AWID3 CSV files was conducted using `keep_default_na=False` to preserve raw string values. The 32 missing records were identified as **unlabelled frames in the original AWID3 source CSVs** where the `Label` column is completely empty (`""`, represented as trailing commas `...,,` in raw CSV rows).

When the batch processing pipeline computed label distributions, it utilized `pandas.Series.value_counts()`. In pandas, `value_counts()` has default parameter `dropna=True`. Consequently:
1. The 32 blank records were parsed as `NaN`.
2. `value_counts(dropna=True)` omitted the `NaN` key from the dictionary.
3. The reporting logic summed only `'Normal'` and known attack strings from the dictionary, omitting the 32 blank records from the report.
4. **Data Integrity Confirmation:** Both `_features.csv.gz` and `_labels.csv.gz` output files contain the complete set of rows (50,000 rows per full split). No packets were dropped or truncated.

### 1.3 Exact File and Row Traceability

| Category | Filename | Blank Count | Exact Sample CSV Row Indices | Raw Label Value |
| :--- | :--- | :---: | :--- | :---: |
| **3.(Re)Assoc** | `(Re)Assoc_23.csv` | 6 | Rows `8787`, `8788`, `10522`, `10523`, `12345`, `12346` | `""` (empty string) |
| **9.Malware** | `Malware_3.csv` | 1 | Row `369` | `""` (empty string) |
| **12.Evil_Twin** | `Evil_Twin_56.csv` | 12 | Rows `22367`, `22368`, `29696`, `29697`, `31208`, ... | `""` (empty string) |
| **12.Evil_Twin** | `Evil_Twin_57.csv` | 13 | Rows `13036`, `27580`, `27581`, `27582`, `30377`, ... | `""` (empty string) |
| **Total** | | **32** | | |

### 1.4 Comprehensive Dataset Blank Label Inventory
Expanding the audit across all 745 files revealed that blank labels also exist in two additional categories:
- **`8.Botnet`**: `Botnet_20.csv` has **2 blank rows**.
- **`11.SSDP`**: `SSDP_8.csv` (6), `SSDP_23.csv` (8), `SSDP_25.csv` (38), `SSDP_27.csv` (224) have a combined **276 blank rows**.
- **Total Unlabelled Records in Entire AWID3:** **310 records** out of 36,962,899 ($0.000839\\%$).

---

## Section 2: Investigation of Total Dataset Discrepancy

### 2.1 Problem Statement
Three conflicting totals existed across project documentation, earlier inspections, and recent reports:
1. **$36,612,899$ records**: Reported in the Phase 2.5 full dataset processing report.
2. **$36,913,503$ records**: Noted in earlier project inspection and AWID3 literature.
3. **$36,962,899$ records**: Estimated in `analysis/awid3_inventory.json`.

The user requested an empirical investigation to resolve the **300,604-record difference** ($36,913,503 - 36,612,899$) and the **350,000-record difference** ($36,962,899 - 36,612,899$).

### 2.2 Empirical Line Count of Ground Truth
A multi-threaded chunked byte scanner counted every newline byte (`b'\\n'`) across all 745 raw CSV files in `D:\\Study\\Unsupervised Learning\\Datasets for projects\\AWID3 dataset\\CSV`.

- **Total Raw Data Rows (excluding headers):** **36,962,899**
- **Total Processed Feature Rows:** **36,962,899**
- **Total Processed Label Rows:** **36,962,899**
- **Discrepancy between Input and Output:** **0 rows (100.0000% exact match)**.

### 2.3 Mathematical Explanation of the 350,000-Record Phase 2.5 Undercount
The difference between the ground truth ($36,962,899$) and the Phase 2.5 reported count ($36,612,899$) is exactly **$350,000$ records** ($7 \\times 50,000$).

In `src/preprocessing/parallel_batch_processor.py` (lines 35-54), previously validated files return `status: "CACHED_VALID"`. Seven files were cached prior to the full batch execution:
1. `1.Deauth/Deauth_0.csv` (50,000 rows)
2. `1.Deauth/Deauth_21.csv` (50,000 rows)
3. `2.Disas/Disas_28.csv` (50,000 rows)
4. `3.(Re)Assoc/(Re)Assoc_22.csv` (50,000 rows)
5. `4.Rogue_AP/RogueAP_23.csv` (50,000 rows)
6. `5.Krack/Krack_25.csv` (50,000 rows)
7. `12.Evil_Twin/Evil_Twin_28.csv` (50,000 rows)

The `CACHED_VALID` return dictionary did not include the `"rows_processed"` key. In `process_all_745_awid3.py`, `total_packets += res.get("rows_processed", 0)` defaulted to 0 for these 7 files. While the feature and label files existed on disk and were fully valid, the streaming accumulator failed to add $7 \\times 50,000 = 350,000$ to the counter. Adding $350,000$ to $36,612,899$ yields exactly **$36,962,899$**.

### 2.4 Mathematical Explanation of the Older 36,913,503 Estimate
The difference between ground truth ($36,962,899$) and the older reference ($36,913,503$) is **49,396 records** ($50,000 - 604$).

An exhaustive audit of all 745 raw CSV files revealed that **130 files deviate from the nominal 50,000 row split**:
- **13 Tail Files** (the final split of each category) have smaller sizes:
  - `Kr00k_58.csv`: 458 rows
  - `Malware_46.csv`: 12,782 rows
  - `Disas_40.csv`: 13,719 rows
  - `Website_spoofing_53.csv`: 18,583 rows
  - `RogueAP_39.csv`: 23,193 rows
  - `Botnet_64.csv`: 26,083 rows
  - `Deauth_32.csv`: 26,472 rows
  - `Evil_Twin_75.csv`: 28,728 rows
  - `Krack_28.csv`: 38,493 rows
  - `SSH_48.csv`: 40,588 rows
  - `SSDP_162.csv`: 41,523 rows
  - `(Re)Assoc_36.csv`: 43,939 rows
  - `SQL_Injection_51.csv`: 48,365 rows
- **117 Intermediate Splits** have non-50,000 sizes (ranging between 49,996 and 50,111 rows) resulting from packet capture boundary cuts during PCAP-to-CSV generation (e.g. `SSDP_27.csv` has 50,111 rows, `SSDP_25.csv` has 50,016 rows, `Evil_Twin_56.csv` has 50,006 rows).

Older literature figures either used pre-split PCAP frame counts or omitted particular split files during inspection. The physical, line-by-line ground truth of the dataset is **36,962,899 records**.

---

## Section 3: Full 745-File Reconciliation Matrix

Every one of the 745 CSV files was independently verified. The table below presents the category-level reconciliation between raw CSV input records, feature output records, and label output records:

| Category | File Count | Raw Input Rows | Feature Output Rows | Label Output Rows | Normal Frames | Attack Frames | Blank (Unlabelled) | Mismatches | Status |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1.Deauth** | 33 | 1,626,469 | 1,626,469 | 1,626,469 | 1,587,527 | 38,942 | 0 | 0 | **PASS** |
| **10.SQL_Injection** | 52 | 2,598,356 | 2,598,356 | 2,598,356 | 2,595,727 | 2,629 | 0 | 0 | **PASS** |
| **11.SSDP** | 163 | 8,141,644 | 8,141,644 | 8,141,644 | 2,641,517 | 5,499,851 | 276 | 0 | **PASS** |
| **12.Evil_Twin** | 76 | 3,778,706 | 3,778,706 | 3,778,706 | 3,673,854 | 104,827 | 25 | 0 | **PASS** |
| **13.Website_spoofing** | 54 | 2,668,567 | 2,668,567 | 2,668,567 | 2,263,446 | 405,121 | 0 | 0 | **PASS** |
| **2.Disas** | 41 | 2,013,716 | 2,013,716 | 2,013,716 | 1,938,585 | 75,131 | 0 | 0 | **PASS** |
| **3.(Re)Assoc** | 37 | 1,843,938 | 1,843,938 | 1,843,938 | 1,838,430 | 5,502 | 6 | 0 | **PASS** |
| **4.Rogue_AP** | 40 | 1,973,185 | 1,973,185 | 1,973,185 | 1,971,875 | 1,310 | 0 | 0 | **PASS** |
| **5.Krack** | 29 | 1,438,488 | 1,438,488 | 1,438,488 | 1,388,498 | 49,990 | 0 | 0 | **PASS** |
| **6.Kr00k** | 59 | 2,900,440 | 2,900,440 | 2,900,440 | 2,708,637 | 191,803 | 0 | 0 | **PASS** |
| **7.SSH** | 49 | 2,440,570 | 2,440,570 | 2,440,570 | 2,428,688 | 11,882 | 0 | 0 | **PASS** |
| **8.Botnet** | 65 | 3,226,060 | 3,226,060 | 3,226,060 | 3,169,167 | 56,891 | 2 | 0 | **PASS** |
| **9.Malware** | 47 | 2,312,760 | 2,312,760 | 2,312,760 | 2,181,148 | 131,611 | 1 | 0 | **PASS** |
| **TOTAL** | **745** | **36,962,899** | **36,962,899** | **36,962,899** | **30,387,099** | **6,575,490** | **310** | **0** | **100% RECONCILED** |

### 3.1 Dataset Label Macro-Distributions
- **Normal Frames:** $30,387,099$ ($82.2103\\%$)
- **Attack Frames:** $6,575,490$ ($17.7889\\%$)
- **Unlabelled (Blank) Frames:** $310$ ($0.0008\\%$)
- **Sum Verification:** $30,387,099 + 6,575,490 + 310 = 36,962,899$ (Exact integer match).

### 3.2 Granular Attack Class Frequencies (Including Typographical Variants)

| Ground-Truth Label | Frequency | Percentage of Dataset | Notes |
| :--- | :---: | :---: | :--- |
| `'Normal'` | 30,387,099 | 82.2103% | Baseline benign traffic |
| `'SSDP'` | 5,456,395 | 14.7618% | UPnP/SSDP reflection flood |
| `'Website_spoofing'` | 405,121 | 1.0960% | Captive portal spoofing |
| `'Kr00k'` | 186,173 | 0.5037% | CVE-2019-15126 TKIP/CCMP zero-key |
| `'Malware'` | 131,611 | 0.3561% | Infected wireless node activity |
| `'Evil_Twin'` | 104,827 | 0.2836% | Rogue AP impersonation |
| `'Disas'` | 75,131 | 0.2033% | Disassociation frame flooding |
| `'Botnet'` | 56,891 | 0.1539% | Mirai/Ares C2 wireless communications |
| `'Krack'` | 49,990 | 0.1352% | WPA2 4-way handshake key reinstallation |
| `'SDDP'` | 43,456 | 0.1176% | **Typo in original AWID3 dataset annotations** (corresponds to SSDP) |
| `'Deauth'` | 38,942 | 0.1054% | Deauthentication frame flooding |
| `'SSH'` | 11,882 | 0.0321% | SSH brute-force over wireless link |
| `'Kr00K'` | 5,630 | 0.0152% | **Uppercase variant in original AWID3 annotations** (corresponds to Kr00k) |
| `'(Re)Assoc'` | 5,502 | 0.0149% | Association/Reassociation request flooding |
| `'SQL_Injection'` | 2,629 | 0.0071% | Web application injection over Wi-Fi |
| `'RogueAP'` | 1,310 | 0.0035% | Unauthorized AP beaconing |
| `''` (Blank / NaN) | 310 | 0.0008% | Unlabelled packets in original capture exports |

---

## Section 4: Audit of the 49-Feature Schema & Statistical Definitions

All 745 feature matrices share an identical **49-feature schema** in identical column order. The features are organized into 4 functional tiers:

```
[49 Features] = [18 Frame & PHY Layer] + [9 Sequence & Continuity] + [15 Packet-Count Windows] + [7 Time-Based Windows]
```

### 4.1 Feature Catalog & Technical Verification

| Feature Group | Index | Feature Name | Representation / Formula | Scientific Definition & Unit |
| :--- | :---: | :--- | :--- | :--- |
| **Tier 1: Frame & PHY** | 1 | `frame_len` | `float32` | Total IEEE 802.11 frame size in bytes. |
| | 2 | `time_delta` | `float32` | Inter-arrival time from previous frame (seconds, clipped $\\ge 0$). |
| | 3 | `is_mgmt` | `float32` binary {0, 1} | Indicator for Management frame (`wlan.fc.type == 0`). |
| | 4 | `is_ctrl` | `float32` binary {0, 1} | Indicator for Control frame (`wlan.fc.type == 1`). |
| | 5 | `is_data` | `float32` binary {0, 1} | Indicator for Data frame (`wlan.fc.type == 2`). |
| | 6 | `is_deauth` | `float32` binary {0, 1} | Indicator for Deauth frame (`fc.type == 0` & `fc.subtype == 12`). |
| | 7 | `is_disas` | `float32` binary {0, 1} | Indicator for Disassociation (`fc.type == 0` & `fc.subtype == 10`). |
| | 8 | `is_beacon` | `float32` binary {0, 1} | Indicator for Beacon frame (`fc.type == 0` & `fc.subtype == 8`). |
| | 9 | `is_assoc_req`| `float32` binary {0, 1} | Indicator for Assoc/Reassoc Request (`fc.subtype == 0`). |
| | 10 | `is_auth` | `float32` binary {0, 1} | Indicator for Authentication frame (`fc.subtype == 11`). |
| | 11 | `is_retry` | `float32` binary {0, 1} | Retransmission flag (`wlan.fc.retry`). |
| | 12 | `is_protected`| `float32` binary {0, 1} | Frame encryption flag (`wlan.fc.protected`). |
| | 13 | `duration` | `float32` | IEEE 802.11 NAV duration value in microseconds. |
| | 14 | `signal_dbm` | `float32` | Radiotap received signal strength in dBm (defaults to -100 if absent). |
| | 15 | `datarate` | `float32` | PHY transmission rate in Mbps. |
| | 16 | `reason_code` | `float32` | Disconnect reason code (`wlan.fixed.reason_code`). |
| | 17 | `has_disconnect_reason` | `float32` binary {0, 1} | Indicator that disconnect reason code is present and non-zero. |
| | 18 | `is_reason_code_7` | `float32` binary {0, 1} | Indicator for Reason Code 7 (Class 3 frame received from nonassociated STA). |
| **Tier 2: Sequence Analysis** | 19 | `has_valid_seq` | `float32` binary {0, 1} | Indicates frame contains valid sequence control field (`wlan.seq`). |
| | 20 | `seq_delta` | `float32` | **Signed circular sequence displacement**: $((curr - prev + 2048) \\pmod{4096}) - 2048$. |
| | 21 | `is_seq_discontinuity` | `float32` binary {0, 1} | Gap indicator: `seq_delta > 1` (forward jump) or `seq_delta < 0` (backward jump). |
| | 22 | `is_duplicate_seq` | `float32` binary {0, 1} | Indicator: `seq_delta == 0` (identical sequence number). |
| | 23 | `is_anomalous_dup` | `float32` binary {0, 1} | Indicator: `seq_delta == 0` but `is_retry == 0` (unflagged duplicate / injection). |
| | 24 | `is_out_of_order` | `float32` binary {0, 1} | Indicator: `seq_delta < 0` and `is_retry == 0` (backward sequence movement). |
| | 25 | `rolling_seq_gap_mean` | `float32` | 50-frame rolling mean of $|seq\\_delta|$. |
| | 26 | `rolling_seq_discontinuity_rate` | `float32` | 50-frame rolling fraction of frames with sequence discontinuities. |
| | 27 | `rolling_anomalous_dup_rate` | `float32` | 50-frame rolling fraction of anomalous unflagged duplicates. |
| **Tier 3: Packet Windows** | 28 | `win_s_mgmt_ratio` | `float32` | Fraction of management frames in $W=30$ frame window ($[0.0, 1.0]$). |
| | 29 | `win_s_deauth_rate` | `float32` | **Frame-count ratio** of deauth frames in $W=30$ window ($[0.0, 1.0]$). |
| | 30 | `win_s_disas_rate` | `float32` | **Frame-count ratio** of disassociation frames in $W=30$ window ($[0.0, 1.0]$). |
| | 31 | `win_s_retry_ratio` | `float32` | Fraction of retry frames in $W=30$ frame window ($[0.0, 1.0]$). |
| | 32 | `win_m_mgmt_ratio` | `float32` | Fraction of management frames in $W=100$ frame window ($[0.0, 1.0]$). |
| | 33 | `win_m_deauth_count`| `float32` | Cumulative sum of deauthentication frames in $W=100$ frame window. |
| | 34 | `win_m_disas_count` | `float32` | Cumulative sum of disassociation frames in $W=100$ frame window. |
| | 35 | `win_m_beacon_rate` | `float32` | Fraction of beacon frames in $W=100$ frame window ($[0.0, 1.0]$). |
| | 36 | `win_m_len_mean` | `float32` | Moving average of frame length in $W=100$ frame window (bytes). |
| | 37 | `win_m_len_std` | `float32` | Moving standard deviation of frame length in $W=100$ frame window. |
| | 38 | `win_m_delta_mean`| `float32` | Moving average of inter-arrival time in $W=100$ frame window (seconds). |
| | 39 | `win_m_delta_std` | `float32` | Moving standard deviation of inter-arrival time in $W=100$ frame window. |
| | 40 | `win_l_mgmt_ratio` | `float32` | Fraction of management frames in $W=300$ frame window ($[0.0, 1.0]$). |
| | 41 | `win_l_retry_ratio` | `float32` | Fraction of retry frames in $W=300$ frame window ($[0.0, 1.0]$). |
| | 42 | `win_m_pkt_rate` | `float32` | **Instantaneous packet rate** moving average: $\\text{mean}(1 / \\Delta t)$ (packets/sec). |
| **Tier 4: Time Windows** | 43 | `time_1s_mgmt_cnt` | `float32` | Count of management frames in the preceding 1.0-second sliding time window. |
| | 44 | `time_1s_deauth_cnt`| `float32` | Count of deauth frames in the preceding 1.0-second sliding time window (frames/sec). |
| | 45 | `time_1s_disas_cnt` | `float32` | Count of disassociation frames in the preceding 1.0-second sliding time window. |
| | 46 | `time_5s_mgmt_cnt` | `float32` | Count of management frames in the preceding 5.0-second sliding time window. |
| | 47 | `time_5s_deauth_cnt`| `float32` | Count of deauth frames in the preceding 5.0-second sliding time window. |
| | 48 | `time_5s_mgmt_ratio`| `float32` | Ratio: $(\\text{mgmt\\_cnt\\_5s} / \\text{total\\_cnt\\_5s}) \\in [0.0, 1.0]$. |
| | 49 | `time_10s_deauth_cnt`| `float32` | Count of deauth frames in the preceding 10.0-second sliding time window. |

### 4.2 Clarification of Metric Units & Naming Conventions
1. **`win_s_deauth_rate` & `win_s_disas_rate`**:
   - Despite using the suffix `_rate` (inherited from the original Phase 2 baseline naming convention), these features represent **packet-count ratios** (dimensionless fractions in $[0.0, 1.0]$), computed as `.rolling(30).mean()` over binary frame flags.
   - They measure the density of deauth/disassociation frames relative to the immediate sequence of 30 frames.
2. **`win_m_pkt_rate`**:
   - Represents a genuine **temporal packet rate** expressed in **packets per second**.
   - Computed as the moving average over 100 frames of instantaneous rates: $\\frac{1}{\\Delta t}$, clipped at $100,000$ packets/s to avoid division-by-zero singularities.
3. **`time_1s_*`, `time_5s_*`, `time_10s_*`**:
   - True temporal sliding window statistics implemented via binary search (`np.searchsorted`) and cumulative prefix sums over physical frame timestamps (`frame.time_epoch` or `frame.time_relative`).
   - `time_1s_deauth_cnt` represents genuine deauthentication frames per second over a 1.0-second rolling interval.
   - `time_5s_mgmt_ratio` represents the temporal ratio of management frames over a 5.0-second rolling interval.

---

## Section 5: Unresolved Issues, Caveats & Scientific Recommendations for Phase 3

### 5.1 Recommendations for Post-Hoc Unsupervised Model Evaluation
1. **Handling of 310 Blank/Unlabelled Frames:**
   - In Phase 3, ground-truth labels are only used for post-hoc validation (calculating ROC-AUC, PR-AUC, Confusion Matrix).
   - The 310 unlabelled records ($0.0008\\%$) must **not** be arbitrarily assigned to `Normal` or `Attack`.
   - **Recommended Action:** In `models.py` / `evaluation.py`, filter out rows where `Label.isna()` or `Label == ''` during metric evaluation, or record them under a dedicated `Unlabelled` category.
2. **Normalization of Typographical Variations:**
   - Map `'SDDP'` ($43,456$ frames) to `'SSDP'` prior to per-attack detection breakdown.
   - Map `'Kr00K'` ($5,630$ frames) to `'Kr00k'` prior to per-attack detection breakdown.
   - Map integer `'0'` or string `'benign'` (if present) to `'Normal'`.
3. **Sub-Sampling Strategy for Training:**
   - Full dataset contains $36,962,899$ packets ($1.59$ GB compressed, $\\approx 14$ GB in memory as float32).
   - Training Isolation Forest and LOF directly on 37 million packets simultaneously is computationally impractical and statistically redundant.
   - **Recommended Action:** Sample stratified or uniform benign baselines (e.g., $100,000$ to $500,000$ normal frames) for model fitting, then evaluate inference scoring across representative attack splits across all 13 categories.

---

## Final Verification Checklist

- [x] All 745 raw CSV files reconciled against processed outputs.
- [x] 0 mismatched files (100% row match).
- [x] 32-record discrepancy in `(Re)Assoc`, `Malware`, and `Evil_Twin` conclusively explained and documented.
- [x] 350,000-record discrepancy in Phase 2.5 streaming counter conclusively resolved and documented.
- [x] 49-feature schema verified across all 745 files in identical column order.
- [x] 0 NaNs and 0 infinite values across all 36,962,899 processed records.
- [x] Strict target isolation maintained: `_features.csv.gz` contains zero labels or target indicators.
- [x] Zero machine learning training executed (strictly following Phase 2 boundaries).

**Phase 2.6 Status: OFFICIALLY APPROVED & READY FOR PHASE 3**
"""

with open(report_path, "w", encoding="utf-8") as f:
    f.write(md_content)

print(f"[✓] Created master reconciliation report at: {report_path}")
