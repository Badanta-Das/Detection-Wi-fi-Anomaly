# Session-Aware Data Splitting & Leakage Prevention Manifest
**Project:** Wi-Fi Network Anomaly Detection SOC Platform (Stage 7)  
**JSON Manifest:** [session_split_manifest.json](file:///D:\Study\Unsupervised Learning\Project anti 2\experiments\stage_7\configs\session_split_manifest.json)  
**Execution Date:** 2026-11-25  
**Status:** Formal Anti-Leakage Data Partitioning Standard  

---

## 1. Leakage Prevention Rationale

Random packet shuffling in time-series and rolling-window Wi-Fi network telemetry introduces severe artificial benchmark inflation (temporal data leakage). If adjacent packets from the same micro-window are distributed across train and test sets, models memorize sliding window state rather than true protocol anomalies.

**Stage 7 enforces strict session-aware and chronological block partitioning:**
1. **Zero Session Bleed:** Training, validation, and testing partitions use mutually exclusive capture sessions.
2. **Chronological Block Integrity:** Within continuous captures, splits are made by contiguous time blocks.
3. **Isolated Preprocessing:** Normalization scalers and PCA matrices are fitted **strictly on the training session blocks**. Test sessions are never observed during preprocessing.
4. **Independent Threshold Calibration:** Anomaly score cutoffs (99th percentile target) are established on separate validation/calibration session files, never on test partitions.

---

## 2. AWID2 Partition Boundaries

- **Training Session:** `reduced_train_1` (`AWID-CLS-R-Trn.csv`, 1,795,575 packets).
  - *Model Fitting Block:* Rows `0` to `1,200,000` (First 66.8% of chronological trace).
  - *Calibration Block:* Rows `1,200,001` to `1,795,575` (Remaining 33.2% of trace).
- **Test Session:** `reduced_test_1` (`AWID-CLS-R-Tst.csv`, 575,643 packets).
  - *Status:* Completely independent trace recorded on a different calendar day in 2015. 100% frozen.

---

## 3. AWID3 Session File Allocation Matrix (745 Session Files)

| Category | Total Files | Train Files (60%) | Validation / Calib (20%) | Test Files (20%) | Allocation Policy |
|:---|:---:|:---:|:---:|:---:|:---|
| `1.Deauth` | 33 | 19 files | 6 files | 8 files | Discrete file split by index |
| `10.SQL_Injection` | 52 | 31 files | 10 files | 11 files | Discrete file split by index |
| `11.SSDP` | 163 | 97 files | 32 files | 34 files | Discrete file split by index |
| `12.Evil_Twin` | 76 | 45 files | 15 files | 16 files | Discrete file split by index |
| `13.Website_spoofing` | 54 | 32 files | 10 files | 12 files | Discrete file split by index |
| `2.Disas` | 41 | 24 files | 8 files | 9 files | Discrete file split by index |
| `3.(Re)Assoc` | 37 | 22 files | 7 files | 8 files | Discrete file split by index |
| `4.Rogue_AP` | 40 | 24 files | 8 files | 8 files | Discrete file split by index |
| `5.Krack` | 29 | 17 files | 5 files | 7 files | Discrete file split by index |
| `6.Kr00k` | 59 | 35 files | 11 files | 13 files | Discrete file split by index |
| `7.SSH` | 49 | 29 files | 9 files | 11 files | Discrete file split by index |
| `8.Botnet` | 65 | 39 files | 13 files | 13 files | Discrete file split by index |
| `9.Malware` | 47 | 28 files | 9 files | 10 files | Discrete file split by index |

---

## 4. Verification and Audit Sign-off

- **Overlap Check:** $\text{Train Files} \cap \text{Test Files} = \emptyset$.
- **Session ID Index:** All 745 AWID3 files and 2 AWID2 sessions mapped without collision.
- **Test Partition Invariance:** Test sets are completely isolated and read-only during all Stage 7 training tracks.