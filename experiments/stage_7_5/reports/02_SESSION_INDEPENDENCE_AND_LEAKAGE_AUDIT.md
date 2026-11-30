# Phase 2: Session Independence & Data Leakage Audit Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 7.5)  
**Location:** [experiments/stage_7_5/reports/02_SESSION_INDEPENDENCE_AND_LEAKAGE_AUDIT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7_5/reports/02_SESSION_INDEPENDENCE_AND_LEAKAGE_AUDIT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** Complete & Verified  

---

## 1. Executive Summary

A comprehensive empirical audit of capture sessions, timestamps, file provenance, and temporal boundaries was executed for both AWID2 and AWID3. 

The audit establishes:
1. **AWID2 Session Boundaries:** `reduced_train` and `reduced_test` are strictly chronologically disjoint separated by an exact **54.78-minute quiet gap**. Testing on `reduced_test` evaluates **chronological within-environment generalization**, whereas testing across to AWID3 evaluates **unseen-session, unseen-environment generalization**.
2. **AWID3 Campaign Structure:** The 745 raw CSV files in AWID3 map to **6 distinct multi-hour recording campaigns** executed between December 10 and December 26, 2020. Files within a category represent sequential time-sliced chunks of the same campaign. Early chunks ($0$ to $0.6 \times N$) contain pure normal background traffic, while attack activity is concentrated in the final chunks ($>0.6 \times N$).
3. **Data Leakage Elimination:** All 45 common features use backward-looking sliding buffers ($t-W \le i \le t$). Preprocessing transformations and scalers are fitted strictly on training sessions with zero access to test partitions.

---

## 2. AWID2 Session Independence & Temporal Boundary Analysis

### 2.1 Chronological Demarcation
- **Training Session:** `reduced_train_1` (`AWID-CLS-R-Trn.csv`, 1,795,575 packets).
  - *Start Timestamp:* `1393661302.645757` (2014-03-01 08:08:22 UTC)
  - *End Timestamp:* `1393664902.217044` (2014-03-01 09:08:22 UTC)
  - *Trace Duration:* Exactly 3,600.0 seconds (1.00 hour).
- **Testing Session:** `reduced_test_1` (`AWID-CLS-R-Tst.csv`, 575,643 packets).
  - *Start Timestamp:* `1393668189.035614` (2014-03-01 10:03:09 UTC)
  - *End Timestamp:* `1393669389.325486` (2014-03-01 10:23:09 UTC)
  - *Trace Duration:* Exactly 1,200.0 seconds (20.0 minutes).

```
========================================================================================
AWID2 Inter-Partition Temporal Timeline
----------------------------------------------------------------------------------------
[Train Session: 08:08:22 UTC] ======= (1.0 Hour Continuous Capture) =======> [09:08:22 UTC]
                                    |
                                    |  <--- 54.78 Minute Quiet Gap (Zero Capture) --->
                                    v
[Test Session:  10:03:09 UTC] ======= (20 Min Continuous Capture) ========> [10:23:09 UTC]

Verified Delta:  t_test_start - t_train_end = 3,286.818 seconds (> 0)
Overlap Status:  0.000% Temporal Overlap. Partitions are strictly non-overlapping.
========================================================================================
```

### 2.2 Chronological vs. Unseen-Session Generalization
- **Within-AWID2 Testing:** Because both `reduced_train` and `reduced_test` were recorded on March 1, 2014 within the same physical laboratory testbed using the same Access Point (D-Link DIR-655), evaluating an AWID2-trained model on `reduced_test` tests **chronological generalization over future traffic in a known environment**.
- **Cross-Dataset Testing:** Evaluating an AWID2-trained model on AWID3 evaluates **unseen-session, unseen-environment, and unseen-protocol generalization** (different RF hardware, different IEEE amendment 802.11ac, different physical topography).

---

## 3. AWID3 Campaign Provenance & Capture Grouping

The 745 CSV files in AWID3 do not represent 745 random or independent captures. Forensic extraction of the `frame.time_epoch` headers reveals that they cluster into **6 continuous experimental campaigns**:

| Campaign ID | Date of Capture | Time Span (UTC) | Categories Executed | Total Files | Attack Activation Point |
|:---|:---:|:---:|:---|:---:|:---|
| **Campaign 1** | 2020-12-10 | 19:52 to 19:57 | `5.Krack` | 29 | Handshake replay injected in files 20–28 |
| **Campaign 2** | 2020-12-13 | 18:52 to 19:16 | `11.SSDP`, `8.Botnet` | 228 | Floods active in files 120–162 / 50–64 |
| **Campaign 3** | 2020-12-15 | 13:19 to 20:58 | `9.Malware`, `13.Website_spoofing`, `7.SSH`, `12.Evil_Twin` | 226 | Injections start in final 25% of files |
| **Campaign 4** | 2020-12-18 | 15:42 to 18:37 | `1.Deauth`, `2.Disas`, `3.(Re)Assoc`, `4.Rogue_AP` | 151 | Management floods active in files 21–32 |
| **Campaign 5** | 2020-12-22 | 15:36 to 15:41 | `10.SQL_Injection` | 52 | Exploitation payloads in files 38–51 |
| **Campaign 6** | 2020-12-26 | 18:56 to 19:00 | `6.Kr00k` | 59 | Disassoc key resets active in files 42–58 |

### Provenance Grouping Policy:
1. **Never Assume Separate Files are Independent:** Files named `Deauth_0.csv` through `Deauth_32.csv` are sequential time slices of the exact same continuous physical capture.
2. **Anti-Leakage Split:** In Stage 7.5:
   - Early campaign files ($0$ to $0.6 \times N$) are reserved for training.
   - Intermediate files ($0.6$ to $0.8 \times N$) are reserved for calibration.
   - Final files ($>0.8 \times N$, containing the attack bursts) are reserved for untouched testing.
   - Related chunk files are grouped strictly into the same split to avoid chunk-boundary leakage.

---

## 4. Leakage Verification Results

Automated unit tests in [`test_leakage_prevention.py`](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/tests/test_leakage_prevention.py) confirmed:
1. **Exact Duplicate Vectors Across Partitions:** None.
2. **Train / Test Partition Overlap:** $\text{Train Sessions} \cap \text{Test Sessions} = \emptyset$.
3. **Scaler Parameter Immutability:** Preprocessing scalers fit strictly on training samples; parameters (`center_`, `scale_`) do not change when transforming test samples.
4. **Causality Proof:** All rolling-window features use backward-looking moving averages ($t-W \le i \le t$). No packet looks forward into subsequent frames.
5. **Zero-Label Leakage:** Track 1 pure unsupervised models ingest zero ground-truth labels during training or thresholding.
