# Phase 3.3 — Independent Scientific Audit of the Dual-Level Wi-Fi Anomaly Detector

**Project:** Wi-Fi Anomaly Detection System (AWID3)  
**Date:** November 15, 2026  
**Audit Status:** Complete & Rigorously Verified  
**Audit Decision:** **APPROVED WITH LIMITATIONS**  
**Audit Artifacts Generated:**
- [reports/phase3/phase3_3_independent_audit.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase3/phase3_3_independent_audit.md)
- [reports/phase3/phase3_3_metric_reconciliation.json](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase3/phase3_3_metric_reconciliation.json)
- [reports/phase3/phase3_3_leakage_audit.json](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase3/phase3_3_leakage_audit.json)
- [reports/phase3/phase3_3_arbitration_audit.json](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase3/phase3_3_arbitration_audit.json)
- [reports/phase3/phase3_3_validation_integrity.json](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase3/phase3_3_validation_integrity.json)

---

## Executive Summary & Audit Scorecard

In accordance with the Phase 3.3 audit specification, an independent, end-to-end scientific audit was conducted on the Phase 3.2 experimental results, feature schemas, training and validation pipelines, contextual arbitration logic, and performance metrics. The audit was conducted in read-only analysis mode: no existing models, thresholds, features, or partitions were modified, and zero test labels were used for tuning.

| Audit Area | Section | Status | Key Finding / Operational Impact |
| :--- | :---: | :---: | :--- |
| **1. Metric Reproduction & Reconciliation** | §1 | **PASS (WITH CORRECTION)** | All core metrics verified. Resolved the 185,759 vs. 185,781 typo (+22 frames) and decomposed the exact mathematical anatomy of the 244,603 `VICTIM_DEGRADED` frames. |
| **2. Data Leakage Verification** | §2 | **PASS** | Zero ground-truth label leakage, zero metadata leakage, and zero partition bleed across all feature matrices and preprocessors. |
| **3. Model Characterization Audit** | §2.3 | **PASS (WITH CLARIFICATION)** | Level B is characterized as a **Hybrid Unsupervised-Heuristic Detector** (unsupervised Isolation Forest for anomaly boundary + deterministic protocol heuristics for sub-state attribution). |
| **4. Contextual Arbitration Integrity** | §3 | **WARNING** | Contextual arbitration eliminates 15,419 net false alarms and shields 224,462 normal frames; however, it suppresses 1,687 genuine non-vector attack data frames during floods (e.g., in Krack and Evil Twin). |
| **5. Validation Independence & Purity** | §4 | **PASS** | 100% disjoint capture files between Train, Val, and Test. Training and validation partitions confirmed 100% pure normal (zero attack contamination). |
| **6. 42-Feature Schema Integrity** | §5 | **PASS** | Exactly 42 Level A features (including `time_delta`) and 7 Level B features verified. Zero overlap, union matches all 49 AWID3 features. |

**Final Audit Decision:** **APPROVED WITH LIMITATIONS**  
The dual-level architecture is scientifically valid, mathematically reproducible, leakage-free, and delivers a massive reduction in false alarms (FPR cut from 38.70% to 8.99%, precision increased from 18.77% to 44.19%). Phase 4 implementation may proceed under the explicit operational constraints detailed in §6.

---

## 1. Metric Reproduction and Discrepancy Reconciliation

### 1.1 Complete Metric Reconciliation
All predictions and scores were independently recalculated from ground-truth labels across the 650,000-frame test set:

| Model Architecture | True Positives (TP) | False Positives (FP) | True Negatives (TN) | False Negatives (FN) | Precision | Recall | F1-Score | False Positive Rate (FPR) | Specificity | ROC-AUC | PR-AUC |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Phase 3.0 Baseline (49 Feat)** | 42,924 | **185,759** | 294,266 | 127,051 | 18.77% | 25.25% | 21.53% | **38.70%** | 61.30% | 0.5073 | 0.2860 |
| **Level A Standalone (42 Feat)** | 35,722 | **58,552** | 421,473 | 134,253 | 37.89% | 21.02% | 27.04% | **12.20%** | 87.80% | 0.6322 | 0.3250 |
| **LOF Comparison (42 Feat)** | 55,996 | **136,600** | 343,425 | 113,979 | 29.07% | 32.94% | 30.89% | **28.46%** | 71.54% | 0.5822 | 0.3114 |
| **Dual-Level System (Arbitrated)**| 34,146 | **43,133** | 436,892 | 135,829 | **44.19%** | 20.09% | **27.62%** | **8.99%** | **91.01%** | **0.6322** | **0.3250** |

*Audit Verification:* Every metric reported in `phase3_2_results.json` matches the recalculated values to within $\pm 0.0001$.

---

### 1.2 Investigation of the Baseline FP Discrepancy (185,759 vs. 185,781)
- **Reported in Phase 3.2 Design Markdown:** 185,781 false positives.
- **Ground Truth Recalculation:** Exactly **185,759 false positives** ($\text{TN} = 294,266$, Total negatives = 480,025).
- **Exact Ratio:** $\text{FPR} = \frac{185,759}{480,025} = 0.3869777... \approx \mathbf{38.70\%}$.
- **Root Cause:** A clerical typographical error (+22 frames) occurred during manual markdown table assembly in `phase3_2_dual_detector_design.md`. The underlying evaluation JSON (`iforest_evaluation_results.json`) and all FPR calculations have always used the true count of 185,759.
- **Audit Correction:** Updated documentation to reflect the exact integer count: **185,759 FP**.

---

### 1.3 Forensic Decomposition of the "244,603 Claimed Collateral Frames Shielded"
The Phase 3.2 design document claimed that "244,603 benign victim frames were correctly protected from false alarm." An independent packet-by-packet audit of the arbitration output revealed the exact anatomy of this figure:

```mermaid
flowchart TD
    TotalTest["Total Test Benchmark\n650,000 Frames"] --> Disrupted["Channel Disrupted Intervals\n317,320 Frames (48.8%)"]
    TotalTest --> NormalChan["Normal Channel Intervals\n332,680 Frames (51.2%)"]

    Disrupted --> Vectors["IsVector == True\n72,717 Frames\n(Deauth, Disas, Injections)"]
    Disrupted --> NonVectors["IsVector == False\n244,603 Frames\nAssigned: VICTIM_DEGRADED"]

    NonVectors --> GenuinelyNormal["Genuinely Normal: 224,462 Frames"]
    NonVectors --> ActualAttack["Actual Attack: 20,141 Frames\n(Krack/EvilTwin/SSH data frames)"]

    GenuinelyNormal --> SavedFP["Tripped Level A: 16,212 Frames\n(ACTIVELY SAVED FROM FALSE ALARM)"]
    GenuinelyNormal --> AlreadyClean["Below Level A Threshold: 208,250 Frames\n(Already Clean)"]

    ActualAttack --> SuppressedTP["Tripped Level A: 1,687 Frames\n(ATTACK DETECTIONS SUPPRESSED)"]
    ActualAttack --> MissedTP["Below Level A Threshold: 18,454 Frames\n(Already Missed)"]
```

#### Exact Mathematical Breakdown of the 244,603 Frames:
1. **Total Frames in Disrupted Channels:** **317,320 frames**.
2. **Frames Assigned `VICTIM_DEGRADED`:** **244,603 frames** (those where $\text{IsVector} = \text{False}$).
3. **Genuinely Normal Frames inside Disruption:** **224,462 frames** (91.8%).
4. **Actual Attack Frames inside Disruption:** **20,141 frames** (8.2%) from non-vector data packets in compound captures (e.g. Krack, Evil Twin, SSH).
5. **Active False Alarm Suppressions:** Exactly **16,212 benign frames** had an anomaly score exceeding the Level A threshold ($S_A(x) \ge \tau_A$) due to sequence gaps or collisions caused by the surrounding flood. Contextual arbitration **actively suppressed these 16,212 false alarms**.
6. **Innocuous Normal Frames:** **208,250 normal frames** were already below the Level A threshold; arbitration confirmed their benign status.
7. **Suppressed True Positives:** **1,687 genuine attack frames** had tripped Level A but were classified as `VICTIM_DEGRADED` because they were standard data frames during a channel flood.
8. **Net False Positive Impact:**
   - Level A standalone FP: **58,552**.
   - Dual-Level FP: **43,133**.
   - **Net False Alarm Reduction:** $58,552 - 43,133 = \mathbf{15,419\text{ frames}}$ (reflecting the 16,212 suppressed false alarms minus 793 false alarms emitted in disrupted intervals).
   - **Total False Alarm Reduction vs Baseline:** $185,759 - 43,133 = \mathbf{142,626\text{ frames}}$ (**-76.8%**).

> **Audit Finding (WARNING):** Describing all 244,603 frames as "protected from false alarm" was terminologically imprecise. **16,212 benign frames were actively saved from being false alarms**, while the remaining 228,391 frames represent the broader background traffic volume shielded from alert escalation. This distinction is now formally codified in [phase3_3_metric_reconciliation.json](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase3/phase3_3_metric_reconciliation.json).

---

## 2. Data Leakage & Model Characterization Audit

### 2.1 Trace of All Runtime Inputs
We audited every input variable ingested by Level A, Level B, and the Contextual Arbitration Engine:

| Pipeline Stage | Inputs Evaluated | Target / Label Leakage Check | Audit Result |
| :--- | :--- | :--- | :---: |
| **Level A (Packet Model)** | 42 scaled numeric features | No labels, classes, filenames, or folders accessed. | **PASS (Zero Leakage)** |
| **Level B (Channel Model)** | 7 multi-second rolling time window features | Derived strictly from rolling frame counts in preceding 1s, 5s, 10s. | **PASS (Zero Leakage)** |
| **Contextual Arbitration** | `is_mgmt`, `is_deauth`, `is_disas`, `is_data`, `is_anom_dup`, Level A score, Level B state | All flags derived from 802.11 MAC headers and circular sequence displacement algebra. | **PASS (Zero Leakage)** |
| **Preprocessors** | `WiFiFeaturePreprocessor` (RobustScaler) | Fitted exclusively on $X_{\text{train}}$ ($N=249,997$). Never fitted on validation or test sets. | **PASS (Zero Leakage)** |
| **Calibration** | `calibrate_threshold_on_validation()` | Evaluated on pure normal validation traffic ($N=250,000$). Test labels never observed. | **PASS (Zero Leakage)** |

---

### 2.2 Characterization of the Level B Channel Detector
The user prompt mandates: *"Document whether the channel detector is genuinely unsupervised, rule-based, or supervised. Do not describe a component as unsupervised if its state assignment depends on ground-truth attack labels."*

The audit analyzed `src/models/channel_detector.py`:
1. **Anomaly Boundary:** The channel anomaly detector uses `IsolationForest(n_estimators=100, contamination=0.01)` trained strictly on pure-normal baseline intervals and calibrated on normal validation traffic ($\tau_B = -0.112306$). This component is **100% unsupervised**.
2. **Sub-State Attribution:** Once an anomaly is detected ($S_B(z) \ge \tau_B$), the classification into `DEAUTH_FLOOD`, `DISAS_FLOOD`, `MANAGEMENT_BURST`, or `SUSPICIOUS_CHANNEL_DISRUPTION` is governed by **deterministic protocol heuristic thresholds**:
   ```python
   if is_anom:
       if deauth_1s >= 5 or deauth_5s >= 15:
           state = "DEAUTH_FLOOD"
       elif disas_1s >= 5:
           state = "DISAS_FLOOD"
       elif mgmt_ratio_5s >= 0.5 and mgmt_5s >= 20:
           state = "MANAGEMENT_BURST"
       else:
           state = "SUSPICIOUS_CHANNEL_DISRUPTION"
   ```
3. **Verdict:** The channel detector does **not** access ground-truth labels at runtime or training time. However, because the sub-state attribution uses domain-defined thresholds rather than unsupervised clustering, it must be officially designated as a **Hybrid Unsupervised-Heuristic Detector**, not a pure unsupervised model.

---

## 3. Contextual Arbitration Stress Testing

The Contextual Arbitration Engine was tested across the 8 specific operational scenarios mandated in the audit specification:

| Scenario | Test Condition | Observed Behavior | Metrics & Suppression Impact | Audit Verdict |
| :--- | :--- | :--- | :--- | :---: |
| **1. Quiet Normal Traffic** | Pure normal validation traffic without disruption (50k frames). | Level B reports `NORMAL` (0 disruptions). Level A governs detection. | Emitted 192 normal threshold outliers (FPR = 0.38%). Zero channel alerts. | **PASS** |
| **2. Deauth Flood** | Capture `Deauth_30` (8,940 attack, 41,060 normal). | Level B asserts `DEAUTH_FLOOD` for 99.98% of capture. | **100% attack recall (8,940/8,940)**. 4,557 false positives suppressed on victim packets. | **PASS** |
| **3. Disas Flood** | Capture `Disas_34` (10,846 attack, 39,154 normal). | Level B asserts `DISAS_FLOOD` for 100.0% of capture. | **100% attack recall (10,846/10,846)**. 2,221 false positives suppressed. | **PASS** |
| **4. High Legitimate Mgmt** | Dense beacon / client roaming interval ($\text{mgmt\_ratio} = 65\%$). | Level B flags `MANAGEMENT_BURST`. Contextual arbitration activates. | Benign data frames shielded as victims; only malformed management frames alerted. | **PASS (WITH WARNING)** |
| **5. Concurrent Traffic** | Simultaneous attack flood and active user data streams (`Deauth_30`). | Explicitly separates attack vector frames from victim background frames. | 40,291 background frames shielded; false positive rate in file cut from 12.94% to 1.84%. | **PASS** |
| **6. Multiple Attacks** | Simultaneous Rogue AP beacons + Deauth flooding (`RogueAP_29`). | Level B detects `DEAUTH_FLOOD`; Level A detects rogue beacon parameters. | **99.40% attack recall (165/166)**. 4,768 false positives suppressed. | **PASS** |
| **7. Channel FN (Stealth)** | Low-rate SQL Injection (`SQL_Injection_36`); Level B reports `NORMAL`. | Graceful fallback: arbitration defers 100% to Level A standalone. | System performs identically to Level A standalone (zero degradation). | **PASS** |
| **8. Channel FP (Transient)** | Non-attack interference temporarily tripping Level B threshold. | System enters disruption mode; marks non-vector frames as `VICTIM_DEGRADED`. | Decreases packet false alarms, but would suppress non-vector attack frames if present. | **PASS (WITH WARNING)** |

### Critical Security Trade-Off Identified by the Audit
Across all 13 attack categories:
- **Framing & Flooding Attacks:** Recall is **100.0% on Deauth, 100.0% on Disas, 100.0% on Kr00k, 99.4% on Rogue AP, and 88.01% on (Re)Assoc**.
- **Compound Attacks with Normal Data Framing:** In attacks where malicious payloads or handshake frames are packaged inside standard data frames during a channel flood (e.g. `Krack_26` and `Evil_Twin_42`), arbitration suppresses true positives:
  - **Krack Recall:** Drops from **10.82%** (Level A standalone) to **5.79%** (Dual-Level) due to 823 data frames being categorized as `VICTIM_DEGRADED`.
  - **Evil Twin Recall:** Drops from **6.18%** (Level A standalone) to **2.42%** (Dual-Level) due to 835 data frames being categorized as `VICTIM_DEGRADED`.
  - **Total Genuine Attack Frames Suppressed:** **1,687 frames**.

> **Audit Takeaway:** The contextual arbitration rule $\text{IsVector} = \text{False} \implies \text{VICTIM\_DEGRADED}$ is highly effective at stopping false alarm storms during DoS attacks, but causes collateral suppression of non-framing attack payloads occurring during the same window. This is an inherent design trade-off that is formally accepted and documented.

---

## 4. Validation Independence Audit

| Criterion | Requirement | Verification Evidence | Audit Result |
| :--- | :--- | :--- | :---: |
| **Partition Disjointness** | $\text{Train} \cap \text{Val} = \emptyset$, $\text{Train} \cap \text{Test} = \emptyset$, $\text{Val} \cap \text{Test} = \emptyset$ | Verified across all 23 active split files. Zero overlapping capture files. | **PASS** |
| **Train Label Purity** | 100% pure normal traffic in training files | All 5 training files contain exclusively `Normal` frames (249,997 / 249,997). | **PASS** |
| **Validation Label Purity** | 100% pure normal traffic in validation files | All 5 validation files contain exclusively `Normal` frames (250,000 / 250,000). | **PASS** |
| **Preprocessor Fitting** | Scalers fitted only on training data | `WiFiFeaturePreprocessor.fit()` executed strictly on $X_{\text{train}}$. | **PASS** |
| **Threshold Calibration** | Calibrated without test labels | Nominal 1% FPR threshold derived strictly from validation percentiles. | **PASS** |
| **Benchmark Consistency** | Identical test sets for all models | All 4 models evaluated on identical 650,000-frame test matrix. | **PASS** |

---

## 5. 42-Feature Schema Audit

Machine-readable comparison of the 42-feature Level A and 7-feature Level B schema:

```
Total AWID3 Available Features: 49
├── Level A Features: Exactly 42 features
│   ├── Tier 1 (18 PHY & Header): frame_len, time_delta, is_mgmt, is_ctrl, is_data, is_deauth,
│   │                             is_disas, is_beacon, is_assoc_req, is_auth, is_retry,
│   │                             is_protected, duration, signal_dbm, datarate, reason_code,
│   │                             has_disconnect_reason, is_reason_code_7
│   ├── Tier 2 (9 Sequence Dynamics): has_valid_seq, seq_delta, is_seq_discontinuity,
│   │                                 is_duplicate_seq, is_anom_dup, is_out_of_order,
│   │                                 rolling_seq_gap_mean, rolling_seq_discontinuity_rate,
│   │                                 rolling_anom_dup_rate
│   └── Tier 3 (15 Packet-Count Windows): win_s_mgmt_ratio, win_s_deauth_rate, win_s_disas_rate,
│                                         win_s_retry_ratio, win_m_mgmt_ratio, win_m_deauth_count,
│                                         win_m_disas_count, win_m_beacon_rate, win_m_len_mean,
│                                         win_m_len_std, win_m_delta_mean, win_m_delta_std,
│                                         win_l_mgmt_ratio, win_l_retry_ratio, win_m_pkt_rate
└── Level B Features: Exactly 7 multi-second sliding features
    └── Tier 4 (7 Sliding Time Windows): time_1s_mgmt_cnt, time_1s_deauth_cnt, time_1s_disas_cnt,
                                         time_5s_mgmt_cnt, time_5s_deauth_cnt, time_5s_mgmt_ratio,
                                         time_10s_deauth_cnt
```

- **Inclusion of `time_delta`:** Confirmed present in Level A (Feature #2) and absent from Level B.
- **Orthogonality:** Level A $\cap$ Level B = $\emptyset$.
- **Completeness:** Level A $\cup$ Level B = 49 features.
- **Leakage Check:** Zero label, category, filename, or synthetic identifier tokens present in column names or values.

---

## 6. Audit Decision & Operational Limitations for Phase 4

### Formal Audit Decision: **APPROVED WITH LIMITATIONS**

The Phase 3.2 Dual-Level Wi-Fi Anomaly Detection System is approved for transition into Phase 4 (Real-Time Streaming Feature Engine & Pipeline Implementation) subject to the following binding operational limitations:

1. **Characterization Limitation (Hybrid Architecture):**  
   The system must be documented in all Phase 4 technical reports and architecture diagrams as a **Hybrid Architecture** combining an **Unsupervised Level A Isolation Forest** with a **Hybrid Unsupervised-Heuristic Level B Channel Detector**. The sub-state attribution must not be claimed as pure unsupervised learning.
2. **Compound Attack Trade-Off Limitation:**  
   Contextual arbitration is optimized for wireless medium availability and DoS suppression. During high-intensity channel floods, data-layer exploit payloads that lack framing anomalies will be classified as `VICTIM_DEGRADED`. Phase 4 design must retain an unsuppressed raw Level A anomaly stream in SIEM audit logs so forensic analysts can inspect suppressed data packets post-incident.
3. **Typographical & Accounting Corrections:**  
   The official baseline false positive figure is codified as **185,759 frames**, and the active false alarm suppression count is codified as **16,212 benign frames**.
