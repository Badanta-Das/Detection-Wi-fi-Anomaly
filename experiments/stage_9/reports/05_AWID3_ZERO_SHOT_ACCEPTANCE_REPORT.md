# STAGE 9 — INDEPENDENT ACCEPTANCE AUDIT
## Phase 5: AWID3 Zero-Shot Generalization Acceptance Report

**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Audit Directory:** `experiments/stage_9/`  
**Execution Environment:** Windows Python 3.10 (.venv)  
**Evaluation Target:** AWID3 Multi-Category Enterprise Test Partition (37,370 records)  
**Calibration Origin:** AWID2 Normal Validation Slice (Strictly Unsupervised & Frozen)  
**Status:** COMPLETE & INDEPENDENTLY AUDITED  

---

### 1. Executive Summary

A critical requirement for deploying unsupervised anomaly detection models into real-world SOC environments is **cross-environment zero-shot generalization**: can a model trained purely on normal baseline traffic in one network environment (AWID2: 2014 small office, IEEE 802.11a/b/g) successfully detect malicious injections in a completely distinct network environment (AWID3: 2020 enterprise, IEEE 802.11ac/w) **without retraining or threshold adjustment**?

Stage 9 Phase 5 executed an independent zero-shot generalization audit:
- Models trained strictly on AWID2 normal traffic.
- Operational decision thresholds frozen at AWID2 validation percentiles ($p_{99}$ and $p_{98}$).
- Evaluated against a multi-category test slice of 37,370 AWID3 frames (including Deauthentication, Disassociation, Rogue AP, Krack, and Evil Twin attacks).

**Key Audit Findings:**
1. **Divergent Generalization Paths:**
   - **Engine 1 (Isolation Forest, 45 features):** Generalizes poorly across generations (ROC-AUC drops to **0.5962**, Recall is only **6.95% - 9.55%**). Volumetric and timing features (packet rates, inter-arrival deltas, byte sizes) suffer significant distribution drift between 802.11g and high-throughput 802.11ac enterprise environments.
   - **Engine 2 (Invariant PCA, 23 Category A features):** Generalizes robustly (ROC-AUC = **0.7168**, Average Precision = **0.2605** [2.17x above chance], Recall = **71.77%** at $p_{99}$ and **72.04%** at $p_{98}$). Standardized IEEE 802.11 MAC management headers, subtype bitmasks, and reason codes remain invariant across hardware generations.
2. **Dual-Engine Zero-Shot Performance:**
   - The arbitrated Dual-Engine architecture achieves an overall zero-shot **ROC-AUC of 0.7784** and **Average Precision of 0.2813** (2.34x over chance).
   - At the frozen AWID2 $p_{98}$ threshold, it achieves **78.45% Attack Recall** while maintaining **68.26% Specificity**.

---

### 2. Test Population Manifest & Governance

The evaluation population was constructed by sampling test partitions across all available AWID3 attack categories:

- **Total Evaluated Frames:** 37,370
- **Normal Frames:** 32,878 (87.98%)
- **Attack Frames:** 4,492 (12.02%)
- **Natural Attack Prevalence ($\pi$):** 12.02% (Baseline chance AP = 0.1202)
- **Zero-Shot Boundary:** Neither training nor threshold selection utilized AWID3 samples. All thresholds were calibrated strictly on AWID2 normal validation traffic (`reduced_train` rows 40,000 to 50,000).

Full dataset and category provenance recorded in `experiments/stage_9/configs/stage9_awid3_population_manifest.json`.

---

### 3. Complete Zero-Shot Acceptance Metrics Matrix

All metrics evaluated on AWID3 at frozen AWID2 validation cutoffs:

| Model Architecture | Operating Point (Frozen Threshold) | ROC-AUC | Average Precision | Recall (TPR) | FNR | Specificity (TNR) | FPR | Precision | TP | FP | TN | FN |
|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Stage 8 Engine 1 (IForest 45f)** | Frozen AWID2 $p_{99}$ ($0.5477$) | 0.5962 | 0.1697 | 6.95% | 93.05% | 89.23% | 10.77% | 8.10% | 312 | 3,542 | 29,336 | 4,180 |
| **Stage 8 Engine 1 (IForest 45f)** | Frozen AWID2 $p_{98}$ ($0.5385$) | 0.5962 | 0.1697 | 9.55% | 90.45% | 84.05% | 15.95% | 7.56% | 429 | 5,245 | 27,633 | 4,063 |
| **Stage 8 Engine 2 (PCA 23f)** | Frozen AWID2 $p_{99}$ ($54,354.9$) | 0.7168 | 0.2605 | 71.77% | 28.23% | 77.95% | 22.05% | 30.78% | 3,224 | 7,250 | 25,628 | 1,268 |
| **Stage 8 Engine 2 (PCA 23f)** | Frozen AWID2 $p_{98}$ ($41,347.6$) | 0.7168 | 0.2605 | 72.04% | 27.96% | 75.44% | 24.56% | 28.61% | 3,236 | 8,074 | 24,804 | 1,256 |
| **Stage 8 Dual-Engine (Max Arb)** | Frozen AWID2 $p_{99}$ ($0.9949$) | **0.7784** | **0.2813** | **71.82%** | 28.18% | **73.70%** | 26.30% | **27.17%** | 3,226 | 8,647 | 24,231 | 1,266 |
| **Stage 8 Dual-Engine (Max Arb)** | Frozen AWID2 $p_{98}$ ($0.9899$) | **0.7784** | **0.2813** | **78.45%** | 21.55% | **68.26%** | 31.74% | **25.25%** | 3,524 | 10,434 | 22,444 | 968 |

---

### 4. Technical Analysis: The Mechanism of Invariant Transfer

1. **Failure of Volumetric Transfer (Engine 1):**
   - High-rate 802.11ac frames in AWID3 operate with frame aggregation (A-MPDU), wider channel widths (80 MHz), and significantly higher throughput than legacy 802.11g frames in AWID2.
   - Consequently, features such as `time_delta`, `win_m_len_mean`, and `win_m_pkt_rate` exhibit severe distribution shift (dataset diagnostic ROC-AUC = 1.0000).
   - An Isolation Forest trained on 2014 volumetric statistics perceives normal 2020 high-speed data transfers as anomalies, while failing to trigger on low-rate stealth injection.
2. **Success of Protocol Invariance (Engine 2):**
   - In contrast, the 23 Category A features represent immutable IEEE 802.11 protocol fields:
     - Management frame subtypes (`is_deauth`, `is_disas`, `is_beacon`, `is_assoc_req`).
     - Reason code semantics (`has_disconnect_reason`, `is_reason_code_7`).
     - Sequence number continuity indicators.
   - Because IEEE 802.11 specifications enforce identical MAC frame control layouts across 802.11a/b/g/n/ac/ax, the PCA projection matrix learned from AWID2 normal frame structure remains highly accurate in AWID3.
   - When an attacker in AWID3 injects deauthentication or forged management frames, the invariant reconstruction error spikes immediately, yielding **71.77% - 72.04% zero-shot recall**.

---

### 5. Audit Verdict & Gate Recommendations

1. **Acceptance Status:** **CONDITIONAL PASS** for Cross-Dataset Generalization.
2. **Operational Rule:** In environments where baseline traffic is collected from a different generation or facility, **Engine 2 (Invariant PCA) must be prioritized as the primary zero-shot detector**, while Engine 1 (Isolation Forest) must undergo local environment baseline calibration before full reliance on volumetric features.
3. **Data Artifacts:** Complete test metrics exported to `experiments/stage_9/results/stage9_awid3_metrics.csv`.
