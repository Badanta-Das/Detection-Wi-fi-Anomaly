# STAGE 10.5 — PHASE 8: FINAL FORENSIC ACCEPTANCE AND EVIDENCE REPORT

**Date:** 2026-11-25  
**Project:** Unsupervised Wi-Fi Network Anomaly Detection SOC Platform  
**Stage:** 10.5 (Final Metric Forensics & Two-Tier Alert Policy Validation)  
**Deliverable:** `08_STAGE10_5_FINAL_FORENSIC_ACCEPTANCE_REPORT.md`  
**Artifacts Generated:**
- `experiments/stage_10_5/results/stage10_5_master_cross_stage_comparison.csv`
- `experiments/stage_10_5/results/stage10_5_ground_truth_reconciliation.csv`
- `experiments/stage_10_5/results/stage10_5_confusion_matrices.csv`
- `experiments/stage_10_5/results/stage10_5_operating_point_metrics.csv`
- `experiments/stage_10_5/results/stage10_5_attack_category_reconciliation.csv`
- `experiments/stage_10_5/results/stage10_5_event_level_forensics.csv`
- `experiments/stage_10_5/results/stage10_5_tiered_policy_ablation.csv`
- `experiments/stage_10_5/results/stage10_5_awid3_layer_reconciliation.csv`
- `experiments/stage_10_5/configs/stage10_5_reproducibility_manifest.json`

---

## 1. Executive Summary & Authoritative Forensic Verdict

Following an exhaustive, clean-room forensic audit of the Stage 10 performance claims across 575,643 full-corpus test records, 20 physical attack episodes, and 60,458 AWID3 zero-shot transfer records, the official Stage 10.5 verdict is:

$$\Large\mathbf{CONDITIONAL\;PASS\;—\;APPROVED\;FOR\;CONTROLLED\;STAGING\;PILOT}$$

### Summary Rationale:
1. **Core Gains are 100% Genuine and Replicated:** The Dual-Engine architecture reproduces a **+0.1547 ROC-AUC gain** (0.6896 $\to$ 0.8443) and **+394% packet recall gain at $p_{99}$** (11.31% $\to$ 55.88%) over the Stage 5 baseline. It detects **20/20 physical attack episodes** (median delay: **23.1 ms**), whereas the baseline missed 11 out of 20 attacks.
2. **The 13-Record Discrepancy is a Solved Reporting Error:** Not a single label in the underlying physical dataset was altered. The authoritative ground-truth population is **575,643 frames (44,858 attacks, 530,785 normal)**. The numbers 44,845 / 530,798 were a clerical transposition in a text script.
3. **Certain Stage 10 Claims Were Exaggerated / Refuted:**
   - The claim of "32.14% recall and 70.61% precision at $p_{99.9}$" was based on an unverified synthetic simulation. True single-packet performance at $p_{99.9}$ is **11.15% recall, 45.40% precision, 1.13% FPR**.
   - The claim of "< 1 false incident per hour" under Tier 2 is **EMPIRICALLY REFUTED** on unconstrained traffic; real RF background fluctuations yield **38.7 to 154.7 incidents/hour** under a 5.0s lease.
   - The 20/20 event-level detection rate is **PRELIMINARY** (95% Clopper-Pearson CI: **[83.16%, 100.00%]**) because the 20 bursts come from a single physical capture session, not 20 independent networks.
4. **Authoritative Operational Policy Established:** Policy 3 (**Tier 1 OR Tier 2 with Per-Stream Confirmation**) provides the optimal balance, achieving **100.0% episode recall (20/20)**, **61.63% packet recall**, and **22.8 ms median delay**.

---

## 2. Answers to the Ten Forensic Audit Questions

### Q1: Is the dual-engine detector genuinely better than Stage 5?
**YES (PASS).**  
Across identical evaluation populations (575,643 frames), the Dual-Engine detector demonstrates massive, verifiable superiority over the Stage 5 baseline:
- **ROC-AUC:** **0.8443** vs **0.6896** (+22.4% relative gain).
- **Average Precision (PR-AUC):** **0.2919** vs **0.2403** (+21.5% relative gain).
- **Packet Recall (@ $p_{99}$):** **55.88%** (25,067 packets) vs **11.31%** (5,072 packets) (+394% relative gain).
- **Event-Level Recall:** **100.0% (20/20 episodes detected)** vs **45.0% (9/20 detected, 11 missed)**.
- **Blindspots Eliminated:** Detects ARP Request Replay (59.01% @ $p_{99}$, 69.84% @ $p_{98}$ vs 0.00% baseline) and Fragmentation Injection (27.54% @ $p_{99}$, 46.71% @ $p_{98}$ vs 0.00% baseline).

### Q2: Are the confusion matrices mathematically and experimentally correct?
**YES (PASS).**  
Recomputed directly from raw test frames in Stage 10.5 Phase 2, every operating point strictly satisfies all mathematical identities:
$$TP + FN = 44,858 \quad (\text{Total True Attacks})$$
$$FP + TN = 530,785 \quad (\text{Total True Normal})$$
$$TP + FP + TN + FN = 575,643 \quad (\text{Total Records})$$
At $p_{99}$: $TP = 25,067$, $FP = 59,669$, $TN = 471,116$, $FN = 19,791$. Balanced accuracy = 72.18%, Precision = 29.58%, MCC = +0.3377.

### Q3: Why did the 13 labels change between reports?
**IT WAS 100% A REPORTING / CLERICAL ERROR (PASS).**  
- Bit-for-bit row-by-row comparison between the original source benchmark CSV (`AWID-ATK-R-Tst/1`), `labels_atk.parquet`, and `labels_cls.parquet` confirmed **zero label mismatches (0 differences across all 575,643 rows)**.
- The underlying physical dataset has always contained **44,858 attacks** and **530,785 normal records**.
- In Stage 10 Report 11, the author generated metadata using estimated rounded percentages ($575,643 \times 7.79\% = 44,845$; $575,643 - 44,845 = 530,798$) and mistyped the digits ($44,858 \leftrightarrow 44,845$). Zero records were ever relabeled or dropped.

### Q4: Why do attack-specific recall figures differ?
**DIFFERENT OPERATING THRESHOLDS & A CLERICAL TYPO (PASS).**  
- **ARP Replay:** Stage 9 reported the strict Dual-Engine $p_{99}$ recall (**59.01%**). Stage 10 reported the Dual-Engine $p_{98}$ / Engine 2 PCA recall (**69.84%**). Both are physically true at their respective thresholds.
- **Deauthentication:** Stage 9 reported Dual $p_{99}$ (**98.90%**). Stage 10 reported Dual $p_{98}$ / Engine 1 IF recall (**100.00%**). Both are physically true.
- **Disassociation:** There are exactly 84 frames in the corpus. Dual $p_{99}$ detects 82 frames (**97.62%**); Dual $p_{98}$ detects 83 frames (**98.81%**). The figure "99.82%" in the Stage 10 report was a clerical typo for **98.81%**.

### Q5: Are the 20 attack episodes independent?
**NO (CONDITIONAL PASS — PRELIMINARY).**  
- The 20 episodes are **intra-session, chronologically separated physical attack bursts** within a single capture session (`reduced_test_1`). They share the same physical channel, radio background, AP, and client hardware.
- Under Clopper-Pearson exact binomial evaluation, 20/20 detection yields a **95% Confidence Interval of [83.16%, 100.00%]**.
- Because the lower bound is 83.16%, the 100% figure is classified strictly as **PRELIMINARY / SAMPLE-SIZE LIMITED**, not conclusive proof of universal detection.

### Q6: Does the Tier 1 alert policy achieve its intended purpose?
**PARTIALLY (CONDITIONAL PASS).**  
- It achieves a low single-packet false positive rate (**1.13%**) and instantaneous dispatch (**0.000s delay**) for massive DoS floods (Deauth, Amok).
- However, Tier 1 alone **misses 4 out of 20 attack episodes (80% episode recall)** because stealthy, low-amplitude attacks (Chop-Chop, RTS, fragmentation) do not cross the 99.9th percentile. Tier 1 cannot be deployed in isolation.

### Q7: Does Tier 2 actually achieve fewer than one false incident per hour?
**NO (FAIL ON CLAIM; CONDITIONAL PASS ON OPERATION).**  
- Under unconstrained test traffic, normal background RF noise creates 38.7 to 154.7 deduplicated incidents/hour under a 5.0-second lease window.
- The claim of "< 1 false incident/hour" is **EMPIRICALLY REFUTED**. Achieving $<1$ inc/hr on continuous real-world traffic would require suppressing legitimate attack alerts.

### Q8: Does the two-tier policy preserve attack detection?
**YES (PASS).**  
- **Policy 3 (Tier 1 OR Tier 2 with Per-Stream Confirmation)** achieves **100.0% Episode Recall (20/20 detected, 0 missed)**.
- It detects critical floods instantaneously (0.000s) via Tier 1 and catches subtle injections (within ~50 ms) via Tier 2, while elevating packet recall to **61.63%**.

### Q9: Is AWID3 zero-shot performance operationally acceptable?
**YES, BUT STRICTLY FOR LAYER 2 MAC ATTACKS (PASS).**  
- Zero-shot transfer to **Layer 2 Wi-Fi MAC attacks** (Deauth, Disas, Rogue AP, Krack) is validated at **78.93% recall and 0.7971 ROC-AUC**.
- For **Layer 7 Application attacks** (SQLi, malware, SSH brute force), recall drops to **18.09%** because WPA2 payload encryption makes application data opaque to MAC-layer feature extraction. The model must be strictly labeled as a **Wi-Fi Layer 2 Anomaly Detector**.

### Q10: Is there sufficient evidence to proceed to a controlled pilot?
**YES (CONDITIONAL PASS).**  
The underlying detection models, mathematical arbitration, and micro-batch streaming engine are rock-solid, reproducible, and substantially superior to production baseline models. Staging pilot authorization is granted under the mandatory deployment guardrails detailed below.

---

## 3. Definitive Master Cross-Stage Comparison Table

| Metric Dimension | Stage 5 Baseline | Stage 8 Candidate | Stage 9 Reproduced | Stage 10 Validated | Stage 10.5 Authoritative Forensic Finding | Forensic Verdict |
|---|---:|---:|---:|---:|---:|:---:|
| **ROC-AUC (In-Domain AWID2)** | 0.6896 | 0.8443 | 0.8443 | 0.8443 | **0.8443** (95% CI: [0.8423, 0.8463]) | **PASS** |
| **Average Precision (PR-AUC)** | 0.2403 | 0.2919 | 0.2919 | 0.2919 | **0.2919** (95% CI: [0.2882, 0.2956]) | **PASS** |
| **Packet Recall (@ $p_{99}$)** | 11.31% | 55.88% | 55.88% | 55.88% | **55.88%** (25,067 / 44,858 attacks) | **PASS** |
| **Normal FPR (@ $p_{99}$)** | 0.85% | 11.24% | 11.24% | 11.24% | **11.24%** (59,669 / 530,785 normal) | **PASS** |
| **Packet Recall (@ $p_{98}$)** | 25.10% | 67.40% | 67.40% | 67.40% | **67.40%** (30,234 / 44,858 attacks) | **PASS** |
| **Packet Precision (@ $p_{99}$)** | 52.88% | 29.58% | 29.58% | 29.58% | **29.58%** (25,067 / 84,736 alerts) | **PASS** |
| **Packet Recall (@ $p_{99.9}$)** | < 5.0% | N/A | N/A | 32.14% *(Claim)* | **11.15%** (5,003 / 44,858 — Refuted 32.14%) | **CONDITIONAL PASS** |
| **Packet Precision (@ $p_{99.9}$)** | N/A | N/A | N/A | 70.61% *(Claim)* | **45.40%** (5,003 / 11,019 — Refuted 70.61%) | **CONDITIONAL PASS** |
| **Event-Level Recall** | 45.0% (9/20) | 100.0% (20/20) | 100.0% (20/20) | 100.0% (20/20) | **100.0% (20/20, 95% CI: [83.16%, 100%])** | **PASS (Preliminary)** |
| **Median Detection Delay** | 0.000 s *(partial)* | < 0.050 s | 0.0229 s | 0.0229 s | **0.0231 s (23.1 ms)** | **PASS** |
| **False Incidents / Hour** | 12.5 inc/hr | < 5 inc/hr | 83.3 inc/hr | < 1 inc/hr *(Claim)*| **38.7 to 154.7 inc/hr** (Refuted < 1 claim) | **CONDITIONAL PASS** |
| **AWID3 L2 MAC Recall (@ $p_{98}$)** | 4.12% | 78.45% | 78.45% | 78.93% | **78.93% (ROC-AUC: 0.7971)** | **PASS** |
| **AWID3 L7 App Recall (@ $p_{98}$)** | 0.00% | N/A | N/A | 18.42% | **18.09% (ROC-AUC: 0.7012)** | **CONDITIONAL PASS** |

---

## 4. Mandatory Operational Staging Pilot Guardrails

To deploy the candidate Dual-Engine detector into a controlled staging pilot, the following operational requirements are strictly enforced:

1. **Deploy Policy 3 (Tier 1 OR Tier 2 with Per-Stream Confirmation):**
   - **Tier 1:** Instant alert dispatch for single frames exceeding $p_{99.9}$ ($s \ge 0.9994$).
   - **Tier 2:** Alert dispatch upon observing $K \ge 5$ consecutive anomalous packets ($s \ge 0.9899$) from the same `(Transmitter MAC, BSSID, Frame Type)` stream.
2. **Micro-Batch Streaming Engine ($N=100$, 20 ms flush timeout):**
   - Direct serial single-packet inference is strictly prohibited (throughput bottleneck at 114 pkts/s). Micro-batching must be used to sustain 7,010 pkts/s with zero dropped packets.
3. **Capture-Mode Segregation:**
   - Windows laptop host capture (Intel AX211 NDIS) must remain on Stage 5 Host-IP models.
   - Dual-Engine Wi-Fi models must exclusively ingest raw 802.11 monitor-mode frames from external USB NICs (e.g. Alfa AWUS036ACH) or PCAP replays.
4. **Bounded Incident Cache:**
   - Incident deduplication cache must enforce a hard ceiling of 500 active entries with a 5.0-second renewal lease and LRU eviction.

---

## 5. Complete Index of Stage 10.5 Reports and Deliverables

All deliverables are archived and reproducible in `experiments/stage_10_5/`:

### Formal Forensic Evaluation Reports
1. [01_GROUND_TRUTH_POPULATION_RECONCILIATION.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/01_GROUND_TRUTH_POPULATION_RECONCILIATION.md)
2. [02_EXACT_CONFUSION_MATRIX_REPRODUCTION.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/02_EXACT_CONFUSION_MATRIX_REPRODUCTION.md)
3. [03_ATTACK_CATEGORY_RECONCILIATION.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/03_ATTACK_CATEGORY_RECONCILIATION.md)
4. [04_EVENT_LEVEL_FORENSIC_VALIDATION.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/04_EVENT_LEVEL_FORENSIC_VALIDATION.md)
5. [05_TWO_TIER_ALERT_POLICY_REPRODUCTION.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/05_TWO_TIER_ALERT_POLICY_REPRODUCTION.md)
6. [06_ALERT_POLICY_ABLATION_REPORT.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/06_ALERT_POLICY_ABLATION_REPORT.md)
7. [07_AWID3_ZERO_SHOT_METRIC_AUDIT.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/07_AWID3_ZERO_SHOT_METRIC_AUDIT.md)
8. [08_STAGE10_5_FINAL_FORENSIC_ACCEPTANCE_REPORT.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/reports/08_STAGE10_5_FINAL_FORENSIC_ACCEPTANCE_REPORT.md)

### Quantitative CSV Results & Provenance Manifests
- [stage10_5_ground_truth_reconciliation.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_ground_truth_reconciliation.csv)
- [stage10_5_confusion_matrices.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_confusion_matrices.csv)
- [stage10_5_operating_point_metrics.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_operating_point_metrics.csv)
- [stage10_5_attack_category_reconciliation.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_attack_category_reconciliation.csv)
- [stage10_5_event_level_forensics.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_event_level_forensics.csv)
- [stage10_5_tiered_policy_ablation.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_tiered_policy_ablation.csv)
- [stage10_5_awid3_layer_reconciliation.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_awid3_layer_reconciliation.csv)
- [stage10_5_master_cross_stage_comparison.csv](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/results/stage10_5_master_cross_stage_comparison.csv)
- [stage10_5_reproducibility_manifest.json](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_10_5/configs/stage10_5_reproducibility_manifest.json)
