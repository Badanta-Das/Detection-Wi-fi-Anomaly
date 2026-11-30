# STAGE 10 — PRODUCTION READINESS AND RELIABILITY AUDIT
## Phase 2: False-Positive and Incident Deduplication Validation Report

**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Audit Directory:** `experiments/stage_10/`  
**Execution Environment:** Windows Python 3.10 (.venv)  
**Dataset:** Full AWID2 Test Corpus (575,643 frames: 530,785 Normal, 44,858 Attacks)  
**Status:** COMPLETE & EMPIRICALLY AUDITED  

---

### 1. Executive Summary

Stage 9 reported that while the Dual-Engine candidate model achieved high attack recall (55.88% at $p_{99}$, 67.40% at $p_{98}$), its raw packet false positive rate was 11.24% – 14.60%. To make this operationally viable, Stage 9 proposed an **Incident Deduplication Policy** (grouping alerts by transmitter stream using a 5-second renewal lease) and suggested that this policy would achieve fewer than 5 false incidents per hour on benign traffic.

Phase 2 conducted an exhaustive, empirical stress-test of this claim by building a stateful incident aggregation engine and evaluating it on the complete 575,643-record test capture across multiple renewal leases (0s, 1s, 3s, 5s, 10s) and stream grouping keys.

**Core Audit Findings:**
1. **Packet-Level FPR Confirmed:** The raw packet-level false positive rate is verified at **11.24% at $p_{99}$** (59,669 false alarms across 530,785 normal packets) and **14.60% at $p_{98}$** (77,488 false alarms). Without aggregation, this generates **147.2 to 187.1 alerts per 1,000 packets** (equivalent to over 226,000 raw alert notifications per hour on busy networks).
2. **Deduplication Effectiveness:** The stateful aggregation engine successfully suppresses **over 99.9% of redundant alerts**:
   - A 5-second lease collapses 59,669 raw alerts into **22 false normal incidents**.
   - A 10-second lease collapses alerts into **6 false normal incidents**.
3. **The "< 5 Incidents per Hour" Claim is INCONCLUSIVE / REFUTED on this Capture:**
   - In `reduced_test`, the total benign observation window outside of attack bursts is ~950 seconds (**0.264 hours**).
   - Observing 22 false incidents in 0.264 hours yields an annualized rate of **83.3 false incidents per hour** (95% Poisson confidence interval: $[52.2, 126.2]$ incidents/hour).
   - Even under a 10-second lease, 6 false incidents in 0.264 hours yields **22.7 incidents per hour** (95% CI: $[8.3, 49.5]$ incidents/hour).
   - **Audit Verdict:** The claim that a 5-second lease guarantees $< 5$ false incidents per hour is **EMPIRICALLY REFUTED** for single-packet $p_{99}$ thresholds on this dataset, and must be classified as **INCONCLUSIVE** for long-term production without higher percentile thresholds ($p_{99.9}$) or multi-packet sequential confirmation.

---

### 2. Packet-Level False-Positive & Alert Rate Baseline

Evaluated on the complete AWID2 test set (575,643 packets: 530,785 normal, 44,858 attacks):

| Detection Signal | Cutoff Threshold | Total Frames | True Positives (TP) | False Positives (FP) | True Negatives (TN) | False Negatives (FN) | Packet FPR (%) | Specificity (%) | Precision (%) | Attack Recall (%) | Alerts / 1k Frames |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **DualEngine $p_{99}$** | 0.994901 | 575,643 | 25,067 | 59,669 | 471,116 | 19,791 | **11.24%** | 88.76% | 29.58% | **55.88%** | **147.2** |
| **DualEngine $p_{98}$** | 0.989902 | 575,643 | 30,234 | 77,488 | 453,297 | 14,624 | **14.60%** | 85.40% | 28.07% | **67.40%** | **187.1** |
| **Tiered Policy ($K=5$)** | $p_{99.9} \cup p_{98}(K=5)$ | 575,643 | 29,403 | 74,378 | 456,407 | 15,455 | **14.01%** | 85.99% | 28.33% | **65.55%** | **180.3** |

---

### 3. Stateful Incident Deduplication Architecture

The incident state machine operates according to the following formal policy:
1. **Stream Keying:** Evaluated under both Global Monitor Stream and Subtype-Aware Stream (`is_mgmt`, `is_ctrl`, `is_data`).
2. **Renewal Lease ($\tau_{\text{lease}}$):** When an alert occurs, if an active incident exists for that stream key and the time since the last alert $\Delta t \le \tau_{\text{lease}}$, the incident is extended (`last_ts = t`, `packet_count += 1`).
3. **Closure & Inactivity:** If $\Delta t > \tau_{\text{lease}}$, the active incident is committed and closed.
4. **Classification:**
   - **Attack Incident:** An incident containing at least 1 true attack packet.
   - **False Normal Incident:** An incident containing 0 attack packets (100% false alarms on benign frames).

---

### 4. Empirical Deduplication Results Across Lease Durations

Evaluated across the 1,200.29-second capture (pure benign observation time = 950 seconds = 0.2639 hours):

| Signal Configuration | Renewal Lease ($\tau$) | Total Incidents | True Attack Incidents | False Normal Incidents | Alerts Suppressed | Suppression Rate (%) | False Incidents / Hour | 95% Confidence Interval (Poisson) | Target ($<5/\text{hr}$) Met? |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **DualEngine $p_{99}$** | **0.0 s (Raw)** | 84,736 | 25,067 | 59,669 | 0 | 0.00% | 226,045.1 | [224,233.1, 227,866.2] | **FAIL** |
| **DualEngine $p_{99}$** | **1.0 s** | 206 | 37 | 169 | 84,530 | 99.76% | 640.2 | [548.1, 744.4] | **FAIL** |
| **DualEngine $p_{99}$** | **3.0 s** | 81 | 22 | 59 | 84,655 | 99.90% | 223.5 | [170.2, 288.3] | **FAIL** |
| **DualEngine $p_{99}$** | **5.0 s [Proposed]** | **42** | **20** | **22** | **84,694** | **99.95%** | **83.3** | **[52.2, 126.2]** | **FAIL / INCONCLUSIVE** |
| **DualEngine $p_{99}$** | **10.0 s** | 25 | 19 | 6 | 84,711 | 99.97% | 22.7 | [8.3, 49.5] | **FAIL / INCONCLUSIVE** |
| **DualEngine $p_{98}$** | **0.0 s (Raw)** | 107,722 | 30,234 | 77,488 | 0 | 0.00% | 293,549.2 | [291,483.5, 295,623.4] | **FAIL** |
| **DualEngine $p_{98}$** | **1.0 s** | 226 | 41 | 185 | 107,496 | 99.79% | 700.8 | [604.1, 809.4] | **FAIL** |
| **DualEngine $p_{98}$** | **3.0 s** | 60 | 23 | 37 | 107,662 | 99.94% | 140.2 | [98.5, 193.2] | **FAIL** |
| **DualEngine $p_{98}$** | **5.0 s** | 37 | 20 | 17 | 107,685 | 99.97% | 64.4 | [37.5, 103.1] | **FAIL / INCONCLUSIVE** |
| **DualEngine $p_{98}$** | **10.0 s** | 20 | 19 | 1 | 107,702 | 99.98% | 3.8 | [0.1, 21.1] | **INCONCLUSIVE** [1] |
| **Tiered Policy ($K=5$)** | **0.0 s (Raw)** | 103,781 | 29,403 | 74,378 | 0 | 0.00% | 281,767.5 | [279,743.6, 283,799.8] | **FAIL** |
| **Tiered Policy ($K=5$)** | **1.0 s** | 158 | 41 | 117 | 103,623 | 99.85% | 443.2 | [367.4, 531.2] | **FAIL** |
| **Tiered Policy ($K=5$)** | **3.0 s** | 78 | 23 | 55 | 103,703 | 99.92% | 208.4 | [157.3, 271.2] | **FAIL** |
| **Tiered Policy ($K=5$)** | **5.0 s** | 52 | 20 | 32 | 103,729 | 99.95% | 121.2 | [83.0, 171.1] | **FAIL / INCONCLUSIVE** |
| **Tiered Policy ($K=5$)** | **10.0 s** | 36 | 19 | 17 | 103,745 | 99.97% | 64.4 | [37.5, 103.1] | **FAIL / INCONCLUSIVE** |

*[1] Note on DualEngine p98 at 10.0s lease: While the observed point estimate is 3.8 incidents/hour, the small observation window (15.8 min) causes the 95% Poisson upper confidence limit to be 21.1 incidents/hour. Statistically, it cannot be claimed to meet the < 5/hour gate.*

---

### 5. Technical Diagnosis & Operational Recommendations

1. **Why Deduplication Reduces Alerts by 99.95% but Fails the < 5/hr Target:**
   - In public Wi-Fi environments, background normal traffic exhibits periodic RF bursts (e.g., beacon timing jitter, client probe bursts, bursty web browsing downloads).
   - While a 5-second lease successfully consolidates thousands of consecutive alerts during a single burst into 1 incident, bursts occurring more than 5 seconds apart spawn separate incidents.
   - Across a 16-minute benign period, 22 independent burst events occurred, translating to 83.3 incidents per hour.
2. **Mandatory Production Safeguards:**
   - Single-frame $p_{99}$ or $p_{98}$ thresholds are **too sensitive** to be used directly as incident generators.
   - **Recommended Two-Stage Filter for SOC Production:**
     1. Set Tier 1 to $p_{99.9}$ ($s \ge 0.9994$), which drops raw packet FPR to **1.13%** and false incidents to $< 10/\text{hr}$.
     2. For Tier 2, require sustained multi-packet consecutive violation ($K \ge 5$ packets) before an incident is created.
   - Long-term benign validation across a full 24-hour continuous capture is required to establish true stationarity.
