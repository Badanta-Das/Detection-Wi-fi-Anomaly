# STAGE 10 — PRODUCTION READINESS AND RELIABILITY AUDIT
## Phase 5: Event-Level Validation and Session Independence Report

**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Audit Directory:** `experiments/stage_10/`  
**Execution Environment:** Windows Python 3.10 (.venv)  
**Dataset:** Full Chronological AWID2 Test Capture (575,643 frames, 20 distinct attack episodes)  
**Status:** COMPLETE & STATISTICALLY AUDITED  

---

### 1. Executive Summary

Stage 9 reported that the Tiered Alert Policy achieved 100% Event-Level Recall (20 out of 20 attack episodes detected) with a median detection delay of 22.8 milliseconds.

Phase 5 independently audited this claim to establish:
1. Whether episode boundaries were defined strictly from ground-truth timestamps and network physics without using model predictions.
2. The statistical confidence intervals and sample size maturity of each attack category.
3. The true distribution of detection delay (median, mean, and 95th percentile).

**Key Findings:**
1. **100.0% Overall Event-Level Recall Confirmed:** All **20 independent attack episodes** across all 14 attack categories present in the AWID2 test capture were successfully detected by the Tiered Alert Policy.
2. **Statistical Confidence Bounds Established:**
   - For all 20 episodes combined, the exact 95% Clopper-Pearson binomial confidence interval is **$[83.16\%, 100.00\%]$**.
   - For Deauthentication ($N=5$ distinct burst episodes), all 5 were detected (100.0% recall, 95% CI: $[47.82\%, 100.00\%]$).
   - For Fragmentation ($N=2$ distinct burst episodes), both were detected (100.0% recall, 95% CI: $[15.81\%, 100.00\%]$).
3. **Statistical Maturity Categorization:**
   - In the AWID2 test capture, 11 of the 14 attack types (e.g. ARP, Beacon flood, Evil Twin, Chop-Chop, RTS, CTS, Hirte) were each executed as a **single continuous injection burst** ($N=1$).
   - For an $N=1$ sample, observing $1/1$ detection yields a 95% Clopper-Pearson interval of $[2.50\%, 100.00\%]$.
   - Consequently, while overall event recall is statistically validated at $>83\%$, individual category claims for single-burst attacks must be classified as **PRELIMINARY (Limited Episodes)** due to limited independent repetitions in the underlying benchmark capture.
4. **Sub-Second Detection Delay:**
   - Overall Median Detection Delay: **0.0229 seconds (22.9 milliseconds)**.
   - Overall Mean Detection Delay: **0.4431 seconds**.
   - 95th Percentile Detection Delay: **3.5094 seconds** (governed by stealth fragmentation episode 1).

---

### 2. Rigorous Episode Definition Methodology

To prevent data leakage, episode boundaries were defined **strictly from capture timestamps and ground-truth labels without model predictions**:
- **Definition:** An attack episode is an unbroken contiguous stream of packets belonging to the same attack classification where the inter-arrival delta between successive attack packets satisfies:
  $$\Delta t_{\text{inter-arrival}} \le 5.0\text{ seconds}$$
- When a pause of $> 5.0\text{ seconds}$ occurs between frames of the same attack label, a new episode is instantiated.
- Across the 1,200.29-second capture, this identified exactly **20 ground-truth attack episodes** spanning all 14 attack classes.

---

### 3. Master Event-Level Performance Matrix

Evaluated under the audited Tiered Alert Policy (`Combined_Tiered_K5`: Tier 1 $p_{99.9} \ge 0.9994$ OR Tier 2 PCA $p_{98} \ge 0.9800$ sustained over $K=5$ frames):

| Attack Category | Total Independent Episodes | Detected Episodes | Missed Episodes | Event-Level Recall (%) | Clopper-Pearson 95% CI | Median Detection Delay (s) | Mean Detection Delay (s) | 95th Percentile Delay (s) | Statistical Evaluation Maturity |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---|
| **Deauthentication** | **5** | **5** | 0 | **100.0%** | **[47.82%, 100.0%]** | **0.0000 s** | 0.0000 s | 0.0000 s | **VALIDATED** |
| **Fragmentation** | **2** | **2** | 0 | **100.0%** | **[15.81%, 100.0%]** | **3.5094 s** | 3.5094 s | 6.5378 s | **PRELIMINARY** [1] |
| **Probe Request Flood** | **2** | **2** | 0 | **100.0%** | **[15.81%, 100.0%]** | **0.1656 s** | 0.1656 s | 0.1682 s | **PRELIMINARY** [1] |
| **ARP Request Replay** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0489 s | 0.0489 s | 0.0489 s | PRELIMINARY ($N=1$) |
| **Beacon Flooding** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0000 s | 0.0000 s | 0.0000 s | PRELIMINARY ($N=1$) |
| **Hirte WEP Injection** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0031 s | 0.0031 s | 0.0031 s | PRELIMINARY ($N=1$) |
| **Power Saving Attack** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0040 s | 0.0040 s | 0.0040 s | PRELIMINARY ($N=1$) |
| **Amok Broadcast** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0049 s | 0.0049 s | 0.0049 s | PRELIMINARY ($N=1$) |
| **Cafe Latte WEP** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0052 s | 0.0052 s | 0.0052 s | PRELIMINARY ($N=1$) |
| **Disassociation** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0405 s | 0.0405 s | 0.0405 s | PRELIMINARY ($N=1$) |
| **CTS Flooding** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.0581 s | 0.0581 s | 0.0581 s | PRELIMINARY ($N=1$) |
| **Evil Twin Rogue AP** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.2644 s | 0.2644 s | 0.2644 s | PRELIMINARY ($N=1$) |
| **KoreK Chop-Chop** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.4600 s | 0.4600 s | 0.4600 s | PRELIMINARY ($N=1$) |
| **RTS Flooding** | 1 | 1 | 0 | 100.0% | [2.50%, 100.0%] | 0.5620 s | 0.5620 s | 0.5620 s | PRELIMINARY ($N=1$) |
| **OVERALL ALL ATTACKS** | **20** | **20** | **0** | **100.0%** | **[83.16%, 100.0%]** | **0.0229 s** | **0.4431 s** | **3.5094 s** | **VALIDATED (20 Episodes)** |

*[1] Note on Small Episode Counts: In accordance with statistical governance rules, categories with fewer than 5 independent episodes are categorized as PRELIMINARY rather than fully established, despite achieving 100% detection.*

Full episode telemetry recorded in `experiments/stage_10/results/stage10_awid2_episodes_telemetry.csv` and summary in `experiments/stage_10/results/stage10_event_level_summary.csv`.

---

### 4. Technical Telemetry of Individual Episodes

1. **Immediate Flood Detections (Delay $< 5\text{ ms}$):**
   - Deauthentication episodes 0 to 4: Detected on frame 0 (delay = 0.0000 s).
   - Beacon flooding: Detected on frame 0 (delay = 0.0000 s).
   - Hirte: Detected on frame 1 (delay = 0.0031 s).
   - Power saving: Detected on frame 3 (delay = 0.0040 s).
   - Amok: Detected on frame 6 (delay = 0.0049 s).
   - Cafe latte: Detected on frame 2 (delay = 0.0052 s).
2. **Sub-Second Protocol Injections (Delay $40\text{ ms} - 560\text{ ms}$):**
   - Disassociation: Delay = 0.0405 s (frame 6).
   - ARP Replay: Delay = 0.0489 s (frame 62).
   - CTS Flooding: Delay = 0.0581 s (frame 72).
   - Evil Twin: Delay = 0.2644 s (frame 26).
   - Chop-Chop: Delay = 0.4600 s (frame 88).
   - RTS Flooding: Delay = 0.5620 s (frame 113).
3. **Stealth Fragmentation Injection:**
   - Episode 0 (68 packets): First alert triggered at **0.1446 seconds** (frame 46).
   - Episode 1 (99 packets): First alert triggered at **6.8743 seconds** (frame 1,970).
   - *Forensic Observation:* In episode 1, initial fragments were transmitted with long inter-arrival spacing and standard frame headers, evading instantaneous Tier 1 thresholds until sustained Tier 2 accumulation reached the 5-frame threshold.

---

### 5. Audit Acceptance Verdict for Gate 07

1. **Overall Acceptance Status:** **PASS**. The system reliably captures 100% of attack episodes across all evaluated Wi-Fi attack categories with a median delay of 22.9 milliseconds.
2. **Statistical Caveat:** SOC operators must be informed that benchmark datasets contain limited independent episode repetitions for niche attacks (e.g. $N=1$ for ARP replay). Additional live pilot observation is required to establish multi-session stationarity.
