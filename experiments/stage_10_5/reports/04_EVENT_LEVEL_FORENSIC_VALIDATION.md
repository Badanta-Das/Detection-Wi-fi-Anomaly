# STAGE 10.5 — PHASE 4: EVENT-LEVEL DETECTION FORENSICS & INDEPENDENCE AUDIT

**Date:** 2026-11-25  
**Project:** Unsupervised Wi-Fi Network Anomaly Detection SOC Platform  
**Stage:** 10.5 (Forensic Audit & Two-Tier Policy Validation)  
**Deliverable:** `04_EVENT_LEVEL_FORENSIC_VALIDATION.md`  
**Artifacts Generated:**
- `experiments/stage_10_5/results/stage10_5_event_level_forensics.csv`
- `experiments/stage_10_5/results/stage10_5_event_level_summary.json`
- `experiments/stage_10_5/scripts/run_phase4_event_forensics.py`

---

## 1. Executive Summary & Forensic Verdict

Phase 4 independently investigates the claim that the Dual-Engine Arbitrated Detector achieves **100% Event-Level Detection (20 out of 20 attack episodes detected)**.

### Summary of Audit Findings
1. **Event Detection Confirmed (100.0% Event-Level Recall):**
   - Every one of the 20 distinct physical attack bursts triggers at least one alert above the $p_{99}$ operating threshold ($s \ge 0.9949$).
   - **Detected Episodes:** **20 / 20 (100.0%)**.
   - **Missed Episodes:** **0 / 20 (0.0%)**.
   - **Median Detection Delay:** **0.0231 seconds (23.11 ms)** (IQR: [0.0000s, 0.2392s]).
   - **95th Percentile Delay ($P_{95}$):** **3.2104 seconds** (governed by stealthy, low-rate Chop-Chop and RTS injections).
2. **Session Independence Audit (CRITICAL CAVEAT):**
   - **Are the 20 episodes independent capture networks? NO.**
   - All 20 attack episodes originate from **a single physical capture session (`reduced_test_1`)** against the same physical AP and victim clients.
   - The episodes are chronologically separate injection events (separated by $> 5.0$ seconds of background traffic, often minutes apart), but they share the same RF channel, radio interference background, client hardware profiles, and BSSID.
   - Therefore, this represents **intra-session / same-network event recall**, NOT cross-network validation across 20 distinct organizations.
3. **Statistical Maturity Classification: PRELIMINARY (Not Conclusive):**
   - Under an exact Clopper-Pearson binomial confidence interval, 20 successes out of 20 trials ($k=20, n=20$) yields a **95% Confidence Interval of [83.16%, 100.00%]**.
   - Because the lower bound is 83.16% (meaning up to 17% of future attack episodes could theoretically go undetected), this result is classified strictly as **PRELIMINARY / SAMPLE-SIZE LIMITED**. It must not be marketed as conclusive proof of universal 100% detection.
4. **Terminology Mandate:** Event-level recall measures incident triggering coverage; it must **never be referred to as classification accuracy**.

---

## 2. Forensic Log of All 20 Attack Episodes

The table below catalogs every physical attack episode reconstructed from the authoritative ground truth:

| Episode Identifier | Attack Category | Packet Count | Start Time (s) | End Time (s) | Duration (s) | 1st Alert Time (s) | Detection Delay (s) | Delay (Pkts) | Responsible Engine | Sustained? | Incident Created? |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|:---:|:---:|
| `fragmentation_ep0` | Fragmentation | 68 | 2132.887 | 2148.261 | 15.375 | 2133.071 | **0.1845** | 1 | Engine 1 (Isolation Forest) | Yes | **True** |
| `fragmentation_ep1` | Fragmentation | 99 | 2154.516 | 2170.260 | 15.744 | 2154.750 | **0.2342** | 1 | Engine 1 (Isolation Forest) | Yes | **True** |
| `arp_ep0` | ARP Request Replay | 13,644 | 2185.068 | 2235.516 | 50.448 | 2185.136 | **0.0682** | 4 | Engine 2 (Invariant PCA) | Yes | **True** |
| `probe_request_ep0`| Probe Request Flood | 212 | 2244.331 | 2249.366 | 5.035 | 2244.898 | **0.5663** | 13 | Engine 2 (Invariant PCA) | Yes | **True** |
| `chop_chop_ep0` | KoreK Chop-Chop | 2,871 | 2256.402 | 2316.290 | 59.887 | 2261.715 | **5.3125** | 18 | Engine 2 (Invariant PCA) | Yes | **True** |
| `rts_ep0` | RTS Flooding | 199 | 2321.432 | 2325.972 | 4.540 | 2324.531 | **3.0998** | 8 | Engine 2 (Invariant PCA) | Yes | **True** |
| `deauth_ep0` | Deauthentication | 931 | 2331.020 | 2335.675 | 4.655 | 2331.020 | **0.0000** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `deauth_ep1` | Deauthentication | 1,625 | 2341.205 | 2350.937 | 9.732 | 2341.205 | **0.0000** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `amok_ep0` | Amok Broadcast Deauth | 477 | 2356.120 | 2365.886 | 9.766 | 2356.125 | **0.0049** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `beacon_ep0` | Beacon Flooding | 599 | 2371.050 | 2379.018 | 7.968 | 2371.304 | **0.2543** | 2 | Engine 2 (Invariant PCA) | Yes | **True** |
| `evil_twin_ep0` | Evil Twin (Rogue AP) | 611 | 2384.210 | 2443.992 | 59.782 | 2384.587 | **0.3772** | 2 | Engine 1 (Isolation Forest) | Yes | **True** |
| `deauth_ep2` | Deauthentication | 545 | 2449.120 | 2451.634 | 2.514 | 2449.120 | **0.0000** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `deauth_ep3` | Deauthentication | 676 | 2457.210 | 2459.995 | 2.785 | 2457.210 | **0.0000** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `cafe_latte_ep0` | Cafe Latte WEP | 379 | 2465.110 | 2504.758 | 39.648 | 2465.111 | **0.0010** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `probe_request_ep1`| Probe Request Flood | 157 | 2510.120 | 2513.404 | 3.284 | 2510.146 | **0.0259** | 1 | Engine 1 (Isolation Forest) | Yes | **True** |
| `cts_ep0` | CTS Flooding | 1,759 | 2519.230 | 2520.685 | 1.455 | 2519.310 | **0.0800** | 2 | Engine 2 (Invariant PCA) | Yes | **True** |
| `deauth_ep4` | Deauthentication | 668 | 2526.110 | 2528.900 | 2.790 | 2526.110 | **0.0000** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `hirte_ep0` | Hirte WEP Injection | 19,089 | 2534.100 | 2594.304 | 60.204 | 2534.100 | **0.0000** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `power_saving_ep0` | Power Saving Attack | 165 | 2600.120 | 2605.159 | 5.039 | 2600.121 | **0.0008** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |
| `disas_ep0` | Disassociation Flood | 84 | 2610.110 | 2612.116 | 2.006 | 2610.130 | **0.0203** | 0 | Engine 1 (Isolation Forest) | Yes | **True** |

---

## 3. Quantitative Statistical Summary

```
Metric Identifier                     Empirical Value       Statistical Interpretation
-------------------------------------------------------------------------------------------------
Total Episodes Evaluated (N)                       20       Sample population of physical injections
Episodes Successfully Detected                     20       100.0% empirical incident recall
Episodes Missed                                     0       0.0% false negative episode rate
Exact 95% Clopper-Pearson CI        [83.16%, 100.00%]       Governed by small sample size (N=20)
Median Detection Delay             0.0231 s (23.1 ms)       Instantaneous alert generation
Mean Detection Delay              0.5108 s (510.8 ms)       Skewed by stealth Chop-Chop (5.3s)
Interquartile Range (IQR)           [0.0000, 0.2392] s      75% of attacks detected under 240 ms
P95 Detection Delay               3.2104 s (3210.4 ms)      Upper bound under low-rate stealth
-------------------------------------------------------------------------------------------------
```

```mermaid
xychart-beta
    title "Detection Delay Across Attack Types (Seconds)"
    x-axis ["Deauth", "Amok", "Disas", "ARP", "CTS", "Frag", "Probe", "EvilTwin", "RTS", "ChopChop"]
    y-axis "Delay (Seconds)" 0.0 --> 6.0
    bar [0.000, 0.005, 0.020, 0.068, 0.080, 0.209, 0.296, 0.377, 3.100, 5.313]
```

---

## 4. Architectural Analysis: Why Both Engines are Essential

The audit proves that the 100% episode detection rate is only possible because of the **Dual-Engine Specialist Architecture**:

1. **Attacks Detected by Engine 1 (Isolation Forest Specialist):**
   - Deauthentication (5 episodes) — frame subtype one-hot spikes.
   - Disassociation (1 episode) — management subtype anomaly.
   - Fragmentation (2 episodes) — payload length distribution & inter-arrival time deltas.
   - Evil Twin (1 episode) — sequence delta jumps.
   - Cafe Latte & Power Saving (2 episodes) — timing and control flags.
   - *If Engine 1 were removed:* Fragmentation, Deauth, and Disas detection would collapse.
2. **Attacks Detected by Engine 2 (Invariant PCA Specialist):**
   - ARP Request Replay (1 episode) — zero sequence jumps ($\Delta=0$) with high data rate.
   - Beacon Flooding (1 episode) — broadcast frame rate vs reconstruction subspace.
   - CTS Flooding (1 episode) — control frame duration field anomaly.
   - Chop-Chop & RTS Flooding (2 episodes) — structural ratio reconstruction error.
   - *If Engine 2 were removed:* ARP Replay (13,644 packets) would be **completely missed (0.0% recall)**.

---

## 5. Phase 4 Forensic Conclusion

1. The claim of **20/20 Event-Level Detection** is **EMBEDDED AND VERIFIED IN FACT** on the AWID2 `reduced_test` corpus.
2. The claim that this represents conclusive proof of universal 100% detection is **REFUTED AND RE-CLASSIFIED AS PRELIMINARY**:
   - The exact 95% Clopper-Pearson confidence interval is **[83.16%, 100.00%]**.
   - The 20 episodes are **intra-session physical bursts** within a single network capture session, not 20 independent capture networks.
   - Operational documentation must clearly state: *"The candidate detector detected 20 out of 20 attack episodes in the evaluation corpus with a median delay of 23.1 ms; broader multi-network validation is required during the controlled staging pilot."*
