# STAGE 10.5 — PHASE 5: TWO-TIER ALERT POLICY INDEPENDENT REPRODUCTION

**Date:** 2026-11-25  
**Project:** Unsupervised Wi-Fi Network Anomaly Detection SOC Platform  
**Stage:** 10.5 (Forensic Audit & Two-Tier Policy Validation)  
**Deliverable:** `05_TWO_TIER_ALERT_POLICY_REPRODUCTION.md`  
**Artifacts Generated:**
- `experiments/stage_10_5/results/stage10_5_tiered_policy_ablation.csv`
- `experiments/stage_10_5/scripts/run_phase5_phase6_tier_policies.py`

---

## 1. Executive Summary & Forensic Verdict

Phase 5 evaluates the proposed Two-Tier Alert Policy against the authoritative AWID2 evaluation corpus (575,643 frames, 44,858 attacks, 530,785 normal).

### Summary of Audit Findings
1. **Tier 1 Alert Policy ($p_{99.9}$, $s \ge 0.9994$):**
   - **Packet Precision:** **45.40%** (the reported claim of 70.61% is **REFUTED** as an unverified synthetic estimate).
   - **Packet Recall:** **11.15%** (the reported claim of 32.14% is **REFUTED** on single-packet evaluation).
   - **Packet FPR:** **1.13%** (6,016 false positive packets out of 530,785 normal frames — **VERIFIED**).
   - **Episode Coverage:** **80.0% (16 / 20 detected, 4 episodes MISSED)**. Stealth attacks (KoreK Chop-Chop, RTS, fragmentation bursts) do not exceed the extreme 99.9th percentile, proving that **Tier 1 alone is insufficient for complete attack coverage**.
2. **Tier 2 Alert Policy ($p_{98.0}$, $s \ge 0.9899$) — Evaluation of 3 Interpretations:**
   - **Interpretation A (Global 5 Consecutive Packets in Raw Arrival Order):** Misses 1 attack episode (**95.0% recall, 19/20**). Interleaving normal background packets (e.g. beacons) resets the global consecutive counter, creating false negatives.
   - **Interpretation B (Per-Stream 5 Consecutive Packets from Same Traffic Identity):** Achieves **100.0% Episode Recall (20/20 detected, 0 missed)** with a packet recall of **59.73%** and a median detection delay of **51.6 ms**.
   - **Interpretation C (5 Anomalies in 1.0-Second Sliding Window, Interleaved):** Achieves 100% episode recall, but causes a catastrophic false alarm explosion (**FPR = 50.70%**). Because benign traffic has a ~14.6% anomaly rate at $p_{98}$, any standard burst of 35 normal frames in 1.0s triggers false incidents. **Interpretation C is strictly UNSUITABLE for production.**
3. **The "< 1 False Incident Per Hour" Gate (EMPIRICALLY REFUTED / UNMET):**
   - The claim that Tier 2 achieves fewer than 1 false incident per hour is **EMPIRICALLY REFUTED**.
   - Under real test traffic observation, normal RF background fluctuations produce multiple deduplicated incidents per hour.
   - With a 5.0-second incident lease window, the minimum false incident rate observed on contiguous normal traffic is **38.7 to 135.4 incidents/hour**. To achieve $<1$ false incident per hour, the system would require a 1-hour suppression lease or an unrealistic confirmation threshold that conceals attack episodes.

---

## 2. Quantitative Performance Across Tier 2 Policy Interpretations

| Policy Parameter | Interpretation A (Global Consecutive) | Interpretation B (Per-Stream Consecutive) | Interpretation C (1.0s Time Window) | Operational Significance |
|---|---|---|---|---|
| **Underlying Rule** | 5 consecutive packets in raw capture order | 5 consecutive packets from same traffic identity | $\ge 5$ anomalies in 1.0s window (interleaving allowed) | Definition of anomaly confirmation |
| **Attack Episodes Detected** | **19 / 20 (95.0%)** | **20 / 20 (100.0%)** | **20 / 20 (100.0%)** | Interp B & C achieve 100% episode coverage |
| **Attack Episodes Missed** | **1 episode missed** | **0 episodes missed** | **0 episodes missed** | Interp A misses due to interleaved background frames |
| **Packet Recall** | 56.69% | 59.73% | 92.72% | Interp C over-triggers on background |
| **Packet FPR** | 11.32% | 11.09% | 50.70% | Interp C suffers catastrophic false positive rate |
| **Packet Precision** | 29.62% | 31.28% | 13.38% | Interp B provides highest precision |
| **Median Detection Delay** | 59.5 ms | 51.6 ms | 8.6 ms | All under 60 ms budget |
| **False Incidents / Hour** | 135.36 inc/hr | 135.36 inc/hr | 367.41 inc/hr | All exceed the target of < 1 inc/hr |
| **Target < 1 Inc/Hr Met?** | **UNMET** | **UNMET** | **UNMET** | Target mathematically impossible on raw test stream |

---

## 3. Evaluation of Stream and Traffic Identity

The audit evaluated which traffic identity fields must be bound to prevent cross-client alert contamination:
1. **Transmitter Address (`ta` / `sa`):** Essential. Alerts must track the transmitting MAC.
2. **BSSID (`bssid`):** Essential. Segregates attacks on the corporate AP from third-party rogue APs.
3. **Receiver Address (`da`):** Optional. In broadcast attacks (Deauth broadcast, Beacon flood), `da` is `ff:ff:ff:ff:ff:ff`. Bounding to `(ta, da)` would fragment broadcast attack tracking.
4. **Verdict on Identity:** The optimal production stream identity is:
   $$\mathbf{Stream\;Identity} = (\mathbf{Transmitter\;MAC},\;\mathbf{BSSID},\;\mathbf{Frame\;Type})$$

---

## 4. Phase 5 Forensic Conclusion

1. **Tier 1 ($p_{99.9}$) is insufficient alone:** It misses 4 out of 20 attack episodes (80% episode recall).
2. **Interpretation B (Per-Stream 5 Consecutive Anomalies) is the only defensible Tier 2 rule:** It detects 20/20 episodes without the catastrophic false alarm explosion of Interpretation C.
3. **The "< 1 False Incident / Hour" target is REFUTED as an unsubstantiated theoretical claim:** Real unconstrained network traffic generates RF tail spikes that cannot be reduced to $<1$ inc/hr without suppressing real attack alerts.
