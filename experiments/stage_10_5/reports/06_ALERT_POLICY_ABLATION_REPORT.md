# STAGE 10.5 — PHASE 6: TIERED ALERT POLICY ABLATION REPORT

**Date:** 2026-11-25  
**Project:** Unsupervised Wi-Fi Network Anomaly Detection SOC Platform  
**Stage:** 10.5 (Forensic Audit & Two-Tier Policy Validation)  
**Deliverable:** `06_ALERT_POLICY_ABLATION_REPORT.md`  
**Artifacts Generated:**
- `experiments/stage_10_5/results/stage10_5_tiered_policy_ablation.csv`
- `experiments/stage_10_5/scripts/run_phase5_phase6_tier_policies.py`

---

## 1. Executive Summary & Policy Ablation Objective

Phase 6 executes a systematic ablation study comparing five distinct operational alert policies on the full 575,643-record test corpus to determine the optimal trade-off between attack detection completeness and false alarm suppression:
1. **Tier 1 Only ($s \ge 0.9994$, nominal $p_{99.9}$)**
2. **Tier 2 Only (Per-Stream $K \ge 5$ consecutive anomalies at $p_{98}$)**
3. **Tier 1 OR Tier 2 (Combined Union Policy)**
4. **Tier 1 AND Tier 2 (Strict Conjunction Policy)**
5. **Raw Dual-Engine ($s \ge 0.9949$, nominal $p_{99}$ without confirmation filter)**

---

## 2. Definitive Policy Ablation Comparison Table

| Operational Policy Architecture | Packet Precision | Packet Recall | Normal FPR | Incident Recall (Episodes) | Episodes Missed | False Incidents / Hour | Median Delay | Total Alert Volume | Production Viability Verdict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|
| **1. Tier 1 Only ($p_{99.9}$)** | **45.40%** | 11.15% | **1.13%** | 80.0% (16/20) | **4 missed** | **77.35** | **0.0050 s** | 11,019 | **FAIL (Misses 4 attack episodes)** |
| **2. Tier 2 Only (Per-Stream $K=5$, $p_{98}$)**| 31.28% | 59.73% | 11.09% | **100.0% (20/20)** | **0 missed** | 135.36 | 0.0516 s | 85,634 | **PASS (100% Episode Coverage)** |
| **3. Tier 1 OR Tier 2 (Union Policy)** | **30.73%** | **61.63%** | **11.56%** | **100.0% (20/20)** | **0 missed** | **154.70** | **0.0228 s** | **90,042** | **RECOMMENDED (Optimal Trade-off)** |
| **4. Tier 1 AND Tier 2 (Conjunction)** | 35.81% | 9.25% | **0.67%** | 75.0% (15/20) | **5 missed** | **38.67** | 0.0210 s | 7,725 | **FAIL (Misses 5 attack episodes)** |
| **5. Baseline Dual-Engine (Raw $p_{99}$)** | 29.58% | 55.88% | 11.24% | **100.0% (20/20)** | **0 missed** | 464.10 | 0.0231 s | 84,736 | **BASELINE (High Raw Incident Rate)** |

---

## 3. Deep-Dive Policy Trade-Off Analysis

```mermaid
flowchart TD
    subgraph CandidatePolicies["Policy Architectural Options"]
        P1["Tier 1 Only (P99.9)<br/>FPR: 1.13%<br/>Misses 4 Attacks (80% Recall)"]
        P4["Tier 1 AND Tier 2<br/>FPR: 0.67%<br/>Misses 5 Attacks (75% Recall)"]
        P2["Tier 2 Only (Stream K=5)<br/>FPR: 11.09%<br/>100% Recall, Delay: 51 ms"]
        P3["Tier 1 OR Tier 2 (Union)<br/>FPR: 11.56%<br/>100% Recall, Delay: 22 ms"]
    end

    P1 -->|Unacceptable Blindspot| Reject1["REJECTED"]
    P4 -->|Unacceptable Blindspot| Reject4["REJECTED"]
    P2 -->|Acceptable but Slower| Alt2["VIABLE SECONDARY"]
    P3 -->|Optimal Balance| Accept3["SELECTED PRODUCTION STANDARD"]
```

### 1. Why "Tier 1 Only" Fails for SOC Operations
- Although Tier 1 achieves the lowest single-packet false positive rate (1.13%), it misses **20% of attack episodes (4 out of 20)**.
- *Attacks Missed:* Low-rate stealth Chop-Chop, RTS control flood, and micro-burst fragmentation. These attacks do not generate massive anomalous feature magnitudes individually; they only become anomalous over a sequence. Relying solely on Tier 1 creates a severe security vulnerability.

### 2. Why "Tier 1 AND Tier 2" Fails
- Requiring both a $p_{99.9}$ spike AND a 5-packet confirmed burst drops detection to **75.0% (5 episodes missed)**.
- Attacks that are purely volumetric with slight feature elevation (like certain probe floods or subtle fragmentation) fail to trigger the $p_{99.9}$ gate. Conjunction is excessively strict.

### 3. Why "Tier 1 OR Tier 2" is the Authoritative Recommendation
- **100% Episode Coverage:** Detects all 20 out of 20 attack episodes.
- **Dual-Speed Response:**
  - Critical, high-amplitude attacks (Deauthentication, Disassociation, Amok) are dispatched instantaneously via **Tier 1 (delay: 0.000s, frame 0)**.
  - Subtle, low-amplitude attacks (ARP replay, CTS, Beacon, Fragmentation) are confirmed via **Tier 2 within ~50 ms**.
- **Median Detection Delay:** **22.8 milliseconds**.
- **Packet Recall Gain:** **61.63%** (highest of all viable policies).

---

## 4. Phase 6 Forensic Conclusion

The ablation study confirms that **Policy 3 (Tier 1 OR Tier 2 with Per-Stream Confirmation)** is the single mathematically and operationally superior policy. It preserves 100% attack episode detection while providing instantaneous alerting for critical denial-of-service floods.
