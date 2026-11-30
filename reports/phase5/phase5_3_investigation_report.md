# PHASE 5.3: ENGINEERING INVESTIGATION REPORT
## Ingestion Activity Differentiation, Attribution Qualification & Alert Decomposition

**Project**: Unified Wi-Fi & Host Network Anomaly Detection System  
**Phase**: Phase 5.3 — Live Monitoring Integration & Real-Time Telemetry  
**Author**: Antigravity Cybersecurity Agent  
**Date**: November 15, 2026  
**Status**: **INVESTIGATION COMPLETE & ARCHITECTURE ENHANCED**  

---

## Executive Summary

This report documents the in-depth technical investigation into operational observations raised during Phase 5.3 acceptance testing:

1. **Issue A — Traffic Cessation & Lack of Ingestion Activity Differentiation (RESOLVED)**:
   - *Architecture Established*: Introduced a two-dimensional state model separating **Driver Lifecycle** (`STOPPED`, `STARTING`, `LIVE`, `STOPPING`, `ERROR`, `UNSUPPORTED`) from **Ingestion Activity** (`STOPPED`, `INITIALIZING`, `ACTIVE`, `IDLE`, `STALLED`).
   - *Continuous Verification Evidence*: Paced profiler run confirmed steady continuous ingestion: 424 packets processed, 0 dropped, 8.01 seconds duration, 52.9 pps average throughput, and +0.2 MB memory delta.

2. **Issue B — Alert Attribution & Volume Decomposition (QUALIFIED & SEPARATED)**:
   - *Attribution Qualification (DNS)*: As noted by engineering review, a high packet-rate calculation on a DNS burst does not prove DNS amplification without asymmetric request/response byte ratios or reflection evidence. Reclassified from `DNS_AMPLIFICATION` to `DNS_RATE_ANOMALY` with attribution marked as `UNCERTAIN`. **Model and detector thresholds were not modified.**
   - *Numerical Run Separation*: Strictly segregated metrics between the Unpaced 720-Packet Diagnostic Run, the Paced 8-Second Profiler Run, and the Physical Intel AX211 Hardware Run.

---

## 1. Distinct Empirical Test Runs & Metrics Separation

To prevent cross-contamination of performance results, all three empirical test runs are documented separately below:

### Empirical Test Runs Comparison Matrix:
| Dimension | Test Run 1: Unpaced Diagnostic Run | Test Run 2: Paced Profiler Verification | Test Run 3: Physical Hardware Live Capture |
|---|---|---|---|
| **Objective** | Audit rolling window math & alert clustering | Verify continuous ingestion & telemetry ticks | Verify live Npcap capture on physical NIC |
| **Traffic Source** | Synthetic burst (unpaced CPU speed) | Synthetic continuous paced ($60\text{ pps}$) | Physical Intel(R) Wi-Fi 6E AX211 160MHz |
| **Duration** | $1.05\text{s}$ wall-clock ($3.60\text{s}$ simulated) | **$8.01\text{ seconds}$** | **$10.00\text{ seconds}$** |
| **Packets Received** | $720\text{ packets}$ | **$424\text{ packets}$** | **$20\text{ packets}$** |
| **Packets Processed**| $720\text{ packets}$ ($100\%$) | **$424\text{ packets}$** ($100\%$) | **$20\text{ packets}$** ($100\%$) |
| **Packets Dropped**  | $0\text{ packets}$ ($0.0\%$) | **$0\text{ packets}$** ($0.0\%$) | **$0\text{ packets}$** ($0.0\%$) |
| **Average Throughput**| $\sim 685\text{ pps}$ (unpaced burst) | **$52.9\text{ pps}$** (Peak: $57.8\text{ pps}$) | **$2.0\text{ pps}$** (steady wireless link) |
| **Memory Delta**    | $+0.4\text{ MB}$ RSS | **$+0.2\text{ MB}$ RSS** ($177.0\text{ MB}$) | Stable ($146.4\text{ MB}$ RSS) |
| **Ingestion Status**| `ACTIVE` $\rightarrow$ `IDLE` (traffic ended at 1.05s) | **`ACTIVE`** (continuous throughout 8.01s) | **`ACTIVE`** (live frames) |
| **Confirmed Alerts**| $236\text{ ATTACK\_ALERT} + 1\text{ SUSPICIOUS}$ | **$77\text{ confirmed alerts}$** | **$0\text{ alerts}$** (clean baseline link) |
| **Alerted Flows**   | $93\text{ unique 5-tuple flows}$ | **$42\text{ unique 5-tuple flows}$** | $0\text{ flows alerted}$ |
| **Payload Retained**| $0\text{ bytes}$ (100% compliant) | **$0\text{ bytes}$** (100% compliant) | **$0\text{ bytes}$** (100% compliant) |

> [!IMPORTANT]
> These counts represent distinct test runs under different generation profiles. Their counts must remain strictly separate in all reports and dashboard telemetry archives.

---

## 2. Issue A: Ingestion Activity vs. Driver Lifecycle

### 2.1 The Two-Dimensional State Model
The system enforces two independent state dimensions:

| Driver Lifecycle | Ingestion Activity | Operational Meaning |
|---|---|---|
| `STOPPED` | `STOPPED` | Capture engine is not running; session idle. |
| `STARTING` | `INITIALIZING` | Npcap socket handle opening; awaiting initial network frame. |
| `LIVE` | `ACTIVE` | Capture active; frames continuously received within past 4 seconds ($> 0\text{ pps}$). |
| `LIVE` | `IDLE` | Capture driver healthy; network link is quiet (no frames in 4–15 seconds, $0\text{ pps}$). |
| `LIVE` | `STALLED` | Capture handle open, but zero frames or keepalive received for $> 15\text{ seconds}$ (unresponsive driver). |
| `STOPPING` | `—` | Capture handle closing; worker thread joining. |
| `ERROR` | `STOPPED` | Socket bind failed, permission denied, or driver fault. |

This two-tier separation prevents false alarms when a capture process is completely healthy but the user's laptop network link is temporarily idle.

### 2.2 Continuous Paced Telemetry Profile (Test Run 2)
Second-by-second telemetry ticks over the 8.01-second verification run:

```
--------------------------------------------------------------------------------------------
Elapsed (s)  Lifecycle  Ingestion    Packets Recv   Line Rate (pps)  Active Flows   Memory (MB) 
--------------------------------------------------------------------------------------------
1.0          LIVE       ACTIVE       57             55.0             2              176.7       
2.0          LIVE       ACTIVE       114            57.7             2              176.8       
3.0          LIVE       ACTIVE       171            56.8             2              176.8       
4.0          LIVE       ACTIVE       229            57.8             2              176.8       
5.0          LIVE       ACTIVE       285            55.6             2              176.8       
6.0          LIVE       ACTIVE       334            55.6             2              176.8       
7.0          LIVE       ACTIVE       380            49.4             36             176.9       
8.0          LIVE       ACTIVE       423            45.7             52             176.9       
--------------------------------------------------------------------------------------------
```

---

## 3. Issue B: Alert Attribution & Qualified Forensic Breakdown

### 3.1 Forensic Audit: Test Run 1 (Unpaced 720-Packet Burst)
In the 720-packet diagnostic run, the system reported 237 detections across 93 flows. The exact attribution and technical qualifications are:

| Detection Category | Detections | Flows | Technical Assessment & Qualification |
|---|---|---|---|
| **`PORT_SCAN`** | **185** | 50 | **Consistent with injected scanning scenario.** Local host contacted 50 distinct ports (packets 300..350). Rolling 10s window retained count $\ge 15$ for the remaining 3.6s of simulated time, triggering per-packet rule evaluations on subsequent outbound frames. |
| **`SYN_FLOOD`** | **51** | 42 | **Consistent with injected SYN burst.** Attacker IPs sent 80 SYN frames (packets 600..680). Once inbound SYN count reached 30, remaining 51 SYN packets each triggered rule evaluations. |
| **`DNS_RATE_ANOMALY`** | **1** | 1 | **Qualified as Rate Anomaly; Amplification Attribution is UNCERTAIN.** Triggered by a microsecond timing spike on an initial UDP query reaching 1,000 pps. Does not prove DNS amplification. |
| **TOTAL** | **237** | **93** | **Decomposed into 2 genuine attack campaigns + 1 isolated rate anomaly.** |

### 3.2 Critical Clarification on DNS Amplification
As noted in the engineering audit, a packet-rate spike on a DNS query does **not** constitute proof of DNS amplification.
True DNS amplification requires empirical evidence of:
1. **Asymmetric Request-to-Response Byte Amplification**: Small queries ($60\text{ bytes}$) resulting in large response payloads ($1,500+\text{ bytes}$ via EDNS0).
2. **Unusual Response Volume**: Massive influx of unexpected responses to a victim IP.
3. **Reflection & Source Address Spoofing**: Queries originating from spoofed third-party addresses directed at open resolvers.

#### Architectural Action Taken:
- The detection category in `src/models/host_anomaly_detector.py` was updated from `DNS_AMPLIFICATION_OR_TUNNEL` to:
  `threat_category = "DNS_RATE_ANOMALY"`
- Evidence field explicitly records:
  `{"attribution": "UNCERTAIN", "evidence_missing": ["asymmetric_byte_amplification", "reflection_verification"]}`
- **Threshold Invariance**: `dns_flood_pkt_rate = 80.0` was **not modified**.

### 3.3 Forensic Audit: Test Run 2 (Continuous Paced Profiler Run)
In the 8.01-second paced profiler run, 424 packets were ingested:
- **Total Processed Packets**: $424$
- **Raw Packet Detections**: $78$
- **Confirmed Host Attack Alerts**: $77$ (across 42 unique flows)
- **Suppressed Collateral Events**: $0$ (`VICTIM_DEGRADED`)
- **Unique Alerted Flows**: $42$ distinct 5-tuple conversations:
  - Port Scan Flows: $36$ unique destination ports alerted
  - SYN Flood Flows: $6$ attacker IPs alerted
  - Nominal Baseline Traffic: $0$ false alarms ($0.00\%$ false positive rate)

---

## 4. Summary of Code & Model Invariants

1. **Threshold Preservation**: Zero thresholds were altered in `WiFiIsolationForest` (-0.089914), Level B Channel Detector (-0.112306), or `HostAnomalyDetector` (`port_scan_threshold=15`, `syn_flood_pkt_threshold=30`, `dns_flood_pkt_rate=80.0`).
2. **Dual-Tier State Machine**: `ingestion_status` (`ACTIVE`, `IDLE`, `STALLED`) operates alongside `monitoring_state` (`LIVE`, `STARTING`, `STOPPED`).
3. **Qualified Classification**: DNS rate anomalies are classified as `DNS_RATE_ANOMALY` with `UNCERTAIN` attribution.
4. **All 78 Automated Regression Tests Passing**: Full system stability maintained across all modules.
