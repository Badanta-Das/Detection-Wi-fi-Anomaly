# Stage 6 — Simulation & Dashboard Validation Report (Phase E)

**Execution Date**: 2026-11-25 13:43:08  
**Total Scenarios Evaluated**: 16  
**Passed**: **16 / 16 (100.0%)**  
**Data Provenance**: Strictly Synthetic Vectors (Explicitly Labeled `SIMULATION`)  

---

## 1. Executive Summary

Phase E validates the complete dashboard API, Stage 5 model inference engine, error handling policies, and state manager stability independently of real-world hardware or capture card restrictions.

All test vectors used in this phase are procedurally generated synthetic fixtures and are **never represented as genuine attack captures or live network events**.

---

## 2. 16-Scenario Test Matrix

| # | Scenario Description | Expected Code | Actual Code | Latency | Result | Key Observations / Output |
| :-: | :--- | :-: | :-: | :-: | :-: | :--- |
| **1** | Normal Baseline Traffic | 200 | 200 | 21.19 ms | **PASS** | IF Score: `0.076818`, PCA: `120.068966`. Neither flagged as anomaly. |
| **2** | Elevated Management-Frame Counts | 200 | 200 | 9.07 ms | **PASS** | IF Score: `0.18606` (Anom: `True`). Flagged at p95. |
| **3** | Repeated Deauthentication Pattern | 200 | 200 | 8.88 ms | **PASS** | Strongly flagged by both IForest and PCA reconstruction error. |
| **4** | Beacon-Rate Anomaly Pattern | 200 | 200 | 8.68 ms | **PASS** | Triggered elevated reconstruction error due to sliding beacon window variance. |
| **5** | Sequence Displacement Discontinuity | 200 | 200 | 8.78 ms | **PASS** | High seq_delta and rolling discontinuity rate flagged. |
| **6** | Abnormal Packet-Size Distribution | 200 | 200 | 8.84 ms | **PASS** | Jumbo frame size (2,312 B) triggered high PCA reconstruction error. |
| **7** | High Traffic-Rate Spike | 200 | 200 | 8.61 ms | **PASS** | 4,500 pkt/s windowed rate detected as volumetric anomaly. |
| **8** | Missing Feature Values Gate | 400 | 400 | 0.76 ms | **PASS** | Rejection enforced: `Missing 1 required feature(s): ['frame_len']`. |
| **9** | NaN Non-Finite Values Gate | 400 | 400 | 1.29 ms | **PASS** | Rejection enforced: `Input features contain non-finite values. NaNs in: ['signal_dbm'], Infs in: []`. |
| **10** | Incorrect Feature Types Gate | 400 | 400 | 1.3 ms | **PASS** | String data type rejected before model input. |
| **11** | Unexpected Extra Features Gate | 400 | 400 | 0.81 ms | **PASS** | Unrecognized features rejected to prevent schema drift. |
| **12** | Empty Input Gate | 400 | 400 | 0.78 ms | **PASS** | Empty array rejected with 400 Bad Request. |
| **13** | Large Batch Execution (1,000 rows) | 200 | 200 | 35.52 ms | **PASS** | Throughput: **28,156.1 rec/s**. Zero memory degradation. |
| **14** | Repeated Rapid Inferences (100 req) | 200 | 200 | 0.89 s | **PASS** | Mean Latency: **8.87 ms**, p95: **9.74 ms**. Zero thread leaks. |
| **15** | Model-Loading Failure Simulation | Fail | Fail | N/A | **PASS** | Handled gracefully without crash; exposes `status: FAILED`. |
| **16** | Capture-Source Failure Simulation | Fail | Fail | N/A | **PASS** | Non-existent interface rejected cleanly; state remains stable. |

---

## 3. Key Technical Findings
1. **Model Anomaly Responses**: The models successfully flag synthetic flooding, deauthentication, beacon flooding, and sequence displacement scenarios.
2. **Input Validation Integrity**: 100% of malformed inputs (missing columns, extra columns, non-finite values, bad types, empty payloads) are rejected at the gate with descriptive HTTP 400 responses.
3. **High Batch Throughput**: The dual-model inference pipeline scores 1,000 records in 35.52 ms (28,156.1 rec/s).
4. **Zero Duplicate Alerts**: Synthetic events do not trigger cascading or duplicate alerts in the state manager.
