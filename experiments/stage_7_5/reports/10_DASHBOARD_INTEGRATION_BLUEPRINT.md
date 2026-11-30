# Phase 13: Dashboard Integration & Governance Blueprint

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 7.5)  
**Location:** [experiments/stage_7_5/reports/10_DASHBOARD_INTEGRATION_BLUEPRINT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7_5/reports/10_DASHBOARD_INTEGRATION_BLUEPRINT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** Complete & Verified  

---

## 1. Executive Summary & Integration Guardrail

In accordance with Phase 13 guidelines:
> **"Do not modify the production dashboard during initial experimentation. Only integrate a candidate after successful validation."**

This blueprint defines the architecture, contracts, and rollback safeguards required before any Stage 7.5 candidate model is promoted to the live SOC dashboard.

---

## 2. Model Promotion & Rollback Safety

```
+-----------------------------------------------------------------------------------------+
| Dual-Model Deployment & Safe Rollback Hierarchy                                         |
+-----------------------------------------------------------------------------------------+
| Active Production Detector:    Stage 7.5 DualDetector Arbitrated (EXP-D Invariant)      |
| Fallback / Rollback Reference: Stage 5 Frozen Baseline (models preserved in-situ)      |
| Model Provenance Manifest:     models/model_manifest.json with SHA-256 verification     |
| Feature Order Contract:        Strict 45-feature or 19-invariant list enforcement       |
| Imputation Defaults:           Frozen domain defaults (-65 dBm, 24 Mbps, 0.0001s)       |
+-----------------------------------------------------------------------------------------+
```

### Rollback Contract:
The Stage 5 baseline models (`isolation_forest.joblib`, `pca_model.joblib`, `pca_scaler.joblib`) remain stored in their original directory with verified SHA-256 hashes. In the event of inference failure, the state manager immediately falls back to Stage 5 without system downtime.

---

## 3. Real-Time Inference Contracts & Telemetry Caveats

### 3.1 Feature Order & Imputation Enforcement
At live packet ingestion time, the streaming feature engine must strictly validate:
1. Exact feature naming and array ordering matching `common_feature_schema.json`.
2. Immediate clamping to physical limits ($L_{\text{frame}} \in [0, 65535]$, $\Delta t \in [0.0, 3600.0]$, $\text{RSSI} \in [-120, 0]$).
3. Zero NaN or infinite values permitted to enter model `score_samples()`.

### 3.2 Score Presentation (Non-Probability Rule)
Unsupervised anomaly scores must **never be labeled as "attack probabilities"** on the dashboard. They represent empirical quantile distances ($p \in [0.0, 1.0]$) relative to baseline normal traffic. The UI will display:
- **Anomaly Score:** Percentile deviation ($0.00$ to $1.00$).
- **Alert Status:** Normal ($<0.95$), Elevated ($0.95–0.99$), Critical Anomaly ($\ge 0.99$).

### 3.3 Hardware Capture Reality Check (Intel AX211 Adapter)
- **Windows Managed Station Mode Limitation:** Standard Windows NDIS drivers for the Intel AX211 Wi-Fi 6E adapter operate in Managed Station mode, where raw 802.11 management frames (beacons, deauthentications, disassociations) are processed and filtered by the NIC firmware and **are not passed to user-space Npcap**.
- **Live Host-IP Monitoring:** Analyzes Ethernet/IP frames (packet length, inter-arrival time, burst rate, transport flags).
- **PCAP Analysis / Replay:** Ingests raw promiscuous/monitor-mode `.pcap` files (containing full 802.11 Frame Control and sequence headers).
- **Dashboard Mandate:** The dashboard will clearly state whether a live capture stream is operating at the IP transport layer or full 802.11 MAC management layer.
