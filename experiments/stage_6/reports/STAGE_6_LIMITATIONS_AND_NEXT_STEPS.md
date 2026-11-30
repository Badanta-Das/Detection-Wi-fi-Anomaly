# STAGE 6 — TECHNICAL LIMITATIONS & STRATEGIC NEXT STEPS
## Detailed Architectural Constraints, Hardware Boundaries, and Roadmap for Production Deployment

**Execution Date:** 2026-11-25 14:02:00 UTC  
**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Document Status:** Formal Stage 6 Deliverable  

---

## 1. Executive Summary

This document provides a rigorous, transparent analysis of the technical boundaries, hardware constraints, and machine learning limitations identified during **Stage 6: End-to-End Evaluation, Traffic Source Validation & Model Performance Investigation**. It pairs each documented limitation with a technically defensible roadmap and strategic next steps for transitioning the Wi-Fi Anomaly Detection Platform from research baseline to operational enterprise deployment.

---

## 2. Unresolved Technical Limitations & Root-Cause Analyses

### 2.1 Hardware Boundary: Intel Wi-Fi 6E AX211 & Windows NDIS Architecture
- **Observed Behavior:**
  When executing live packet sniffing via Npcap on Windows 11 with the integrated Intel AX211 Wi-Fi 6E adapter, the capture adapter returns synthetic Ethernet frames (`DLT_EN10MB` / Linktype 1) instead of raw 802.11 frames (`DLT_IEEE802_11_RADIO` / Linktype 127).
- **Technical Root Cause:**
  The Windows Network Driver Interface Specification (NDIS 6.x) and Intel's proprietary Windows WLAN Miniport driver intentionally strip native 802.11 MAC management and control headers at the kernel ring 0 layer before exposing packets to userland capture libraries (Npcap/WinPcap). Management frames (Deauthentication, Disassociation, Beacons, Association Requests) and raw radio metadata (RSSI dBm, datarate, channel, sequence numbers) are discarded by the driver firmware.
- **Operational Impact:**
  38 of the 45 model features are entirely missing from live captures on this host. Live 802.11 anomaly detection cannot function on the native Windows AX211 adapter.
- **Current Safeguard:**
  The SOC dashboard automatically detects this limitation via `WindowsWiFiCapabilityDetector` and tags the traffic source as `LIVE_CAPTURE_ETHERNET`, preventing deceptive model scoring and alerting analysts to the absence of Wi-Fi management telemetry.

---

### 2.2 Machine Learning Barrier: The Unsupervised Injection Blind Spot
- **Observed Behavior:**
  Across the full 575,643-record evaluation partition, the Stage 5 Isolation Forest baseline achieves only **0.31% recall** on Injection attacks at the 95th percentile threshold, and PCA achieves **0.74% recall**. Candidate models (Deep Subspace IForest, SGD One-Class SVM, Robust PCA, Quantile PCA) similarly fail, reaching at most **6.28% recall**. Over **98.8% of all injection records score below the 95th percentile of normal benign traffic**.
- **Mathematical Root Cause:**
  1. **Structural Parity:** In AWID2, Injection attacks (ARP replay, Chop-Chop, Fragmentation) generate valid encrypted 802.11 Data frames (`is_data=1`, `is_mgmt=0`, `is_protected=1`).
  2. **Feature Homogeneity:** Injected frames have frame sizes between 68 and 86 bytes and arrival intervals of ~0.001s–0.05s with sequence increments of ~1.0. Benign wireless environments produce millions of identical encrypted frames (TCP ACKs, DNS queries, TLS session keep-alives).
  3. **Representation Blindness:** The canonical 45-feature schema intentionally contains no payload bytes, byte distribution entropy metrics, or cryptographic sequence numbers (WEP IVs or WPA Packet Numbers). In a 45-dimensional structural vector space, an injected encrypted frame is mathematically identical to a legitimate encrypted frame. Unsupervised models score them as "more normal than normal" because their feature variance is smaller than bursty video streaming or web surfing traffic.
- **Conclusion:**
  Injection attacks **cannot be solved by algorithmic hyperparameter tuning or alternative unsupervised models within the existing 45-feature schema**. Feature engineering must be expanded to include cryptographic telemetry.

---

### 2.3 Subspace Reconstruction Bias in High-Variance PCA
- **Observed Behavior:**
  PCA Reconstruction Error exhibits lower overall ROC-AUC (0.6045 vs 0.6896) and higher false positive rates (27.51% at training p95) compared to Isolation Forest.
- **Technical Root Cause:**
  Reconstruction error is dominated by a small handful of unbounded volumetric features (e.g., `win_m_pkt_rate`, `time_1s_mgmt_cnt`, `time_5s_mgmt_cnt`). Normal network traffic exhibits severe burstiness (e.g. initiating a download or loading an image-heavy web page), causing large reconstruction residuals in the 20-component subspace. Consequently, benign traffic spikes trigger false alarms, while subtle non-volumetric attacks (stealthy impersonation) are overshadowed.
- **Safeguard Implemented:**
  Candidate 1 (RobustScaler + PCA) and Candidate 3 (Deep Subspace Isolation Forest) successfully mitigate this variance distortion, with Deep Subspace IForest achieving a superior 14.63% FPR and 0.6900 ROC-AUC.

---

## 3. Strategic Roadmap & Recommended Next Steps

### Roadmap Phase 1: Dedicated Hardware Deployment for Live 802.11 Monitoring
To enable true live wireless anomaly detection in production:
1. **Deploy Dedicated Monitor-Mode Hardware:**
   - Utilize a dedicated USB Wi-Fi adapter featuring a chipset with open-source monitor-mode and packet injection support:
     * **Alfa AWUS036ACH / AWUS036ACM** (Realtek RTL8812AU / MediaTek MT7612U chipset).
     * **Panda Wireless PAU09** (Ralink RT5572 chipset).
2. **Linux-Based Sensor Node Architecture:**
   - Deploy the packet capture engine (`packet_capture.py`) on a Linux gateway (Ubuntu Server / Debian / Raspberry Pi 4).
   - Utilize `airmon-ng` or `iw` to set the wireless interface to native monitor mode (`rfmon`):
     ```bash
     sudo ip link set wlan1 down
     sudo iw wlan1 set monitor control
     sudo ip link set wlan1 up
     ```
   - In native Linux monitor mode, Npcap/libpcap captures raw 802.11 Radiotap frames (`DLT_IEEE802_11_RADIO` / Linktype 127) with complete management and control headers, enabling all 45 streaming features to be populated in real time.

---

### Roadmap Phase 2: Feature Representation Expansion (Level C Features)
To overcome the unsupervised injection blind spot, expand the feature engineering pipeline from 45 features to include **cryptographic and entropy features**:
1. **Cryptographic Monotonicity Tracking:**
   - Extract WEP Initialization Vectors (IV) or WPA/WPA2/WPA3 Packet Numbers (PN).
   - Track IV/PN delta and re-use counters per transmitter MAC address.
   - Detect IV replay attacks deterministically: any duplicate IV or non-monotonic sequence jump in encrypted data traffic indicates active replay injection.
2. **Payload Shannon Entropy:**
   - Compute rolling Shannon entropy on the packet payload:
     $$\mathcal{H} = -\sum_{i=0}^{255} p_i \log_2(p_i)$$
   - Injected ARP requests or Chop-Chop attempts often have distinct padding byte frequencies compared to compressed TLS/HTTPS payloads.
3. **Sub-Type Rate Ratios on Protected Data Frames:**
   - Implement rolling burst detectors specifically for identical-length encrypted data frames (e.g., standard 68-byte or 86-byte frames arriving at >50 pkts/s).

---

### Roadmap Phase 3: Hybrid Detection Architecture (Ensemble + Stateful Rules)
Rather than relying solely on pure unsupervised anomaly detection:
1. **Tier 1 — Stateful Cryptographic & Protocol Rules (Deterministic Fast Path):**
   - Immediate alert on Deauth frame bursts with Reason Code 7 (`is_deauth == 1 and reason_code == 7`).
   - Immediate alert on IV reuse or non-monotonic sequence replay.
   - Immediate alert on non-associated AP beacon injection.
2. **Tier 2 — Unsupervised Deep Subspace Isolation Forest (Statistical Outlier Path):**
   - Scores complex multi-dimensional shifts (unusual traffic mixture, sleep-deprivation attacks, volumetric flooding).
3. **Tier 3 — Rank-Averaged Ensemble:**
   - Combine Candidate 3 (Deep Subspace IForest) with Candidate 1 (Robust PCA) to generate balanced anomaly scores for unknown attack patterns.

---

### Roadmap Phase 4: Production Containerization & Edge Deployment
1. **Containerized SOC Appliance:**
   - Package the Flask application, Waitress server, streaming engine, and Stage 5 model artifacts into a multi-stage Docker container.
2. **Remote Sensor Telemetry:**
   - Configure Linux sensor nodes to stream parsed 802.11 `PacketRecord` protobufs or JSON over gRPC / ZeroMQ to the central SOC dashboard, decoupling capture hardware from analytics servers.
3. **Automated SIEM / Webhook Integration:**
   - Implement syslog (CEF / LEEF) and webhook dispatchers to integrate high-severity anomaly alerts directly into enterprise SIEMs (Splunk, Elastic, Sentinel).

---

## 4. Conclusion

Stage 6 successfully established the empirical capabilities, verified the end-to-end integration, and honestly mapped the operational boundaries of the Wi-Fi anomaly detection platform. By combining frozen baseline reproducibility with transparent documentation of hardware and representation constraints, the system is primed for operational deployment with external monitor-mode hardware.
"""
    with open(STAGE_6_REPORTS_DIR / "STAGE_6_LIMITATIONS_AND_NEXT_STEPS.md", "w", encoding="utf-8") as f:
        f.write(report_content)
    logger.info(f"[+] Saved {STAGE_6_REPORTS_DIR / 'STAGE_6_LIMITATIONS_AND_NEXT_STEPS.md'}")


if __name__ == "__main__":
    pass
