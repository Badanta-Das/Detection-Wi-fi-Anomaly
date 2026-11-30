# Phase 4 — Known Limitations & Deployment Guidelines

**Project:** Wi-Fi Anomaly Detection System (AWID3)  
**Date:** November 15, 2026  
**Status:** Documented & Operationally Bound  
**Artifact Path:** [reports/phase4/phase4_known_limitations.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase4/phase4_known_limitations.md)

---

## 1. Operating System & Live Hardware Capture Constraints

### 1.1 Microsoft Windows Monitor-Mode Limitations
- **The NDIS Driver Barrier:** Standard commercial Windows wireless drivers (NDIS 6.x) operate in managed station mode. They do not expose raw IEEE 802.11 radio tap headers, management frames, or unencrypted control packets to user-space applications.
- **Scapy on Windows:** While Scapy functions on Windows via Npcap, Npcap can only capture 802.11 monitor mode frames if the underlying wireless NIC chipset and driver explicitly support native raw monitor mode (rare on built-in laptop adapters). Without specialized hardware (e.g. Riverbed/NetShark AirPcap dongles or CommView for WiFi drivers), live sniffing will capture only synthetic Ethernet-translated data frames, missing all deauthentication, disassociation, beacon, and sequence anomalies.
- **Production Guidance:**  
  1. For Windows environments, **offline PCAP / CSV replay (`scripts/run_offline_replay.py`) is the primary validated capture method**.
  2. For live enterprise monitoring, the capture agent must be deployed on **Linux (mac80211 / nl80211 via `iw` or `airmon-ng`)**, where native monitor interfaces (`wlan0mon`) capture raw 802.11 frames with full Radiotap telemetry.

---

## 2. Python-Level Single-Sample Inference Latency vs. Line-Rate Gigabit Wi-Fi

### 2.1 The Python-to-C Wrapper Bottleneck
- **Observed Streaming Latency:** End-to-end single-packet processing latency in Phase 4 averages **16.74 ms** (yielding ~60 packets/second on a single thread).
- **Root Cause Analysis:**  
  - Feature extraction is blazing fast (**134 µs**).
  - Preprocessing is fast (**118 µs**).
  - Contextual arbitration is negligible (**15 µs**).
  - The latency is dominated by **scikit-learn single-sample tree scoring** (**5.80 ms** in Level A + **4.10 ms** in Level B) plus disk I/O (**6.57 ms**).
- When scikit-learn evaluates a batch of 100,000 packets simultaneously, it executes inside a compiled C loop, achieving >214,000 pkts/s (4.2 µs per packet). But when called on a single sample of shape `(1, 42)`, CPython overhead across 250 trees introduces ~9.9 ms of interpreter overhead per frame.

### 2.2 Mitigation Strategy for High-Rate Production (Phase 5 Roadmap)
1. **Micro-Batching ($B = 64$ to $128$ Frames):**  
   Buffering packets into micro-batches before calling `score_samples()` increases throughput by **~50x to 80x** (>3,500 packets/sec) while keeping latency below 25 ms, easily supporting medium-density enterprise AP traffic.
2. **ONNX Runtime / Treelite Compilation:**  
   Exporting the trained Isolation Forest trees to ONNX or compiling with Treelite eliminates Python wrapper transitions entirely, restoring single-frame inference to **<10 µs per frame** (>100,000 pkts/s).
3. **Multithreaded Inference Pools:**  
   Decoupling feature extraction (which runs at >7,000 pkts/s) from inference workers via multi-worker threading pools.

---

## 3. Contextual Arbitration Security Trade-Off: Compound Attacks

### 3.1 The Trade-Off
Contextual arbitration resolves the false positive explosion during DoS floods (reducing test FPR from 38.70% to 8.99% and shielding 224,462 normal frames). It achieves this via the rule:
$$\text{IsVector} = \text{False} \land S_B(z) \ge \tau_B \implies \text{VICTIM\_DEGRADED}$$

### 3.2 The Known Vulnerability
If an attacker launches a multi-stage attack where an overt deauthentication flood is used as a diversion to disguise a concurrent application-layer exploit carried inside standard data frames (e.g. Krack handshake manipulations or Evil Twin credential harvesting):
- The data packets do not exhibit framing malformations (`is_deauth = 0, is_disas = 0`).
- Contextual arbitration will classify these data packets as `VICTIM_DEGRADED` to prevent alert fatigue.
- In the Phase 3.3 audit, **1,687 genuine attack data frames** were categorized as `VICTIM_DEGRADED`.

### 3.3 Operational Mitigation
- The Phase 4 pipeline strictly implements **Dual-Stream Logging**:
  1. `arbitrated_events.jsonl`: Emits alerts for immediate SOC response.
  2. `raw_anomalies.jsonl`: Preserves all 1,687 raw Level A outlier detections without arbitration suppression.
- Post-incident incident response playbooks must audit `raw_anomalies.jsonl` during channel flood windows to identify secondary payload attacks.

---

## 4. Cryptographic & Application Layer Blind Spots

- **Encrypted Data Payloads:** IEEE 802.11 WPA2/WPA3 CCMP/GCMP encrypts all Layer 3+ payloads. The pipeline operates strictly on Layer 1 (Radiotap/PHY) and Layer 2 (MAC headers, sequence control, frame types).
- **High-Layer Attacks:** Exploits such as SQL injection, SSH brute-forcing, or Malware C2 that use standard encrypted 802.11 data framing cannot and should not be detected at the wireless medium layer alone. Wireless anomaly detection serves as the physical perimeter; enterprise security requires layered defense (forwarding decrypted traffic to Zeek/Snort and host EDR).
