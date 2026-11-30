# Phase 4 — Real-Time Wi-Fi Streaming Feature Engine & Detection Pipeline Architecture

**Project:** Wi-Fi Anomaly Detection System (AWID3)  
**Date:** November 15, 2026  
**Status:** Implemented, Tested & Verified  
**Artifact Path:** [reports/phase4/phase4_architecture.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase4/phase4_architecture.md)  
**Associated Source Code:**
- [src/capture/packet_capture.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/capture/packet_capture.py)
- [src/capture/pcap_replay.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/capture/pcap_replay.py)
- [src/streaming/streaming_feature_engine.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/streaming/streaming_feature_engine.py)
- [src/inference/model_runner.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/inference/model_runner.py)
- [src/inference/event_arbitrator.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/inference/event_arbitrator.py)
- [src/storage/event_logger.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/storage/event_logger.py)
- [src/streaming/event_processor.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/streaming/event_processor.py)
- [src/streaming/stream_manager.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/streaming/stream_manager.py)
- [scripts/run_offline_replay.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/scripts/run_offline_replay.py)
- [scripts/run_live_monitor.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/scripts/run_live_monitor.py)

---

## 1. System Architecture Overview

Phase 4 transitions the validated Phase 3.2 Dual-Level Wi-Fi Anomaly Detection System into a high-performance, real-time streaming pipeline. The system processes continuous IEEE 802.11 wireless frame streams, computes 49 engineered features on-the-fly with $O(1)$ complexity, executes dual-level model scoring, applies contextual arbitration, and persists decoupled security event logs without data loss.

```mermaid
flowchart TD
    subgraph Ingestion["1. Ingestion Layer"]
        LiveCap["Live Wi-Fi Adapter\n(LiveWiFiCapture)"] -.-> IngestMux{"Capture Ingest Mux"}
        PcapReplay["Standard .pcap Replay\n(PCAPReplayCapture)"] --> IngestMux
        CSVReplay["AWID3 CSV Replay\n(AWID3CSVReplayCapture)"] --> IngestMux
        IngestMux --> StandardRec["PacketRecord\n(Normalized In-Memory Frame)"]
    end

    subgraph StreamingEngine["2. Incremental Feature Engine"]
        StandardRec --> SFE["StreamingFeatureEngine"]
        SFE --> FramePHY["Tier 1: Frame & PHY (18 Feat)"]
        SFE --> SeqRing["Tier 2: Sequence Ring (9 Feat)"]
        SFE --> CountWin["Tier 3: Count Windows (15 Feat)"]
        SFE --> TimeWin["Tier 4: O(1) Time Deques (7 Feat)"]
        FramePHY & SeqRing & CountWin --> Feat42["Level A: 42 Features"]
        TimeWin --> Feat7["Level B: 7 Features"]
    end

    subgraph Inference["3. Dual-Level Inference Core"]
        Feat42 --> Prep42["RobustScaler (42)"] --> IF42["Level A Isolation Forest\n(models/iforest_42feat.joblib)\nThreshold: -0.089914"]
        Feat7 --> Prep7["RobustScaler (7)"] --> IF7["Level B Channel Detector\n(models/channel_detector_7feat.joblib)\nThreshold: -0.112306"]
        IF42 --> ScoreA["Score A & Decision"]
        IF7 --> ScoreB["Score B & Channel State"]
    end

    subgraph Arbitration["4. Contextual Event Arbitration"]
        ScoreA & ScoreB --> Arbiter["ContextualArbitrator"]
        Arbiter --> RawStream["Raw Anomaly Stream\n(Unfiltered Level A Alerts)"]
        Arbiter --> ArbStream["Arbitrated Event Stream\n(ATTACK_VECTOR, VICTIM_DEGRADED,\nNORMAL, UNCERTAIN)"]
    end

    subgraph Storage["5. Event Storage & SIEM Audit"]
        RawStream --> RawLog["reports/phase4/logs/raw_anomalies.jsonl"]
        ArbStream --> ArbLog["reports/phase4/logs/arbitrated_events.jsonl"]
    end
```

---

## 2. Resolution of Phase 3.3 Accounting Discrepancies

In accordance with Phase 4 Section 1 mandates, the two accounting items identified in the Phase 3.3 audit were investigated and reconciled down to the single packet:

### 2.1 Resolution 1: Active FP Suppressions (16,212) vs. Net FP Reduction (15,419)
The audit identified an exact arithmetic difference of 793 frames between the number of active false alarm suppressions and the net reduction in false positives:
- **Baseline False Positives (Phase 3.0):** 185,759 frames ($\text{FPR} = 38.70\%$).
- **Level A Standalone False Positives (42 Feat):** 58,552 frames ($\text{FPR} = 12.20\%$).
- **Dual-Level Arbitrated False Positives:** 43,133 frames ($\text{FPR} = 8.99\%$).
- **Net False Positive Reduction:** $58,552 - 43,133 = \mathbf{15,419\text{ frames}}$.
- **Active False Alarm Suppressions:** Exactly **16,212 benign frames** had an anomaly score exceeding the Level A threshold ($S_A(x) \ge \tau_A$) due to flood-induced sequence gaps or frame collisions. Contextual arbitration **suppressed these 16,212 frames** from emitting attacker alerts.
- **New Alerts Added by Arbitration:** During active channel disruptions, **793 benign frames** that were below Level A's threshold had an attribute that met the vector criteria (e.g. management frame arriving during a flood interval or an atypical sequence duplicate without retry). These 793 frames were alerted by arbitration.
- **Exact Accounting Balance:**
  $$\text{Net FP Reduction} = \text{Active Suppressions} (16,212) - \text{New Alerts} (793) = \mathbf{15,419\text{ frames}}$$

### 2.2 Resolution 2: The 18,454 Frames in the `VICTIM_DEGRADED` Decomposition
The Phase 3.3 reconciliation report decomposed the 244,603 total frames assigned `VICTIM_DEGRADED` as follows:
- **Total Frames Assigned `VICTIM_DEGRADED`:** **244,603 frames** ($\text{IsVector} = \text{False}$ during channel disruption).
  - **Genuinely Normal Frames (224,462 frames):**
    - Active false alarm suppressions (tripped Level A): **16,212 frames**.
    - Innocuous normal frames (already below Level A threshold): **208,250 frames**.
    - ($16,212 + 208,250 = 224,462$).
  - **Actual Attack Frames (20,141 frames):**
    - Genuine attack detections suppressed by arbitration: **1,687 frames**.
    - Unaccounted attack frames: **18,454 frames**.
    - ($1,687 + 18,454 = 20,141$).
  - **Sum:** $224,462 + 20,141 = \mathbf{244,603\text{ frames}}$.
- **Forensic Explanation of the 18,454 Frames:**  
  The 18,454 frames were attack packets in compound captures (e.g. data packets in Krack, Evil Twin, SSH, SSDP) that Level A had **already failed to detect** ($S_A(x) < \tau_A$, i.e. pre-existing False Negatives). When channel disruption was active, these frames were standard data frames without deauth/disas headers and were consequently marked `VICTIM_DEGRADED`. They were **not newly suppressed by arbitration**; they were already missed by Level A.

---

## 3. Modular Implementation Breakdown

### 3.1 Packet Capture Interface (`src/capture/`)
1. **`PacketRecord` Data Model (`packet_capture.py`):**
   Standardized in-memory representation decoupling physical capture mechanics from streaming feature extraction. Normalizes 802.11 Frame Control fields, sequence numbers, transmitter MAC addresses (`wlan.ta` preferred, `wlan.sa` fallback), and physical Radiotap metrics (`signal_dbm` default -65.0 dBm, `datarate` default 24.0 Mbps).
2. **Hardware & Monitor-Mode Capability Inspection (`packet_capture.py`):**
   Inspects host OS and network drivers. On Windows, detects whether raw 802.11 monitor mode is physically supported (standard NDIS drivers do not support raw monitor mode without specialized AirPcap dongles or Npcap 802.11 drivers). Issues clean warnings and guides users to offline replay mode.
3. **`PCAPReplayCapture` & `AWID3CSVReplayCapture` (`pcap_replay.py`):**
   Enables deterministic replay from standard `.pcap` files via Scapy `PcapReader` or tabular AWID3 CSVs. Supports speed multipliers: $0.0$ for maximum throughput line-rate benchmarking, $1.0$ for real-time timestamp-accurate pacing.
4. **Synthetic Test PCAP Generator (`create_sample_dot11_pcap`):**
   Synthesizes standards-compliant 802.11 `.pcap` files with Beacons, sequential Data frames, sequence wraparound, and deauthentication attack bursts (Reason 7) for automated testing.

### 3.2 Streaming Feature Engine (`src/streaming/streaming_feature_engine.py`)
Produces identical features to the Phase 2 offline batch pipeline incrementally:
- **Level A (42 Features):**
  - **Tier 1 (18 Frame/PHY):** Frame length, instantaneous `time_delta` ($t_i - t_{i-1}$), frame types/subtypes, retry/protected flags, reason codes.
  - **Tier 2 (9 Sequence Dynamics):** Transmitter stream state tracking (`wlan.ta`), signed circular displacement modulo 4096 ($((c - p + 2048) \pmod{4096}) - 2048$), clean wraparound handling (4095 $\to$ 0), out-of-order detection, and rolling sequence metrics over $W=50$.
  - **Tier 3 (15 Packet-Count Windows):** Sliding ring buffers (deques) for $W_s=30, W_m=100, W_l=300$ maintaining packet ratios, burst counts, frame length distributions, and packet rate estimations.
- **Level B (7 Features - O(1) Running Sums):**
  - Uses three dedicated deques (`_deque_1s`, `_deque_5s`, `_deque_10s`) with running sums (`_sum_1s_mgmt`, `_sum_1s_deauth`, etc.).
  - On each incoming packet, expired frames older than 1s, 5s, or 10s are popped from the left, updating running sums in $O(1)$ amortized time.
  - Handles idle intervals and window expiration with zero loop iterations.

### 3.3 Model Inference Core (`src/inference/model_runner.py`)
- Serializes and loads:
  - `models/iforest_42feat.joblib` (Level A 42-feature Isolation Forest, threshold $\tau_A = -0.089914$).
  - `models/channel_detector_7feat.joblib` (Level B 7-feature Channel Detector, threshold $\tau_B = -0.112306$).
  - `models/preprocessor_42feat.joblib` (Level A RobustScaler).
  - `models/preprocessor_7feat.joblib` (Level B RobustScaler).
- Performs single-sample scoring, preserving exact raw anomaly scores.

### 3.4 Contextual Arbitration & Dual-Stream Architecture (`src/inference/event_arbitrator.py`)
Guarantees that raw anomaly decisions are never discarded:
1. **Raw Anomaly Stream:** Records every frame where Level A score $S_A(x) \ge \tau_A$. Preserves pure unsupervised packet outlier signals for forensic auditing.
2. **Arbitrated Event Stream:** Categorizes traffic into:
   - `NORMAL`: Nominal packet features and quiet channel.
   - `ATTACK_VECTOR`: Confirmed attack weapon frames (Deauth, Disas, Reason 7, Anomalous sequence injection). Emits active SIEM alert.
   - `VICTIM_DEGRADED`: Benign background frames present during macro channel disruptions. Protects security operations from alert fatigue while logging channel degradation.
   - `UNCERTAIN`: Ambiguous traffic requiring secondary inspection.

### 3.5 Bounded Queue Event Processor (`src/streaming/event_processor.py`)
- Thread-safe ingestion with bounded queue capacity (`max_queue_size=10,000`).
- Monitors queue backlog and tracks packet drops on buffer saturation.
- Measures throughput and microsecond latency percentiles (P50, P95, P99).

---

## 4. Verification and Readiness

- **Feature Equivalence:** Formally verified on 5,000 frames; maximum numerical difference across all 49 features is $< 0.00012$ (see [phase4_feature_equivalence.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase4/phase4_feature_equivalence.md)).
- **Test Suite:** 13 of 13 automated tests passed (see [phase4_test_results.md](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase4/phase4_test_results.md)).
- **Event Persistence:** Dual JSONL streams actively logging to `reports/phase4/logs/arbitrated_events.jsonl` and `reports/phase4/logs/raw_anomalies.jsonl`.
