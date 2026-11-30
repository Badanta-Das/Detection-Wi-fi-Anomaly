# Phase 4.2: Dual-Monitoring Capture Architecture Specification

**Project**: AWID3 Unsupervised Wi-Fi Anomaly Detection  
**Component**: End-to-End Dual-Capture Coordination, Flow Decoupling & Unified Event Engine  
**Date**: November 15, 2026  
**Status**: ARCHITECTURE VALIDATED & IMPLEMENTED  

---

## 1. System Architecture Overview

The system implements a **Dual-Monitoring Cybersecurity Architecture** for Windows 11, combining:
1. **Pipeline A (Nearby Wireless 802.11 Monitoring)**: Captures raw over-the-air 802.11 management, control, and data frames from surrounding access points and clients. Evaluates wireless security using the existing AWID3-trained dual-level unsupervised models (42-feature Level A Isolation Forest + 7-feature Level B Channel Detector).
2. **Pipeline B (Laptop Host IP Traffic Monitoring)**: Captures managed IP packets originated from or received by the laptop. Evaluates host network behavior (port scans, SYN floods, C2 beaconing, exfiltration bursts) using a dedicated, rule-based and statistical flow anomaly detector.

Both pipelines emit standardized events through the **Unified Event Interface**, providing a single coherent stream for the Phase 5 Cybersecurity Dashboard while strictly isolating feature vectors, models, and scores.

---

## 2. End-to-End Data Flow Architecture

```mermaid
flowchart TD
    subgraph Capture_Sources["Capture Sources"]
        WIFI_SRC["Raw 802.11 Capture<br/>(External USB Adapter / PCAP Replay)"]
        HOST_SRC["Managed Host IP Capture<br/>(Intel AX211 via Npcap / Simulated)"]
    end

    subgraph Pipeline_A["Pipeline A: Nearby Wireless Monitoring (AWID3)"]
        WIFI_PARSE["scapy Dot11 Parser<br/>(PacketRecord)"]
        STREAM_FEAT["Streaming Feature Engine<br/>(42 Level A + 7 Level B Features)"]
        MODEL_A["Level A: 42-Feat Isolation Forest<br/>(Threshold: -0.089914)"]
        MODEL_B["Level B: 7-Feat Channel Detector<br/>(Threshold: -0.112306)"]
        ARBITRATOR["Contextual Arbitrator<br/>(Flood/Vector Suppression)"]
    end

    subgraph Pipeline_B["Pipeline B: Laptop Host Traffic Monitoring"]
        HOST_PARSE["Host IP Parser<br/>(HostPacketRecord - No Payload)"]
        FLOW_ENGINE["Host Flow Engine<br/>(19 Flow & Burst Features)"]
        HOST_DETECTOR["Host Anomaly Detector<br/>(Port Scan, SYN Flood, C2, Exfil)"]
    end

    subgraph Coordinator_Storage["Coordinator & Storage Layer"]
        COORDINATOR["Dual-Capture Coordinator<br/>(Mode & Hardware Safety Controller)"]
        UNIFIED_FORMAT["Unified Event Formatter<br/>(Source Tagging & Severity Mapping)"]
        UNIFIED_LOG["reports/phase4/logs/unified_events.jsonl<br/>(Unified Event Log)"]
        DASH_API["Dashboard Integration API<br/>(Hardware & Telemetry Status Feeds)"]
    end

    WIFI_SRC --> WIFI_PARSE
    WIFI_PARSE --> STREAM_FEAT
    STREAM_FEAT --> MODEL_A
    STREAM_FEAT --> MODEL_B
    MODEL_A --> ARBITRATOR
    MODEL_B --> ARBITRATOR
    ARBITRATOR --> COORDINATOR

    HOST_SRC --> HOST_PARSE
    HOST_PARSE --> FLOW_ENGINE
    FLOW_ENGINE --> HOST_DETECTOR
    HOST_DETECTOR --> COORDINATOR

    COORDINATOR --> UNIFIED_FORMAT
    UNIFIED_FORMAT --> UNIFIED_LOG
    COORDINATOR --> DASH_API
```

---

## 3. Operational Capture Modes & Hardware Conflict Safeguards

A fundamental constraint of wireless network interface cards (NICs) is that a **single physical radio cannot simultaneously maintain a standard associated Wi-Fi connection and operate in raw 802.11 monitor mode**. 

The `DualCaptureCoordinator` ([dual_capture_coordinator.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/capture/dual_capture_coordinator.py)) enforces four operational modes:

| Mode Identifier | Pipeline A (Nearby 802.11) | Pipeline B (Host IP) | Prerequisites / Constraints |
|:---|:---:|:---:|:---|
| **`HOST_ONLY`** *(Default)* | IDLE | **ACTIVE** | Operates on built-in adapter (`Intel AX211`) in managed mode. Laptop maintains normal internet connectivity. |
| **`WIRELESS_MONITOR_ONLY`** | **ACTIVE** | IDLE | Requires external USB adapter OR explicit user consent (`user_confirmed_disconnect=True`) if forced on single adapter. |
| **`DUAL_SIMULTANEOUS`** | **ACTIVE** | **ACTIVE** | Strictly requires **$\ge 2$ physical network adapters** (e.g. built-in adapter for internet + external Alfa USB adapter for RF sniffing). |
| **`OFFLINE_REPLAY`** | **ACTIVE** | **ACTIVE** | Replays real AWID3 frames and host IP traces safely in memory without hardware interference. |

### Safety Safeguards Enforced by Coordinator
1. **Accidental Disconnect Protection**: If a user attempts to switch a single physical adapter to `WIRELESS_MONITOR_ONLY`, the coordinator rejects the command unless `user_confirmed_disconnect=True` is explicitly passed.
2. **Dual-Capture Guard**: If a user attempts `DUAL_SIMULTANEOUS` with only 1 physical adapter present, the coordinator aborts with an unambiguous error:
   ```
   "Single physical wireless adapter ('Intel(R) Wi-Fi 6E AX211 160MHz') cannot simultaneously 
   maintain managed Wi-Fi IP connection and operate in raw 802.11 monitor mode."
   ```

---

## 4. Unified Security Event Interface

The system emits all security events via `UnifiedSecurityEvent` ([unified_event.py](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/storage/unified_event.py)), ensuring SIEM and dashboard consumers receive a standardized schema regardless of origin:

### Schema Specification

```json
{
  "event_id": "f81d4fae-7dec-11d0-a765-00a0c91e6bf6",
  "timestamp": 1608306180.123456,
  "capture_source": "WIFI_80211",
  "detector_name": "AWID3_DUAL_DETECTOR",
  "anomaly_score": -0.045210,
  "decision": "ATTACK_ALERT",
  "severity": "CRITICAL",
  "confidence": 0.95,
  "forensic_reason": "Attack vector confirmed during FLOOD_OR_JAMMING: Deauth subtype, Reason Code 7.",
  "evidence": {
    "level_a_score": -0.045210,
    "level_a_threshold": -0.089914,
    "level_b_score": 0.142000,
    "channel_state": "FLOOD_OR_JAMMING",
    "fc_type": 0,
    "fc_subtype": 12,
    "transmitter": "00:14:bf:b1:7c:54"
  },
  "capture_metadata": {
    "interface": "Wi-Fi 2",
    "channel": 6
  }
}
```

### Source Separation Rules
- `capture_source` must strictly be one of `WIFI_80211`, `HOST_IP`, or `PCAP_REPLAY`.
- Features from Pipeline A (e.g. sequence deltas, radiotap dBm) are never injected into Pipeline B.
- Scores from the AWID3 Isolation Forest are never evaluated on IP flows.

---

## 5. Dashboard Integration Status Feed API

The `DualCaptureCoordinator.get_dashboard_status()` API provides real-time telemetry to feed the Phase 5 dashboard:

1. `adapter_name`: Exact name and driver of active hardware (`Intel(R) Wi-Fi 6E AX211 160MHz`).
2. `current_operating_mode`: Current active mode (`HOST_ONLY`, `WIRELESS_MONITOR_ONLY`, etc.).
3. `capture_availability`: Boolean flags and explanatory text for both pipelines.
4. `monitor_mode_compatibility`: Current status code, Npcap version, and permission state.
5. `host_traffic_capture_status`: `ACTIVE` or `STANDBY`.
6. `incoming_packet_rate_pps`: Real-time ingestion rate.
7. `processed_packet_rate_pps`: Real-time processing speed.
8. `dropped_packet_count`: Packets discarded due to queue saturation.
9. `capture_errors_count`: Parser or driver exceptions encountered.
10. `queue_utilization_pct`: Current occupancy of the bounded event queue.
