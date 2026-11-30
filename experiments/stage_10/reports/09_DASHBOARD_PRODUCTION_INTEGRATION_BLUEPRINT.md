# STAGE 10 — PRODUCTION READINESS AND RELIABILITY AUDIT
## Phase 9: Dashboard Production Integration Blueprint

**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Audit Directory:** `experiments/stage_10/`  
**Target Integration Path:** `src/dashboard/state_manager.py` (Staging Blueprint — Read-Only Isolation Preserved)  
**Status:** COMPLETE & ARCHITECTURALLY SPECIFIED  

---

### 1. Executive Summary & Design Scope

Stage 9 and Stage 10 audits established that deploying the candidate Dual-Engine architecture into the production SOC dashboard requires three non-negotiable architectural components:
1. **Asynchronous Micro-Batching Buffer:** Decoupling frame ingestion from inference to ensure $>20,000\text{ pkts/s}$ throughput without queue backlog.
2. **Stateful Incident Deduplication Engine:** Consolidating raw per-packet alerts into discrete operational incident cards via sliding-window renewal leases.
3. **Capture-Mode Segregation Gate:** Transparently routing frames based on underlying hardware capture capabilities (Native IEEE 802.11 PCAP vs Windows Npcap Ethernet II Live Host-IP).

This blueprint provides the complete, isolated technical specification for the upcoming staging release. **No production files (`src/dashboard/`) are modified during Stage 10.**

---

### 2. End-to-End Streaming Architecture

```mermaid
flowchart TD
    subgraph Ingestion ["1. Capture & Dissection"]
        A1["Native 802.11 PCAP Stream"] --> B1["Scapy Frame Dissector"]
        A2["Windows Npcap Host-IP"] --> B2["NDIS Ethernet Dissector"]
        B1 --> C["Unified PacketRecord"]
        B2 --> C
    end

    subgraph FeaturePipeline ["2. Stateful Feature Extraction"]
        C --> D["StreamingFeatureEngine"]
        D -->|42 Level A + 7 Level B| E["Common 45-Feature Vector"]
    end

    subgraph BatchEngine ["3. Micro-Batch Ingestion Buffer"]
        E --> F["Thread-Safe Queue"]
        F --> G{"Batch Condition Met?<br>N >= 100 OR dt >= 20ms"}
        G -->|Yes| H["Dispatch Micro-Batch (N <= 100)"]
    end

    subgraph InferenceDual ["4. Dual-Engine Inference & Arbitration"]
        H --> I1["RobustScaler Transform"]
        I1 --> J1["Engine 1: Isolation Forest (45f)"]
        H --> J2["Engine 2: Invariant PCA (23f)"]
        J1 --> K1["Empirical CDF Mapping (p1)"]
        J2 --> K2["Empirical CDF Mapping (p2)"]
        K1 --> L["Max Percentile Arbitrator<br>s_prod = max(p1, p2)"]
        K2 --> L
    end

    subgraph TieredAlert ["5. Tiered Alert & Incident Deduplication"]
        L --> M{"Tiered Alert Policy Trigger?<br>Tier 1: s_prod >= p99.9 OR<br>Tier 2: p2 >= p98 (sustained K=5)"}
        M -->|Yes| N["Incident Deduplication Engine<br>(Stream Key + 5s Renewal Lease)"]
        M -->|No| O["Record Normal Telemetry"]
        N --> P["Incident State Manager"]
        P --> Q["SQLite Database / WebSocket Broadcast"]
        Q --> R["SOC Analyst Web Dashboard"]
    end
```

---

### 3. Capture-Mode Segregation Specification

To maintain scientific integrity and prevent false operator expectations:

| Capture Mode | Ingestion Provider | Exposed Protocol Layers | Available Features | Active Model Engines | Operational Threat Detection Scope |
|:---|:---|:---|:---|:---|:---|
| **PCAP Replay Mode** | Scapy / libpcap native reader | Native IEEE 802.11 PHY + MAC + Management + Radiotap | Full 45 harmonized features + 23 Category A invariant features | **Dual-Engine Full Capacity** (Engine 1 + Engine 2) | All 14 attack classes: Deauth, Disas, Beacon floods, ARP replay, Fragmentation, Rogue AP. |
| **Live Host-IP Monitoring** | Windows Npcap / Intel AX211 Wi-Fi | Ethernet II (NDIS driver strips raw 802.11 management headers) | Transport Layer 3/4 flow features (`time_delta`, packet rates, byte length) | **Engine 1 Flow Mode** (Volumetric / Jitter Specialist) | Volumetric floods, burst scanning, port scans, data exfiltration. **Management-frame attacks are filtered by OS driver.** |
| **AWID2 / AWID3 Replay** | Parquet / CSV Replay Provider | Pre-extracted benchmark features | 45 common features | **Dual-Engine Full Capacity** | Comprehensive validation and forensic playback. |

---

### 4. Incident Deduplication Engine Data Contract

#### 4.1 Incident Record Schema
```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "SOCIncidentRecord",
  "type": "object",
  "properties": {
    "incident_id": {"type": "string", "format": "uuid"},
    "stream_key": {"type": "string", "description": "Transmitter MAC (ta) or BSSID"},
    "status": {"type": "string", "enum": ["OPEN", "RENEWED", "CLOSED"]},
    "severity": {"type": "string", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"]},
    "tier_trigger": {"type": "string", "enum": ["TIER_1_IMMEDIATE", "TIER_2_SUSTAINED"]},
    "primary_attack_hypothesis": {"type": "string"},
    "start_timestamp": {"type": "number"},
    "last_timestamp": {"type": "number"},
    "duration_seconds": {"type": "number"},
    "packet_count": {"type": "integer"},
    "max_anomaly_score": {"type": "number"},
    "triggering_engine": {"type": "string", "enum": ["ENGINE_1_IF", "ENGINE_2_PCA", "BOTH"]},
    "top_contributing_features": {
      "type": "array",
      "items": {"type": "string"}
    }
  },
  "required": ["incident_id", "stream_key", "status", "start_timestamp", "last_timestamp", "packet_count", "max_anomaly_score"]
}
```

#### 4.2 Deduplication State Machine Rules
1. **Key Generation:** If transmitter MAC is available, `stream_key = record.transmitter`. Otherwise, fallback to `session_id`.
2. **Renewal:** If an alert occurs for an active incident where $(t_{\text{curr}} - t_{\text{last}}) \le 5.0\text{ seconds}$, update:
   - `last_timestamp = t_curr`
   - `duration_seconds = t_curr - start_timestamp`
   - `packet_count += 1`
   - `max_anomaly_score = max(max_anomaly_score, s_curr)`
   - Suppress redundant UI pop-ups; update live counter badge.
3. **Closure:** When background garbage collection detects $(t_{\text{wall}} - t_{\text{last}}) > 5.0\text{ seconds}$, mark `status = 'CLOSED'` and archive to database.

---

### 5. Defensive Handling & Exception Policies

1. **Queue Backpressure Policy:** If FIFO queue depth exceeds 20,000 packets, log a high-priority warning (`QUEUE_BACKPRESSURE_ACTIVE`) and discard lowest-priority duplicate data frames while preserving management frames.
2. **Defensive Imputation:** Missing or non-numeric header values must be defensively imputed with zero (`fillna(0.0)`) and logged with `FLAG_DEFENSIVE_IMPUTATION`.
3. **Thread Safety:** The ingestion queue must use `queue.Queue` with non-blocking gets and re-entrant locks (`threading.Lock`) for incident cache updates.
