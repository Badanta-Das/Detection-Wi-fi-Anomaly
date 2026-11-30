# System Health, Diagnostics & Lifecycle Guide
Wi-Fi Network Anomaly Detection System — SOC Platform

---

## 1. System Health Architecture

The platform provides multi-tier health monitoring and diagnostic endpoints covering database connectivity, machine learning artifact presence, host CPU/memory telemetry, and driver statuses.

### Health Endpoints:
* `GET /api/health` — Full component health status and diagnostic telemetry.
* `GET /api/status` — Current monitoring mode, packet rates, and active session summary.
* `GET /api/hardware` — Physical adapter identification, Npcap driver status, and Administrator privilege status.

---

## 2. Health Response Structure & Semantics

Example response from `GET /api/health`:
```json
{
  "cpu_usage_pct": 2.4,
  "database_connected": true,
  "is_admin": false,
  "memory_usage_mb": 88.2,
  "models_available": {
    "channel_detector_7feat": true,
    "iforest_42feat": true,
    "preprocessor_42feat": true,
    "preprocessor_7feat": true
  },
  "npcap_installed": true,
  "status": "HEALTHY",
  "success": true
}
```

### Health Status Evaluation Rules:
* **`HEALTHY`**: Database connection is active AND all four ML model/preprocessor binaries exist on disk.
* **`DEGRADED`**: Database connection failed OR one or more machine learning models are missing from disk.

---

## 3. Monitoring Lifecycle State Machine

The monitoring engine enforces strict lifecycle boundaries to prevent false reporting:

```
[STOPPED]  ──(Start Request)──>  [STARTING]
                                     │
                    (First Valid Packet Received)
                                     ▼
                                  [LIVE]
                                     │
                            (Stop Request / Error)
                                     ▼
                                 [STOPPING]  ───>  [STOPPED]
                                     │
                                 (Failure)
                                     ▼
                                  [ERROR]
```

### Safety Guarantees:
1. **No False `LIVE` State**: The application will NEVER report `LIVE` state upon initialization or starting. It remains in `STARTING` until the first valid frame is captured and parsed by the flow engine.
2. **Graceful Error Transition**: If driver binding fails or privilege is denied, state immediately transitions to `ERROR` and records the error reason in the active session.
3. **Packet Dropping & Backpressure**: If ingestion exceeds worker processing capacity, packets are dropped at the queue boundary and logged in `dropped_count` telemetry rather than exhausting host RAM.
