# PHASE 5.1 — BACKEND ARCHITECTURE & REST API SPECIFICATION REPORT

**Project:** Wi-Fi & Host Network Anomaly Detection System  
**Dataset & Models:** AWID3 Benchmark & Dual-Level Anomaly Detection (Level A 42-feature Isolation Forest + Level B 7-feature Channel Disruption Detector + 19-feature Host Flow Detector)  
**Execution Phase:** Phase 5.1 (Repository Inspection, Architecture Design, REST API, SQLite Storage & Test Harness)  
**Date:** 2026-11-15  
**Operating System:** Windows 11 (Build 10.0.26300)  
**Verification Status:** **PASS (55 / 55 Automated Tests Passing — 100.0%)**

---

## 1. Executive Summary

Phase 5.1 establishes the robust, scalable backend architecture for the Unified Cybersecurity Dashboard without modifying, retraining, or destabilizing the validated Phase 3 and Phase 4 machine learning pipelines.

The backend is built using standard **Python 3.13**, **Flask 3.1.3**, **SQLite 3 (WAL mode)**, and **Server-Sent Events (SSE)**. It provides a thread-safe state management service (`DashboardStateManager`), a complete REST API blueprint (`src/dashboard/api.py`), an application factory (`src/dashboard/app.py`), and a persistent relational database (`src/dashboard/database.py`).

### Key Accomplishments in Phase 5.1:
1. **Module Reusability & Zero Duplication:** Direct integration of existing modules:
   - `src/capture/dual_capture_coordinator.py` & `windows_wifi_capabilities.py`
   - `src/capture/windows_host_capture.py` & `pcap_replay.py`
   - `src/streaming/streaming_feature_engine.py` & `host_flow_engine.py`
   - `src/models/dual_detector.py`, `iforest_model.py`, `channel_detector.py`, `host_anomaly_detector.py`
   - `src/storage/unified_event.py`
   - `src/evaluation/metrics.py` & `src/preprocessing/feature_validator.py`
2. **Hardware Truthfulness & Safety Enforcement:**
   - Physical adapter accurately recognized as `Intel(R) Wi-Fi 6E AX211 160MHz`.
   - Built-in adapter is explicitly designated for **Managed Host Mode Only & PCAP Replay**; raw 802.11 monitor mode is physically unsupported by the Windows NDIS driver.
   - Strict safety check: Mode switching rejects `DUAL_SIMULTANEOUS` on single physical NIC and rejects `WIRELESS_MONITOR_ONLY` without explicit user confirmation of Access Point disconnect.
3. **Database Architecture:** SQLite configured in Write-Ahead Logging (WAL) mode with 5 relational tables (`sessions`, `datasets`, `evaluations`, `investigation_events`, `system_settings`), foreign keys, and indexes. Zero application payload bytes are retained or stored.
4. **Real-Time Telemetry Streaming:** Server-Sent Events (SSE) streaming (`GET /api/stream/events`) with thread-safe client queues, 1Hz telemetry heartbeat, and real-time security alert broadcasting.
5. **Dataset Laboratory & Evaluation Integrity:**
   - File upload validation (CSV and PCAP).
   - Data leakage, missing value, and infinite value detection via `FeatureValidator`.
   - Labeled evaluation computing exact precision, recall, F1, ROC-AUC, PR-AUC, and confusion matrix.
   - Unlabeled evaluation calculating score distributions and percentiles while strictly forbidding fabricated performance metrics.
   - Model invariance preserved: models are loaded in read-only mode and never retrained.
6. **Automated Verification:** 12 new backend tests implemented in `tests/test_phase5_1_backend.py`. Total test suite expanded to **55 / 55 passing tests (100.0%)**.

---

## 2. Reused Architecture & Module Mapping

```
+----------------------------------------------------------------------------------------------------+
|                                    FLASK APPLICATION (app.py)                                     |
+----------------------------------------------------------------------------------------------------+
                                                  |
                         +------------------------+------------------------+
                         |                                                 |
                         v                                                 v
         +-------------------------------+                 +-------------------------------+
         |    REST API (src/dashboard/   |                 | Real-Time SSE Stream Endpoint |
         |             api.py)           |                 |     (/api/stream/events)      |
         +-------------------------------+                 +-------------------------------+
                         |                                                 |
                         +------------------------+------------------------+
                                                  |
                                                  v
                         +-------------------------------------------------+
                         |      STATE MANAGER (src/dashboard/state_mgr)    |
                         |  - Singleton Coordinator                        |
                         |  - 1Hz System Telemetry Ticker                  |
                         |  - SSE Pub/Sub Client Queues                    |
                         +-------------------------------------------------+
                                                  |
        +-----------------------------------------+-----------------------------------------+
        |                                         |                                         |
        v                                         v                                         v
+-----------------------+              +-----------------------+              +-----------------------+
|  STORAGE & PERSISTENCE|              |   CAPTURE SUBSYSTEM   |              |  DETECTION & METRICS  |
+-----------------------+              +-----------------------+              +-----------------------+
| - DatabaseManager     |              | - DualCaptureCoord    |              | - WiFiIsolationForest |
|   (dashboard.db)      |              | - WindowsHostCapture  |              | - WiFiChannelDetector |
| - UnifiedEventLogger  |              | - PCAPReplayCapture   |              | - HostAnomalyDetector |
|   (unified_events.    |              | - CapabilityDetector  |              | - StreamingFeatureEng |
|    jsonl)             |              | - InterfaceSelector   |              | - WiFiAnomalyEvaluator|
| - Zero Raw Payload    |              |                       |              | - FeatureValidator    |
+-----------------------+              +-----------------------+              +-----------------------+
```

---

## 3. Database Schema (SQLite WAL Mode)

The relational database is located at `reports/phase5/dashboard.db` and operates with `PRAGMA journal_mode=WAL;` and `PRAGMA foreign_keys=ON;`.

### 3.1 Tables & Schema

```sql
-- 1. Monitoring & Replay Sessions
CREATE TABLE sessions (
    session_id TEXT PRIMARY KEY,
    start_time REAL NOT NULL,
    stop_time REAL,
    mode TEXT NOT NULL,                -- "HOST_LIVE", "PCAP_REPLAY", "WIFI_80211"
    status TEXT NOT NULL,              -- "RUNNING", "COMPLETED", "TERMINATED", "ERROR"
    packet_count INTEGER DEFAULT 0,
    processed_count INTEGER DEFAULT 0,
    dropped_count INTEGER DEFAULT 0,
    anomaly_count INTEGER DEFAULT 0,
    alert_count INTEGER DEFAULT 0,
    adapter_name TEXT,
    source_file TEXT,
    metadata_json TEXT
);

-- 2. Dataset Laboratory Uploads
CREATE TABLE datasets (
    dataset_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    file_type TEXT NOT NULL,           -- "CSV_ENGINEERED", "PCAP_80211", "PCAP_HOST"
    file_size_bytes INTEGER NOT NULL,
    row_or_packet_count INTEGER DEFAULT 0,
    upload_timestamp REAL NOT NULL,
    is_compatible INTEGER DEFAULT 0,
    schema_type TEXT,                  -- "AWID3_42", "AWID3_49", "HOST_19", "CUSTOM"
    has_labels INTEGER DEFAULT 0,
    label_column TEXT,
    label_distribution_json TEXT,
    validation_report_json TEXT
);

-- 3. Model Benchmark & Evaluation Runs
CREATE TABLE evaluations (
    evaluation_id TEXT PRIMARY KEY,
    dataset_id TEXT NOT NULL,
    model_name TEXT NOT NULL,
    model_version TEXT NOT NULL,
    threshold REAL NOT NULL,
    evaluated_at REAL NOT NULL,
    has_ground_truth INTEGER NOT NULL,
    total_records INTEGER NOT NULL,
    anomaly_count INTEGER NOT NULL,
    anomaly_pct REAL NOT NULL,
    accuracy REAL,
    precision REAL,
    recall REAL,
    f1_score REAL,
    fpr REAL,
    specificity REAL,
    roc_auc REAL,
    pr_auc REAL,
    confusion_matrix_json TEXT,
    per_attack_metrics_json TEXT,
    score_stats_json TEXT,
    feature_drift_json TEXT,
    notes TEXT,
    FOREIGN KEY (dataset_id) REFERENCES datasets(dataset_id) ON DELETE CASCADE
);

-- 4. Indexed Security Investigation Events
CREATE TABLE investigation_events (
    event_id TEXT PRIMARY KEY,
    session_id TEXT,
    timestamp REAL NOT NULL,
    capture_source TEXT NOT NULL,      -- "WIFI_80211", "HOST_IP", "PCAP_REPLAY"
    detector_name TEXT NOT NULL,
    anomaly_score REAL NOT NULL,
    decision TEXT NOT NULL,            -- "NORMAL", "ATTACK_ALERT", "SUSPICIOUS_FLOW", "VICTIM_DEGRADED"
    severity TEXT NOT NULL,            -- "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"
    confidence REAL NOT NULL,
    forensic_reason TEXT NOT NULL,
    transmitter TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    dst_port INTEGER,
    protocol TEXT,
    evidence_json TEXT,
    metadata_json TEXT,
    is_suppressed INTEGER DEFAULT 0
);

-- 5. System Configuration Settings
CREATE TABLE system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at REAL NOT NULL
);
```

### 3.2 Performance & Indexing Strategy
To ensure constant-time queries regardless of session volume:
- `idx_sessions_start` on `sessions(start_time DESC)`
- `idx_datasets_time` on `datasets(upload_timestamp DESC)`
- `idx_evals_dataset` on `evaluations(dataset_id)`
- `idx_evals_time` on `evaluations(evaluated_at DESC)`
- `idx_events_time` on `investigation_events(timestamp DESC)`
- `idx_events_session` on `investigation_events(session_id)`
- `idx_events_source` on `investigation_events(capture_source)`
- `idx_events_severity` on `investigation_events(severity)`
- `idx_events_decision` on `investigation_events(decision)`

---

## 4. REST API Endpoint Specification

All endpoints return a standardized JSON envelope:
```json
{
  "success": true,
  "data": { ... },
  "message": "Optional human-readable description"
}
```

| Method | Endpoint | Description | Request Payload | Response Status |
|---|---|---|---|---|
| `GET` | `/api/status` | Current overview status, active session, telemetry, model loading | None | 200 |
| `GET` | `/api/health` | System health, database connectivity, CPU/memory, Npcap status | None | 200 |
| `GET` | `/api/hardware` | Physical adapter, Npcap version, driver details, monitor-mode status | None | 200 |
| `POST` | `/api/monitor/mode` | Switches operating mode with safety rules | `{"mode": "HOST_ONLY", "confirm_disconnect": false}` | 200 / 400 |
| `POST` | `/api/monitor/start` | Starts live host IP monitoring on selected interface | `{"interface": "Wi-Fi"}` | 200 / 400 |
| `POST` | `/api/monitor/stop` | Stops active live capture or replay session | None | 200 / 400 |
| `GET` | `/api/stream/events` | Server-Sent Events (SSE) real-time event & telemetry stream | None | 200 (`text/event-stream`) |
| `GET` | `/api/telemetry/history` | Rolling 60-second telemetry history for charts | None | 200 |
| `POST` | `/api/datasets/upload` | Uploads CSV or PCAP dataset with validation | `multipart/form-data (file, name)` | 201 / 400 |
| `GET` | `/api/datasets` | Lists all uploaded datasets with metadata | None | 200 |
| `GET` | `/api/datasets/<id>` | Retrieves dataset inspection details and label distributions | None | 200 / 404 |
| `POST` | `/api/datasets/<id>/validate` | Runs FeatureValidator (nulls, infs, leakage, schema match) | None | 200 / 404 |
| `POST` | `/api/datasets/<id>/evaluate` | Runs anomaly detection and evaluation (labeled vs unlabeled) | `{"max_rows": 50000, "notes": "..."}` | 200 / 400 / 404 |
| `DELETE` | `/api/datasets/<id>` | Deletes dataset file and cascaded evaluation runs | None | 200 / 404 |
| `GET` | `/api/evaluations` | Lists evaluation benchmark records | Query param: `?dataset_id=...` | 200 |
| `GET` | `/api/evaluations/<id>` | Retrieves evaluation details, confusion matrix, per-attack metrics | None | 200 / 404 |
| `GET` | `/api/events/search` | Queries security events with filtering & pagination | `?session_id=&severity=&source=&limit=&offset=` | 200 |
| `GET` | `/api/events/<event_id>` | Forensic drill-down for a specific security alert | None | 200 / 404 |
| `GET` | `/api/reports/sessions` | Lists previous monitoring sessions | Query param: `?limit=50` | 200 |
| `GET` | `/api/reports/session/<id>` | Retrieves single session summary record | None | 200 / 404 |
| `GET` | `/api/reports/session/<id>/export/csv` | Exports session security events as downloadable CSV | None | 200 (`text/csv`) |
| `GET` | `/api/settings` | Retrieves all system configuration settings | None | 200 |
| `POST` | `/api/settings` | Updates configuration key-values | `{"key": "value"}` | 200 |

---

## 5. Real-Time Telemetry & Server-Sent Events (SSE) Protocol

Real-time telemetry and alerts are streamed via `GET /api/stream/events` using the browser-native `EventSource` protocol.

### Event Types:
1. `connected`: Initial handshake on socket connection:
   ```
   event: connected
   data: {"status": "CONNECTED", "time": 1794739772.12}
   ```
2. `telemetry`: Emitted at 1Hz with line rate, queue fill, CPU, and RAM:
   ```
   event: telemetry
   data: {
     "timestamp": 1794739773.12,
     "packet_rate_pps": 182.4,
     "processed_packet_rate_pps": 182.4,
     "total_packets": 2450,
     "total_processed": 2450,
     "total_dropped": 0,
     "queue_utilization_pct": 0.0,
     "congestion_flag": false,
     "active_anomalies_count": 14,
     "confirmed_alerts_count": 3,
     "cpu_usage_pct": 4.2,
     "memory_usage_mb": 118.6
   }
   ```
3. `security_alert`: Emitted immediately upon detection of an anomaly or confirmed attack:
   ```
   event: security_alert
   data: {
     "event_id": "ev_7a2b91",
     "timestamp": 1794739773.45,
     "capture_source": "HOST_IP",
     "detector_name": "HOST_FLOW_DETECTOR",
     "anomaly_score": -0.042,
     "decision": "ATTACK_ALERT",
     "severity": "CRITICAL",
     "confidence": 0.98,
     "forensic_reason": "Rapid outbound SYN flood across distinct destinations"
   }
   ```
4. `capture_started` / `capture_stopped` / `mode_changed`: Emitted when monitoring sessions start, stop, or switch modes.
5. `: keepalive`: Comment ping sent every 15 seconds of inactivity to keep connections alive through proxies and firewalls.

---

## 6. Dataset Laboratory & Evaluation Integrity

The Dataset Laboratory (`/api/datasets/*`) adheres to strict scientific guidelines:

1. **Schema Validation:**
   - Evaluates matrices against the 42 Level A AWID3 feature definitions (`StreamingFeatureEngine().level_a_columns`).
   - Identifies missing features, infinite values, NaNs, and constant features.
   - Rejects corrupted or structurally mismatched matrices with explicit error lists.
2. **Data Leakage Defense:**
   - Detects and rejects feature matrices containing prohibited columns (`label`, `class`, `target`, `attack`, `category`).
3. **Model Invariance:**
   - The serialized models (`models/iforest_42feat.joblib` and `models/channel_detector_7feat.joblib`) are loaded in read-only mode.
   - Thresholds are preserved exactly at calibrated operating points (`Level A: -0.089914`, `Level B: -0.112306`).
   - Models are **never** retrained or updated during dataset evaluation.
4. **Evaluation Honesty:**
   - When ground-truth labels exist: Calculates exact precision, recall, F1-score, false-positive rate, specificity, ROC-AUC, PR-AUC, and per-attack recalls via `WiFiAnomalyEvaluator`.
   - When ground-truth labels are absent: Metrics are set to `None`. The system computes score distribution metrics (mean, std, min, max, percentiles P25, P50, P75, P95, P99) and baseline drift. It **never** fabricates accuracy, precision, or F1 scores.

---

## 7. Automated Acceptance Test Results

All Phase 5.1 architecture components were verified through automated tests in `tests/test_phase5_1_backend.py`.

```
======================================================================
TEST EXECUTION SUMMARY: PHASE 5.1 & REGRESSION SUITE
======================================================================
Ran 55 tests in 10.088s (100% Passed, 0 Failures, 0 Errors)

Phase 5.1 Backend Tests:
[PASS] test_01_db_initialization_and_wal: SQLite WAL mode, foreign keys, tables & indexes verified.
[PASS] test_02_session_lifecycle: Sessions CRUD, metrics updates, and querying verified.
[PASS] test_03_dataset_and_evaluations_cascading: Dataset registration, evaluation linking, cascade deletion verified.
[PASS] test_04_investigation_events_querying: Security event insertion, indexing, and multi-criteria filtering verified.
[PASS] test_05_settings_storage: System settings key-value persistence verified.
[PASS] test_06_status_and_health_endpoints: /api/status, /api/health, and /api/hardware verified.
[PASS] test_07_mode_switching_safety_rules: Rejection of invalid modes and AP disconnect warnings verified.
[PASS] test_08_sse_streaming_endpoint: SSE content-type text/event-stream and handshake verified.
[PASS] test_09_dataset_upload_and_validation: CSV upload, schema check, and labeled evaluation verified.
[PASS] test_10_unlabeled_dataset_evaluation_integrity: Zero fake metrics for unlabeled data verified.
[PASS] test_11_investigation_search_and_csv_export: Event search filtering and session CSV export verified.
[PASS] test_12_upload_security_and_error_handling: Unsupported file extension rejection & 404 handler verified.

Phase 4 Regression Suite:
[PASS] 43 / 43 tests in test_phase4_pipeline.py, test_phase4_2_compatibility.py, test_phase4_3_acceptance.py, test_elevated_capture_harness.py.
======================================================================
```

---

## 8. Acceptance Recommendation

Phase 5.1 has met all technical objectives, verified hardware constraints, implemented the complete database and REST API layer, preserved all trained models and schemas, and achieved a 100% pass rate across 55 automated tests.

**Status: READY FOR PHASE 5.2 (Frontend Layout, Navigation & Reusable Components).**
