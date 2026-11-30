# Configuration & Deployment Guide
Wi-Fi Network Anomaly Detection System — SOC Platform (Phase 5.7)

---

## 1. Overview

The platform uses a centralized, immutable configuration management system located in [`src/config.py`](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/config.py).
It provides:
- **Cross-Platform Path Resolution**: Dynamically resolves paths relative to the project root using `pathlib.Path`, avoiding machine-specific absolute path hardcoding.
- **Fail-Fast Validation**: Validates that required machine learning models and directories exist before dependent services initialize. **Missing models are never silently substituted.**
- **Environment Overrides**: All critical paths and operational parameters can be customized using standard environment variables.
- **Offline Self-Containment**: Normal execution requires zero internet connectivity.

---

## 2. Configuration Namespaces

### A. Paths & Storage Configuration (`config.paths`)
Manages data repositories, evidence storage, uploads, and dataset references.

| Setting / Property | Default Location | Environment Variable | Description |
| :--- | :--- | :--- | :--- |
| `root_dir` | Project Directory | `SOC_PROJECT_ROOT` | Absolute root directory of the application. |
| `data_dir` | `<root>/data` | — | Base data storage container. |
| `evidence_dir` | `<root>/data/evidence` | `SOC_EVIDENCE_DIR` | Forensic binary evidence directory. |
| `reports_data_dir` | `<root>/data/reports` | `SOC_REPORTS_DIR` | Serialized JSON/CSV forensic reports. |
| `uploads_dir` | `<root>/data/uploads` | `SOC_UPLOADS_DIR` | Temporary upload staging for Dataset Lab. |
| `pcap_dir` | `<root>/data/pcap` | `SOC_PCAP_DIR` | Raw 802.11 and host PCAP captures. |
| `backups_dir` | `<root>/data/backups` | `SOC_BACKUPS_DIR` | SQLite database snapshots. |
| `logs_dir` | `<root>/logs` | `SOC_LOGS_DIR` | System and capture log files. |
| `awid3_dir` | `D:\Study\...\AWID3 dataset` | `AWID3_DATASET_DIR` | Base directory containing raw AWID3 CSV/PCAP partitions. |

---

### B. Machine Learning Models & Provenance (`config.models`)
Enforces the locked, cryptographically verified Phase 5.5 dual-detector architecture.

| Model / Preprocessor | Path | Feature Schema | Calibrated Threshold |
| :--- | :--- | :---: | :---: |
| **Level A Isolation Forest** | `models/iforest_42feat.joblib` | 42 features | $\tau_A = -0.089914$ |
| **Level B Channel Detector** | `models/channel_detector_7feat.joblib` | 7 features | $\tau_B = -0.112306$ |
| **Level A Preprocessor** | `models/preprocessor_42feat.joblib` | 42 features | — |
| **Level B Preprocessor** | `models/preprocessor_7feat.joblib` | 7 features | — |
| **Combined Wi-Fi Schema** | — | 49 features | — |
| **Host-IP Schema** | — | 19 features | — |

*Override Directory:* Set `SOC_MODELS_DIR` to point to an alternate model directory.

---

### C. SQLite Database & Persistence (`config.database`)
Thread-safe persistence layer with concurrency and integrity guarantees.

| Parameter | Value | Description |
| :--- | :--- | :--- |
| `db_path` | `reports/phase5/dashboard.db` | Primary relational SQLite database. Override via `SOC_DATABASE_PATH`. |
| `journal_mode` | `WAL` | Write-Ahead Logging allows concurrent readers without writer blocking. |
| `synchronous` | `NORMAL` | Balances write throughput with ACID durability. |
| `busy_timeout_ms` | `15000` | Wait up to 15 seconds for lock release during concurrent writes. |
| `foreign_keys` | `ON` | Explicit foreign-key cascades enforced on every connection. |

---

### D. REST API & Web Server (`config.api`)
Flask dashboard server settings.

| Parameter | Default | Environment Variable | Description |
| :--- | :---: | :--- | :--- |
| `host` | `127.0.0.1` | `SOC_API_HOST` | Bind host address. |
| `port` | `5000` | `SOC_API_PORT` | Bind port. |
| `debug` | `False` | `SOC_DEBUG` | Flask debug mode (`1`/`true` to enable). |
| `max_content_length` | `524,288,000` | — | Maximum upload size (500 MB). |

---

### E. Streaming & Real-Time Telemetry (`config.streaming`)
Pipeline queue and backpressure parameters.

| Parameter | Value | Description |
| :--- | :---: | :--- |
| `queue_maxsize` | `1000` | In-memory packet ingestion queue buffer. |
| `telemetry_window_seconds` | `1.0` | PPS and bitrate calculation sliding window. |
| `correlation_window_seconds`| `60.0` | Multi-dimensional investigation correlation window. |
| `backpressure_threshold` | `800` | Threshold to log queue congestion and throttle producers. |

---

## 3. Database Administration & Recovery Commands

The platform includes an automated backup, restore, and integrity verification script: [`scripts/backup_database.py`](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/scripts/backup_database.py).

### A. Run Database Integrity Check
```powershell
python scripts/backup_database.py --check
```
*Executes `PRAGMA integrity_check` and `PRAGMA foreign_key_check`.*

### B. Perform Atomic Online Backup
```powershell
python scripts/backup_database.py --backup
```
*Creates a verified, point-in-time snapshot under `data/backups/dashboard_backup_<timestamp>.db` using the non-blocking SQLite online backup API.*

### C. Restore Database from Verified Backup
```powershell
python scripts/backup_database.py --restore "data/backups/dashboard_backup_<timestamp>.db"
```
*Validates page integrity of the backup before atomically replacing the active database.*

---

## 4. Virtual Environment & Dependency Management

### Virtual Environment Setup
```powershell
# Create virtual environment
python -m venv .venv

# Activate virtual environment (Windows PowerShell)
.\.venv\Scripts\Activate.ps1

# Install core runtime dependencies
pip install -r requirements.txt

# Or install all development & testing dependencies
pip install -r requirements-dev.txt
```

### Dependency Verification
At startup, [`run_dashboard.py`](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/run_dashboard.py) invokes [`src/utils/dependency_checker.py`](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/src/utils/dependency_checker.py) to guarantee all runtime packages are installed before server initialization.
