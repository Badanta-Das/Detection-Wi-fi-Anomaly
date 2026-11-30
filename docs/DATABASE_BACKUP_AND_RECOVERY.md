# Database Backup, Recovery & Integrity Guide
Wi-Fi Network Anomaly Detection System — SOC Platform

---

## 1. Database Architecture Overview

The platform uses a thread-safe, high-concurrency SQLite database located at:
`reports/phase5/dashboard.db` (overridable via `SOC_DATABASE_PATH`).

### Key Reliability Settings:
* **WAL Mode (`PRAGMA journal_mode = WAL;`)**: Permits unlimited concurrent readers without blocking active writers.
* **Foreign Keys (`PRAGMA foreign_keys = ON;`)**: Explicitly enforced on every newly opened connection to prevent orphan child records in investigations, evidence, and event associations.
* **Busy Timeout (`PRAGMA busy_timeout = 15000;`)**: Wait up to 15 seconds for lock release during concurrent write operations.
* **Synchronous Mode (`PRAGMA synchronous = NORMAL;`)**: Optimal balance between SSD write speed and crash-resilience.

---

## 2. Running Integrity Audits

To audit SQLite page structure and foreign-key constraints:
```powershell
python scripts/backup_database.py --check
```
Expected output:
```text
[*] Running SQLite Integrity Check on: D:\Study\Unsupervised Learning\Project anti 2\reports\phase5\dashboard.db
    Integrity Status:       PASS
    Page Integrity:         ok
    Foreign Key Violations: 0
```

---

## 3. Creating Database Backups

The platform uses SQLite's native online backup API (`conn.backup()`), ensuring non-blocking, atomic snapshots while the database is actively being read or written.

### Default Automatic Timestamped Backup
```powershell
python scripts/backup_database.py --backup
```
*Creates a snapshot under `data/backups/dashboard_backup_<timestamp>.db`.*

### Custom Backup Destination (Paths with spaces supported)
```powershell
python scripts/backup_database.py --backup "data/backups/custom_audit_backup 2026.db"
```

---

## 4. Restoring Database from Backup

The restore procedure is strictly atomic and pre-validated:
1. Validates that the backup file exists on disk.
2. Runs `PRAGMA integrity_check` on the backup file. If corrupted or truncated, the restore is **aborted immediately**, leaving the active database 100% untouched.
3. Performs an online atomic restore from the verified snapshot.

### Restore Command
```powershell
python scripts/backup_database.py --restore "data/backups/dashboard_backup_20261115_233211.db"
```

---

## 5. Automated Disaster Recovery Procedures

1. **Active Database Corruption**:
   - If `dashboard.db` fails integrity check or disk image error occurs:
     ```powershell
     # Restore from the latest verified backup
     python scripts/backup_database.py --restore "data/backups/phase5_7_baseline/dashboard.db.bak"
     ```
2. **Post-Crash WAL Recovery**:
   - When the host process terminates unexpectedly, SQLite automatically rolls back uncommitted WAL transactions upon the next connection.
   - Run `python scripts/backup_database.py --check` to verify database health after unexpected reboots.
