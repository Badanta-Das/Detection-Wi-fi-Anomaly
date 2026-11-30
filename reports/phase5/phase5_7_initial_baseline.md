# PHASE 5.7 — SYSTEM STABILIZATION & RELEASE ENGINEERING
## INITIAL SYSTEM BASELINE & INTEGRITY AUDIT REPORT

**Date:** 2026-11-15  
**Milestone:** Phase 5.7 — System Stabilization & Release Engineering  
**Operating System:** Windows 11 (Build 10.0.26300)  
**Python Runtime:** Python 3.13.13  
**Status:** **BASELINE ESTABLISHED & SECURED**  

---

## 1. Executive Summary

Prior to initiating stabilization, environment consolidation, and configuration management improvements for Phase 5.7, a complete read-only integrity audit and state preservation was conducted.
* **Full Regression Suite**: **150 / 150 tests PASS** across all 5 test categories (`unit`, `integration`, `security`, `compatibility`, `frontend`) in **45.35s**.
* **Cryptographic Model Invariance**: All 4 ML models and preprocessors match their permanent SHA-256 digests bit-for-bit.
* **Database & Configuration Backup**: Active SQLite database (`reports/phase5/dashboard.db`) and IDE configuration backed up to `data/backups/phase5_7_baseline/`.
* **Zero Manifest Mutation**: The permanent `reports/phase5/phase5_5_integrity_manifest.json` remains untouched.

---

## 2. Cryptographic Model & Preprocessor Invariance

Verified via `scripts/verify_phase5_5_integrity.py`:

| Component | Path | Actual SHA-256 Digest | Size (Bytes) | Audit Status |
| :--- | :--- | :--- | :---: | :---: |
| **Level A Model** | `models/iforest_42feat.joblib` | `497e42ca28cae4928d83aba8cb1f6eacc0f48cd23f13aff53fad3d63326d0e75` | 1,430,580 | **PASS** |
| **Level B Model** | `models/channel_detector_7feat.joblib` | `640aa7e6984894a2b1cbe5c4a33594ffd1448a48e3c5b02b008306f441b22e85` | 740,738 | **PASS** |
| **Level A Preprocessor** | `models/preprocessor_42feat.joblib` | `4b31319a979c717f561e330ad756595b1e59ed4efc47932b0fa40be848be65d8` | 5,784 | **PASS** |
| **Level B Preprocessor** | `models/preprocessor_7feat.joblib` | `b7a6fcede2228e76d4710558adbe36302fb4757329dfa41b96356f8a7926b1a9` | 1,611 | **PASS** |

### Deployed Thresholds & Feature Schemas:
* **Level A Deployed Threshold ($\tau_A$)**: `-0.089914`
* **Level B Deployed Threshold ($\tau_B$)**: `-0.112306`
* **Level A Feature Count**: 42 features (AWID3 Frame, Sequence, MAC, and Timing attributes)
* **Level B Feature Count**: 7 features (Physical RF and Signal Quality attributes)
* **Combined Wi-Fi Feature Count**: 49 features
* **Host-IP Feature Count**: 19 features (Flow and Transport attributes)
* **Feature Schema Version**: `1.0-AWID3`

---

## 3. Automated Test Suite Baseline

Executed via `scripts/run_all_tests.py`:

```text
==============================================================================
TEST EXECUTION SUMMARY
==============================================================================
Category         | Total  | Passed | Failed | Errors | Skipped | Duration | Status
------------------------------------------------------------------------------
Unit Tests       | 60     | 60     | 0      | 0      | 0       | 11.86  s | [PASS]
Integration Tests| 37     | 37     | 0      | 0      | 0       | 17.91  s | [PASS]
Security Tests   | 14     | 14     | 0      | 0      | 0       | 3.37   s | [PASS]
Compatibility    | 30     | 30     | 0      | 0      | 0       | 0.37   s | [PASS]
Frontend Tests   | 9      | 9      | 0      | 0      | 0       | 9.55   s | [PASS]
------------------------------------------------------------------------------
TOTAL            | 150    | 150    | 0      | 0      | 0       | 45.35  s | [PASS]
==============================================================================
```

---

## 4. Environment & Dependency Inventory

* **Python Executable**: `d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe`
* **Python Version**: `3.13.13`
* **Installed Packages Baseline**:
  - `Flask`: `3.1.3`
  - `Werkzeug`: `3.1.9`
  - `scikit-learn`: `1.9.1`
  - `scipy`: `1.18.1`
  - `pandas`: `3.1.1`
  - `numpy`: `2.5.4`
  - `scapy`: `2.8.0`
  - `joblib`: `1.6.0`
  - `psutil`: `7.2.2`
  - `Jinja2`: `3.1.6`
  - `itsdangerous`: `2.2.0`
  - `click`: `8.5.1`
  - `blinker`: `1.9.0`
  - `MarkupSafe`: `3.0.4`
  - `cloudpickle`: `3.1.2`
  - `threadpoolctl`: `3.8.0`
  - `python-dateutil`: `4.0.0`
  - `packaging`: `26.3`
  - `tzdata`: `2026.6`
  - `plotly`: `7.1.0`
  - `pypdf`: `7.0.1` (legacy utility)
  - `narwhals`: `2.28.0`

---

## 5. Baseline State Preservation & Backups

1. **Active Database Snapshot**:
   - Source: `reports/phase5/dashboard.db` (331,776 bytes)
   - Backup: `data/backups/phase5_7_baseline/dashboard.db.bak`
2. **Configuration Snapshot**:
   - Source: `.vscode/settings.json`
   - Backup: `data/backups/phase5_7_baseline/vscode_settings.json.bak`
3. **Data Integrity Guarantee**:
   - Original AWID3 dataset partitions remain untouched at `D:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset`.
   - SQLite WAL files committed cleanly before backup.
