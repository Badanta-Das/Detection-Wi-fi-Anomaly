# Installation & Environment Setup Guide
Wi-Fi Network Anomaly Detection System — SOC Platform

---

## 1. Prerequisites

- **Operating System**: Windows 11 (64-bit) or compatible Windows 10 environment.
- **Python Runtime**: Python 3.10 to 3.13 (Verified on Python 3.13.13).
- **Network Driver**: Npcap 1.80+ (Installed with WinPcap API-compatible mode enabled) for live socket packet capture.
- **Disk Space**: At least 5 GB free disk space for AWID3 dataset partitions, models, and evidence.

---

## 2. Setting Up the Virtual Environment

### Step 1: Open PowerShell as Administrator (if performing live capture) or Standard User (for replay/dashboard)
Navigate to the project root:
```powershell
cd "D:\Study\Unsupervised Learning\Project anti 2"
```

### Step 2: Create a Dedicated Virtual Environment
```powershell
python -m venv .venv
```

### Step 3: Activate the Virtual Environment
```powershell
.\.venv\Scripts\Activate.ps1
```
*(If PowerShell blocks execution of scripts, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`)*

---

## 3. Installing Dependencies

### A. Production Runtime Installation (Standard SOC Operation)
Install pinned, tested production dependencies:
```powershell
pip install -r requirements.txt
```

### B. Development & QA Testing Installation (For Unit & Integration Testing)
Install development, regression testing, and code analysis tools:
```powershell
pip install -r requirements-dev.txt
```

### C. Exact Production Lockfile Installation (Zero-Drift Reproduction)
Install exact byte-level pinned transitive dependencies:
```powershell
pip install -r requirements-lock.txt
```

---

## 4. Validating the Installation

Execute the pre-flight dependency checker:
```powershell
python src/utils/dependency_checker.py
```
Expected output:
```text
[✓] All runtime dependencies and environment checks passed successfully.
```

Execute the cryptographic model integrity audit:
```powershell
python scripts/verify_phase5_5_integrity.py
```
Expected output:
```text
[SUCCESS] All Phase 5.5 artifacts, hashes, sizes, thresholds, and schemas VERIFIED.
```

---

## 5. Starting the Dashboard Application

Start the Flask SOC Dashboard server:
```powershell
python run_dashboard.py
```
Open your browser to:
**`http://127.0.0.1:5000`**
