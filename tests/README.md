# Wi-Fi Network Anomaly Detection System — Test Architecture

This directory contains the organized, modular test suite for the Wi-Fi Network Anomaly Detection System.
All tests are categorized by architectural concern and executed through the central test runner [`scripts/run_all_tests.py`](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/scripts/run_all_tests.py) or standard Python `unittest`.

---

## 1. Directory Structure & Test Inventory

```text
tests/
├── README.md                           <- This documentation file
├── __init__.py
├── unit/                               <- 60 Tests: Core business logic, pipelines, algorithms
│   ├── __init__.py
│   ├── feature_equivalence_helper.py   <- Shared numerical validation helper (49 features)
│   ├── test_streaming_pipeline.py      <- 13 tests: Incremental packet decoding & dual-model runner
│   ├── test_backend_core.py            <- 12 tests: SQLite schemas, sessions, settings, REST APIs
│   ├── test_model_evaluation.py        <- 21 tests: Metrics engine, ROC/PR curves, score distributions
│   └── test_investigation_core.py      <- 14 tests: Investigation lifecycle, correlation, notes, reports
│
├── integration/                        <- 37 Tests: Cross-module workflows & live subsystems
│   ├── __init__.py
│   ├── test_live_monitoring_integration.py <- 14 tests: State manager, SSE broadcast, backpressure
│   └── test_pcap_dataset_integration.py    <- 23 tests: PCAP replay capture, dataset lab ingestion
│
├── security/                           <- 14 Tests: Adversarial integrity & forensic protection
│   ├── __init__.py
│   ├── test_adversarial_forensic_security.py <- 7 tests: Immutability, tamper detection, custody ledger
│   └── test_pcap_encapsulation_security.py   <- 7 tests: 802.11 vs Ethernet rejection, model invariance
│
├── compatibility/                      <- 30 Tests: Windows OS, Npcap drivers, physical hardware
│   ├── __init__.py
│   ├── test_windows_compatibility.py       <- 12 tests: Adapter discovery, Radiotap PHY fallback
│   ├── test_host_capture_acceptance.py     <- 10 tests: Packet rate limits, queue overflow handling
│   └── test_elevated_capture_harness.py    <- 8 tests: Wi-Fi interface binding & privilege checks
│
└── frontend/                           <- 9 Tests: Dashboard DOM, navigation, static assets
    ├── __init__.py
    └── test_dashboard_frontend.py          <- 9 tests: Template rendering, 11 navigation pages, CSS/JS
```

---

## 2. Test Category Descriptions

| Category | Folder | Test Count | Focus & Coverage |
| :--- | :--- | :---: | :--- |
| **Unit** | `tests/unit/` | **60** | Validates individual functions, feature calculators, SQLite repositories, metric computations, evaluation engines, and forensic state machines in isolation. |
| **Integration** | `tests/integration/` | **37** | Validates multi-component flows including real-time SSE telemetry broadcast, PCAP replay pipelines, dataset uploading, and contextual arbitration. |
| **Security** | `tests/security/` | **14** | Evaluates adversarial attack resistance: proves raw security events are immutable, chain of custody is append-only, disk byte tampering is detected, and incompatible PCAP formats are rejected. |
| **Compatibility** | `tests/compatibility/` | **30** | Verifies Windows 11 host capture, Npcap driver interactions, physical Intel AX211 adapter discovery, loopback/virtual interface filtering, and graceful degradation. |
| **Frontend** | `tests/frontend/` | **9** | Verifies Flask template rendering, DOM element IDs, navigation routes, modal dialog markup, and HTTP 200 delivery for static CSS/JS assets. |
| **TOTAL** | — | **150** | **Complete project regression baseline** |

---

## 3. How to Run Tests

### A. Run All Tests via Central Runner (Recommended)
From the project root:
```bash
python scripts/run_all_tests.py
```
* Or with the project virtual environment:
```powershell
& "d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe" scripts/run_all_tests.py
```

### B. Run a Specific Category
You can target any individual category (`unit`, `integration`, `security`, `compatibility`, `frontend`):
```bash
python scripts/run_all_tests.py unit
python scripts/run_all_tests.py integration
python scripts/run_all_tests.py security
python scripts/run_all_tests.py compatibility
python scripts/run_all_tests.py frontend
```

### C. List All Categories
```bash
python scripts/run_all_tests.py --list
```

### D. Run with Verbose Diagnostics
```bash
python scripts/run_all_tests.py -v
python scripts/run_all_tests.py security -v
```

### E. Run via Standard Python `unittest`
Recursive discovery across all folders:
```bash
python -m unittest discover -s tests -p "test_*.py"
```

Running an individual test file:
```bash
python -m unittest tests/unit/test_backend_core.py
python -m unittest tests/security/test_adversarial_forensic_security.py
```

Running a single test method:
```bash
python -m unittest tests.security.test_adversarial_forensic_security.TestPhase56AdversarialSecurity.test_01_event_immutability_under_investigation_mutations
```

---

## 4. Cryptographic Model Integrity Verification (Separate from Unit Tests)

Ordinary regression tests verify software logic and application behavior.
The permanent **Phase 5.5 Cryptographic Model Baseline** verifies that trained model weights, scalers, and calibrated decision thresholds on disk are bit-for-bit invariant.

Run the cryptographic model integrity audit separately:
```powershell
& "d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe" scripts/verify_phase5_5_integrity.py
```

Target manifest: [`reports/phase5/phase5_5_integrity_manifest.json`](file:///d:/Study/Unsupervised%20Learning/Project%20anti%202/reports/phase5/phase5_5_integrity_manifest.json).

---

## 5. How to Add Future Tests

When adding new tests to the project:

1. **Choose the Appropriate Directory**:
   - Algorithmic, data transformation, or module logic $\to$ `tests/unit/`
   - Inter-component pipelines or asynchronous services $\to$ `tests/integration/`
   - Adversarial security, integrity checks, or tampering proofs $\to$ `tests/security/`
   - OS-specific bindings, driver harnesses, or hardware compatibility $\to$ `tests/compatibility/`
   - Web pages, UI templates, or frontend assets $\to$ `tests/frontend/`

2. **File Naming Convention**:
   - Test files must follow the pattern `test_<descriptive_name>.py`.
   - Use standard `unittest.TestCase` classes.

3. **Path Handling**:
   - At the top of your test file, include the standard root path insertion:
     ```python
     import os
     import sys
     import unittest

     PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
     if PROJECT_ROOT not in sys.path:
         sys.path.insert(0, PROJECT_ROOT)
     ```

4. **Zero Model Drift Rule**:
   - Tests must never re-train or overwrite `.joblib` files in `models/`.
   - Always use temporary directories (`tempfile.mkdtemp()`) or in-memory mocks for test artifacts.
