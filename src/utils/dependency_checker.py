"""
src/utils/dependency_checker.py

Runtime Dependency and Environment Validation Utility
Wi-Fi Network Anomaly Detection System — SOC Platform (Phase 5.7)

Validates Python runtime and installed third-party libraries before startup.
Prevents unhandled ModuleNotFoundErrors and provides diagnostic instructions.
"""

import sys
import importlib
from typing import Dict, List, Tuple

MIN_PYTHON_VERSION = (3, 10)

REQUIRED_PACKAGES = {
    "flask": "Flask (Web Backend & REST API)",
    "werkzeug": "Werkzeug (WSGI Utilities)",
    "sklearn": "scikit-learn (Isolation Forest & Preprocessing)",
    "joblib": "joblib (Model Serialization & Deserialization)",
    "pandas": "pandas (Tabular Data & Feature Structuring)",
    "numpy": "numpy (Numerical Arrays & Tensor Operations)",
    "scapy": "scapy (802.11 & IP Packet Dissection & PCAP Replay)",
    "psutil": "psutil (Host Hardware & Memory Telemetry)",
}


def check_python_version() -> Tuple[bool, str]:
    """Verify host Python satisfies minimum version requirements."""
    curr = sys.version_info[:2]
    if curr < MIN_PYTHON_VERSION:
        return False, (
            f"Python {MIN_PYTHON_VERSION[0]}.{MIN_PYTHON_VERSION[1]}+ is required. "
            f"Detected: Python {curr[0]}.{curr[1]} ({sys.executable})."
        )
    return True, f"Python {curr[0]}.{curr[1]} OK."


def check_dependencies() -> Tuple[bool, List[str]]:
    """Verify all required runtime packages can be imported."""
    missing = []
    for pkg_name, description in REQUIRED_PACKAGES.items():
        try:
            importlib.import_module(pkg_name)
        except ImportError:
            missing.append(f"  - {pkg_name} ({description})")
    return len(missing) == 0, missing


def validate_environment_or_exit() -> None:
    """Validate environment prerequisites, exiting with diagnostic guide if failed."""
    py_ok, py_msg = check_python_version()
    if not py_ok:
        print(f"\n[!] Python Environment Error: {py_msg}", file=sys.stderr)
        sys.exit(1)

    deps_ok, missing = check_dependencies()
    if not deps_ok:
        print("\n" + "=" * 70, file=sys.stderr)
        print("[!] ERROR: Missing Required Runtime Dependencies", file=sys.stderr)
        print("=" * 70, file=sys.stderr)
        print("The following critical packages are not installed in the active environment:", file=sys.stderr)
        for m in missing:
            print(m, file=sys.stderr)
        print("\nPlease install all required dependencies by running:", file=sys.stderr)
        print("    pip install -r requirements.txt", file=sys.stderr)
        print(f"\nTarget Python Executable: {sys.executable}", file=sys.stderr)
        print("=" * 70 + "\n", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    validate_environment_or_exit()
    print("[✓] All runtime dependencies and environment checks passed successfully.")
