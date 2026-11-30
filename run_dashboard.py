"""
run_dashboard.py

Root launcher for Unified Wi-Fi Network Anomaly Detection System SOC Dashboard.
Runs Flask application on http://127.0.0.1:5000.
"""

import sys
import os
import subprocess

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

# Auto-detect virtual environment if required dependencies (like Flask) are missing
try:
    import flask
except ImportError:
    candidates = [
        os.path.join(os.path.dirname(os.path.abspath(__file__)), ".venv", "Scripts", "python.exe"),
        r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe",
    ]
    venv_py = next((p for p in candidates if os.path.isfile(p)), None)
    if venv_py and os.path.abspath(sys.executable).lower() != os.path.abspath(venv_py).lower():
        print(f"[*] Re-launching dashboard using project virtual environment:\n    {venv_py}")
        res = subprocess.call([venv_py] + sys.argv)
        sys.exit(res)
    else:
        print("[!] Error: 'flask' is not installed in the current Python environment.")
        print("    Please run using the project virtual environment:")
        print(r'    & "d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\.venv\Scripts\python.exe" run_dashboard.py')
        sys.exit(1)

from src.utils.dependency_checker import validate_environment_or_exit
from src.config import config
from src.dashboard.app import create_app

if __name__ == "__main__":
    validate_environment_or_exit()
    config.initialize()
    app = create_app()
    print("=" * 70)
    print("Wi-Fi Network Anomaly Detection SOC Dashboard (Phase 5)")
    print(f"Listening on: http://{config.api.host}:{config.api.port}")
    print("=" * 70)
    app.run(host=config.api.host, port=config.api.port, debug=config.api.debug, threaded=True)
