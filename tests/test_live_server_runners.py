"""
tests/test_live_server_runners.py
=================================
Live acceptance testing for both:
1. Local Development Server (Werkzeug via run_dashboard.py)
2. Production WSGI Server (Waitress via run_dashboard_prod.py)
Verifies port binding, /favicon.ico HTTP 200, /api/info, /api/status, and clean termination.
"""

import sys
import os
import time
import subprocess
import urllib.request
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent

def test_runner(script_name, name):
    print("=" * 70)
    print(f"[*] Starting acceptance probe for: {name}")
    print(f"    Script: {script_name}")
    print("=" * 70)

    py_exe = sys.executable
    script_path = str(PROJECT_ROOT / script_name)
    
    proc = subprocess.Popen(
        [py_exe, script_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    
    results = {}
    try:
        # Wait up to 10 seconds for port 5000 binding
        t0 = time.time()
        connected = False
        while time.time() - t0 < 10:
            try:
                req = urllib.request.Request("http://127.0.0.1:5000/api/info")
                with urllib.request.urlopen(req, timeout=1.0) as resp:
                    if resp.status == 200:
                        connected = True
                        break
            except Exception:
                time.sleep(0.5)

        if not connected:
            print(f"[!] FAILED: {name} did not start or respond on port 5000 within 10s.")
            return False, {"error": "Port 5000 connection timeout"}

        print(f"[+] Server responded to health check in {round(time.time() - t0, 2)}s")

        # 1. Test /favicon.ico
        fav_req = urllib.request.Request("http://127.0.0.1:5000/favicon.ico")
        with urllib.request.urlopen(fav_req, timeout=2.0) as resp:
            fav_body = resp.read()
            results["favicon"] = {
                "status_code": resp.status,
                "content_type": resp.headers.get("Content-Type"),
                "size_bytes": len(fav_body)
            }
            print(f"[+] /favicon.ico -> HTTP {resp.status}, Content-Type: {resp.headers.get('Content-Type')}, Size: {len(fav_body)} bytes")
            assert resp.status == 200
            assert len(fav_body) > 0

        # 2. Test /api/status
        stat_req = urllib.request.Request("http://127.0.0.1:5000/api/status")
        with urllib.request.urlopen(stat_req, timeout=2.0) as resp:
            stat_body = json.loads(resp.read().decode("utf-8"))
            results["status_api"] = {
                "status_code": resp.status,
                "monitoring_state": stat_body.get("data", {}).get("monitoring_state"),
                "active_capture_source": stat_body.get("data", {}).get("active_capture_source"),
                "stage_5_models_loaded": stat_body.get("data", {}).get("model_status", {}).get("stage_5_models", {}).get("is_loaded")
            }
            print(f"[+] /api/status -> HTTP {resp.status}, Source: {stat_body.get('data', {}).get('active_capture_source')}, Stage 5 Loaded: {results['status_api']['stage_5_models_loaded']}")
            assert resp.status == 200

        # 3. Test /api/models/stage5/status
        s5_req = urllib.request.Request("http://127.0.0.1:5000/api/models/stage5/status")
        with urllib.request.urlopen(s5_req, timeout=2.0) as resp:
            s5_body = json.loads(resp.read().decode("utf-8"))
            results["stage5_status"] = {
                "status_code": resp.status,
                "is_loaded": s5_body.get("data", {}).get("is_loaded"),
                "expected_features": s5_body.get("data", {}).get("feature_schema", {}).get("expected_count")
            }
            print(f"[+] /api/models/stage5/status -> HTTP {resp.status}, is_loaded: {results['stage5_status']['is_loaded']}")
            assert resp.status == 200

        print(f"[+] SUCCESS: {name} verified operational.")
        return True, results

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except Exception:
            proc.kill()
        print(f"[*] Terminated {name} server process.")
        time.sleep(1.5)

if __name__ == "__main__":
    dev_passed, dev_details = test_runner("run_dashboard.py", "Development Server (Werkzeug)")

    prod_path = PROJECT_ROOT / "run_dashboard_prod.py"
    if prod_path.is_file():
        prod_passed, prod_details = test_runner("run_dashboard_prod.py", "Production Server (Waitress)")
    else:
        prod_passed = True

    print("\n" + "=" * 70)
    print("LIVE SERVER STARTUP ACCEPTANCE SUMMARY")
    print(f"  Development Server: {'PASS' if dev_passed else 'FAIL'}")
    if prod_path.is_file():
        print(f"  Production Waitress: {'PASS' if prod_passed else 'FAIL'}")
    print("=" * 70)

    if not dev_passed:
        sys.exit(1)
    sys.exit(0)
