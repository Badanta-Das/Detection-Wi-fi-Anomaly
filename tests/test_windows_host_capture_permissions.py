"""
Bridge runner for test_windows_host_capture_permissions.py
Imports and runs all 10 unit and integration tests from tests/compatibility/test_windows_host_capture_permissions.py
"""

import os
import sys
import unittest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from tests.compatibility.test_windows_host_capture_permissions import TestWindowsHostCapturePermissions

if __name__ == "__main__":
    unittest.main()
