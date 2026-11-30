"""
Unit & Integration Test Suite for Phase 5.2: Cybersecurity Dashboard Frontend.
Verifies:
  1. Root endpoint / renders dashboard HTML with status 200.
  2. All 11 navigation pages exist in the DOM with correct container IDs.
  3. All CSS and JS static assets load with status 200.
  4. Topbar telemetry and status indicators exist.
  5. Chart canvas elements are properly registered.
  6. Dataset Laboratory upload dropzone and action buttons exist.
  7. Model Evaluation sections (labeled metrics vs unlabeled score stats) exist.
  8. Anomaly Investigation search form, pagination controls, and table exist.
  9. Hardware limitation notice for built-in Intel AX211 is accurately present.
  10. Static asset integrity and non-empty responses.
"""

import os
import unittest
import tempfile
import sys
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.app import create_app


class TestPhase52Frontend(unittest.TestCase):
    """Tests frontend rendering, DOM structure, and asset delivery."""

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "ui_test.db")
        self.app = create_app({
            "TESTING": True,
            "DATABASE_PATH": self.db_path
        })
        self.client = self.app.test_client()

    def tearDown(self):
        if hasattr(self.app, "state_manager") and self.app.state_manager:
            self.app.state_manager.shutdown()
        self.tmp_dir.cleanup()

    def test_01_root_renders_dashboard_html(self):
        """Verifies GET / returns HTTP 200 and renders HTML dashboard."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        self.assertIn("text/html", res.headers.get("Content-Type", ""))
        html = res.data.decode("utf-8")
        self.assertIn("AWID3 SOC MONITOR", html)
        self.assertIn("v5.0-SOC", html)

    def test_02_all_eleven_navigation_views_present(self):
        """Verifies all 10 visible page views exist and Wi-Fi monitoring is hidden."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        expected_pages = [
            "page-overview",
            "page-live-monitoring",
            "page-pcap-analysis",
            "page-dataset-laboratory",
            "page-model-evaluation",
            "page-anomaly-investigation",
            "page-traffic-analytics",
            "page-reports",
            "page-system-health",
            "page-settings"
        ]

        for p in expected_pages:
            self.assertIn(f'id="{p}"', html, f"Page view '{p}' missing from dashboard HTML.")

        # Verify Wi-Fi Monitoring is completely hidden from DOM and sidebar
        self.assertNotIn('id="page-wifi-monitoring"', html, "Wi-Fi monitoring view container must not be rendered.")
        self.assertNotIn('data-page="wifi-monitoring"', html, "Wi-Fi monitoring nav-item must not be in sidebar.")
        self.assertNotIn('href="#/wifi-monitoring"', html, "Wi-Fi monitoring link must not be present.")

    def test_03_all_static_assets_serve_successfully(self):
        """Verifies all CSS and JS bundles are served with HTTP 200."""
        assets = [
            "/static/css/main.css",
            "/static/css/components.css",
            "/static/css/dashboard.css",
            "/static/js/chart.min.js",
            "/static/js/charts.js",
            "/static/js/api.js",
            "/static/js/components.js",
            "/static/js/navigation.js",
            "/static/js/app.js",
            "/static/js/pages/overview.js",
            "/static/js/pages/live_monitoring.js",
            "/static/js/pages/wifi_monitoring.js",
            "/static/js/pages/pcap_analysis.js",
            "/static/js/pages/dataset_laboratory.js",
            "/static/js/pages/model_evaluation.js",
            "/static/js/pages/anomaly_investigation.js",
            "/static/js/pages/traffic_analytics.js",
            "/static/js/pages/reports.js",
            "/static/js/pages/system_health.js",
            "/static/js/pages/settings.js"
        ]

        for a in assets:
            r = self.client.get(a)
            self.assertEqual(r.status_code, 200, f"Asset '{a}' failed to load (HTTP {r.status_code}).")
            self.assertGreater(len(r.data), 0, f"Asset '{a}' is empty.")

    def test_04_topbar_and_navigation_elements(self):
        """Verifies presence of sidebar toggle, stream indicator, breadcrumb, and clock."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="sidebar-toggle"', html)
        self.assertIn('id="topbar-stream-indicator"', html)
        self.assertIn('id="topbar-monitor-status"', html)
        self.assertIn('id="topbar-capture-source"', html)
        self.assertIn('id="topbar-clock"', html)
        self.assertIn('id="breadcrumb-page-name"', html)

    def test_05_chart_canvases_exist(self):
        """Verifies chart canvas elements for all visual pages."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        expected_canvases = [
            "overview-traffic-chart",
            "overview-severity-chart",
            "overview-protocol-chart",
            "live-pps-chart",
            "eval-per-attack-chart",
            "analytics-rate-chart",
            "analytics-proto-chart"
        ]

        for c in expected_canvases:
            self.assertIn(f'id="{c}"', html, f"Chart canvas '{c}' missing from template.")

    def test_06_hardware_limitation_truthfulness(self):
        """Verifies hardware boundary notice for built-in Intel AX211."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn("Intel(R) Wi-Fi 6E AX211 160MHz", html)
        self.assertIn("does not support raw 802.11 monitor mode", html)
        self.assertIn("Offline 802.11 PCAP replay", html)

    def test_07_model_evaluation_sections(self):
        """Verifies labeled metrics and unlabeled score distribution sections exist."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="eval-labeled-section"', html)
        self.assertIn('id="eval-unlabeled-section"', html)
        self.assertIn('id="eval-runs-select"', html)
        self.assertIn('id="eval-metric-precision"', html)
        self.assertIn('id="eval-metric-recall"', html)
        self.assertIn('id="eval-metric-f1"', html)
        self.assertIn('id="cm-tp"', html)
        self.assertIn('id="eval-unlabeled-mean"', html)

    def test_08_dataset_laboratory_elements(self):
        """Verifies dataset dropzone, file input, and table containers exist."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="dataset-dropzone"', html)
        self.assertIn('id="dataset-file-input"', html)
        self.assertIn('id="datasets-list-tbody"', html)

    def test_09_investigation_search_controls(self):
        """Verifies investigation search form, filters, and pagination controls."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="investigation-filter-form"', html)
        self.assertIn('id="inv-source-filter"', html)
        self.assertIn('id="inv-severity-filter"', html)
        self.assertIn('id="inv-decision-filter"', html)
        self.assertIn('id="inv-prev-btn"', html)
        self.assertIn('id="inv-next-btn"', html)
        self.assertIn('id="investigation-events-tbody"', html)


if __name__ == "__main__":
    unittest.main()
