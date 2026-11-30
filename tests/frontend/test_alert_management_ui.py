"""
Frontend & Integration Test Suite for Phase 5.9.1 Stage C: SOC Alert Management UI.

Verifies:
  1. Sidebar navigation entry for Alert Management exists with data-page="alert-management".
  2. Page view container #page-alert-management exists in rendered dashboard DOM.
  3. Operational Queue Scope Banner is rendered with ATTACK_ALERT vs VICTIM_DEGRADED/UNCERTAIN policy explanation.
  4. All KPI metric elements and severity distribution strip counters exist.
  5. Alert queue table, search, filter dropdowns, and pagination controls are present.
  6. Multi-tab slide-out alert detail drawer and all 7 tab buttons & panes exist.
  7. Lifecycle triage container, closed info box, and error container exist.
  8. Notes container and versioned note creation form exist, with strictly NO deletion controls.
  9. Manual severity override form and LOW manual downgrade disclaimer are present.
  10. Forensic investigation escalation form and linked investigation containers exist.
  11. Frontend static assets (alert_management.js, components.css drawer/timeline styles) load with HTTP 200.
  12. Analyst ownership display roster notice (no RBAC/auth in local laboratory mode) is present.
"""

import os
import unittest
import tempfile
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.app import create_app


class TestPhase591AlertManagementUI(unittest.TestCase):
    """Tests DOM elements, template structure, and asset delivery for Alert Management."""

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "alert_ui_test.db")
        self.app = create_app({
            "TESTING": True,
            "DATABASE_PATH": self.db_path
        })
        self.client = self.app.test_client()

    def tearDown(self):
        if hasattr(self.app, "state_manager") and self.app.state_manager:
            self.app.state_manager.shutdown()
        self.tmp_dir.cleanup()

    def test_01_sidebar_navigation_entry_present(self):
        """Verifies sidebar navigation includes the Alert Management link."""
        res = self.client.get("/")
        self.assertEqual(res.status_code, 200)
        html = res.data.decode("utf-8")

        self.assertIn('data-page="alert-management"', html)
        self.assertIn('href="#/alert-management"', html)
        self.assertIn("Alert Management", html)

    def test_02_page_container_present(self):
        """Verifies #page-alert-management page-view container is in the dashboard DOM."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")
        self.assertIn('id="page-alert-management"', html)
        self.assertIn('class="page-view"', html)

    def test_03_operational_queue_scope_banner_present(self):
        """Verifies operational banner distinguishing ATTACK_ALERT from VICTIM_DEGRADED/UNCERTAIN."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn("Operational Security Alert Queue", html)
        self.assertIn("ATTACK_ALERT", html)
        self.assertIn("VICTIM_DEGRADED", html)
        self.assertIn("UNCERTAIN", html)
        self.assertIn('id="alert-btn-refresh"', html)
        self.assertIn('id="alert-btn-backfill"', html)

    def test_04_kpi_overview_metrics_present(self):
        """Verifies all KPI metric counters and severity distribution strip elements exist."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        kpi_ids = [
            "alert-kpi-total",
            "alert-kpi-new",
            "alert-kpi-acknowledged",
            "alert-kpi-investigating",
            "alert-kpi-resolved",
            "alert-kpi-dismissed",
            "alert-kpi-unassigned",
            "alert-dist-critical",
            "alert-dist-high",
            "alert-dist-medium",
            "alert-dist-low",
            "alert-dist-info"
        ]

        for kpi in kpi_ids:
            self.assertIn(f'id="{kpi}"', html, f"KPI element '{kpi}' missing from DOM.")

    def test_05_queue_table_and_filter_controls_present(self):
        """Verifies alert queue table structure, search, filters, and pagination controls exist."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        expected_ids = [
            "alert-filter-search",
            "alert-filter-status",
            "alert-filter-severity",
            "alert-filter-assignee",
            "alert-sort-order",
            "alert-queue-loading",
            "alert-queue-error",
            "alert-queue-empty",
            "alert-queue-table-wrap",
            "alert-queue-table-body",
            "alert-page-start",
            "alert-page-end",
            "alert-page-total",
            "alert-page-size",
            "alert-btn-prev",
            "alert-btn-next",
            "alert-page-current"
        ]

        for eid in expected_ids:
            self.assertIn(f'id="{eid}"', html, f"Queue element '{eid}' missing from DOM.")

    def test_06_detail_drawer_and_tabs_present(self):
        """Verifies slide-out drawer, backdrop, and all 7 tab buttons & panes exist."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="alert-detail-drawer"', html)
        self.assertIn('id="alert-drawer-backdrop"', html)
        self.assertIn('id="alert-drawer-close"', html)
        self.assertIn('id="alert-drawer-id"', html)
        self.assertIn('id="alert-drawer-event-id"', html)

        expected_tabs = [
            "overview",
            "lifecycle",
            "assignment",
            "severity",
            "notes",
            "history",
            "escalation"
        ]

        for tab in expected_tabs:
            self.assertIn(f'data-tab="{tab}"', html, f"Tab button for '{tab}' missing.")
            self.assertIn(f'id="alert-tab-pane-{tab}"', html, f"Tab pane for '{tab}' missing.")

    def test_07_lifecycle_controls_present(self):
        """Verifies lifecycle transition containers exist."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="alert-lifecycle-buttons"', html)
        self.assertIn('id="alert-closed-info"', html)
        self.assertIn('id="alert-lifecycle-error"', html)

    def test_08_notes_controls_and_immutability(self):
        """Verifies versioned notes form exists and strictly lacks deletion controls."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="alert-new-note-content"', html)
        self.assertIn('id="alert-new-note-pinned"', html)
        self.assertIn('id="alert-btn-save-note"', html)
        self.assertIn('id="alert-notes-list"', html)

        # Immutability verification: NO delete note buttons or controls anywhere in template
        self.assertNotIn("delete-note", html)
        self.assertNotIn("alert-btn-delete-note", html)

    def test_09_severity_override_and_low_disclaimer(self):
        """Verifies manual severity override controls and LOW downgrade notice."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="alert-override-select"', html)
        self.assertIn('id="alert-override-reason"', html)
        self.assertIn('id="alert-btn-do-override"', html)
        self.assertIn("LOW severity", html)
        self.assertIn("manual downgrade", html)

    def test_10_investigation_escalation_elements(self):
        """Verifies forensic escalation linking and form elements exist."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")

        self.assertIn('id="alert-escalation-linked"', html)
        self.assertIn('id="alert-linked-inv-id"', html)
        self.assertIn('id="alert-btn-open-investigation"', html)
        self.assertIn('id="alert-escalation-form"', html)
        self.assertIn('id="alert-esc-title"', html)
        self.assertIn('id="alert-esc-desc"', html)
        self.assertIn('id="alert-btn-do-escalate"', html)

    def test_11_static_assets_serve_successfully(self):
        """Verifies alert_management.js and components.css serve with HTTP 200 and required content."""
        js_res = self.client.get("/static/js/pages/alert_management.js")
        self.assertEqual(js_res.status_code, 200)
        js_content = js_res.data.decode("utf-8")
        self.assertIn("AlertManagementPage", js_content)
        self.assertIn("registerPageModule", js_content)

        css_res = self.client.get("/static/css/components.css")
        self.assertEqual(css_res.status_code, 200)
        css_content = css_res.data.decode("utf-8")
        self.assertIn(".detail-drawer", css_content)
        self.assertIn(".timeline-container", css_content)

    def test_12_analyst_ownership_disclaimer_present(self):
        """Verifies display roster disclaimer is present in HTML and JS."""
        res = self.client.get("/")
        html = res.data.decode("utf-8")
        self.assertIn("Self-reported display roster", html)
        self.assertIn("Does not enforce authenticated role-based access control (RBAC)", html)


if __name__ == "__main__":
    unittest.main()
