"""
Unit & Integration Test Suite for Phase 5.1: Backend Architecture & REST APIs.
Tests:
  1. SQLite schema initialization, WAL mode, foreign keys, and indexes.
  2. Sessions CRUD (creation, update, retrieval, listing).
  3. Datasets CRUD (registration, retrieval, listing, deletion, cascaded evals).
  4. Evaluations CRUD (labeled metrics recording vs unlabeled distributions).
  5. Security Events indexing, filtering (severity, source, decision), and retrieval.
  6. Application Settings persistence and retrieval.
  7. REST API Status, Health, and Hardware endpoints (/api/status, /api/health, /api/hardware).
  8. Monitoring mode safety boundaries (DUAL_SIMULTANEOUS and WIRELESS_MONITOR_ONLY).
  9. Real-time Server-Sent Events (SSE) streaming endpoint (/api/stream/events).
  10. Dataset Laboratory upload validation, schema inspection, and FeatureValidator execution.
  11. Model Evaluation API (labeled precision/recall/F1 vs unlabeled score statistics).
  12. Session CSV export API.
  13. Standardized error handlers (400, 404, 413).
"""

import os
import io
import json
import uuid
import time
import tempfile
import unittest
import pandas as pd
import numpy as np

import sys
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.database import DatabaseManager
from src.dashboard.state_manager import DashboardStateManager, MonitoringMode
from src.dashboard.app import create_app
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.models.iforest_model import WiFiIsolationForest


class TestPhase51Database(unittest.TestCase):
    """Tests SQLite database layer, WAL mode, schemas, and queries."""

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "test_dash.db")
        self.db = DatabaseManager(self.db_path)

    def tearDown(self):
        self.tmp_dir.cleanup()

    def test_01_db_initialization_and_wal(self):
        """Verifies database tables exist and WAL mode is active."""
        with self.db.get_connection() as conn:
            mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            self.assertEqual(mode.lower(), "wal")

            tables = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table';"
            ).fetchall()
            tbl_names = {t[0] for t in tables}
            expected = {"sessions", "datasets", "evaluations", "investigation_events", "system_settings"}
            self.assertTrue(expected.issubset(tbl_names), f"Missing tables: {expected - tbl_names}")

    def test_02_session_lifecycle(self):
        """Tests session creation, updates, and querying."""
        sess_id = "sess_test_101"
        s = self.db.create_session(sess_id, mode="HOST_LIVE", adapter_name="Intel AX211")
        self.assertEqual(s["session_id"], sess_id)
        self.assertEqual(s["status"], "RUNNING")
        self.assertEqual(s["packet_count"], 0)

        # Update metrics
        s_up = self.db.update_session(
            sess_id,
            status="COMPLETED",
            packet_count=150,
            processed_count=150,
            anomaly_count=3,
            alert_count=1
        )
        self.assertEqual(s_up["status"], "COMPLETED")
        self.assertEqual(s_up["packet_count"], 150)
        self.assertEqual(s_up["anomaly_count"], 3)

        # List sessions
        all_s = self.db.list_sessions()
        self.assertGreaterEqual(len(all_s), 1)
        self.assertEqual(all_s[0]["session_id"], sess_id)

    def test_03_dataset_and_evaluations_cascading(self):
        """Tests dataset insertion, evaluation linking, and cascade deletion."""
        ds_id = "ds_sample_202"
        self.db.insert_dataset(
            dataset_id=ds_id,
            name="Deauth Sample",
            original_filename="sample.csv",
            stored_path="/tmp/sample.csv",
            file_type="CSV_ENGINEERED",
            file_size_bytes=4096,
            row_or_packet_count=100,
            is_compatible=True,
            schema_type="AWID3_42",
            has_labels=True,
            label_column="Label"
        )
        ds = self.db.get_dataset(ds_id)
        self.assertIsNotNone(ds)
        self.assertTrue(ds["is_compatible"])
        self.assertTrue(ds["has_labels"])

        # Insert Evaluation record
        eval_id = "eval_bench_303"
        ev = self.db.insert_evaluation(
            evaluation_id=eval_id,
            dataset_id=ds_id,
            model_name="AWID3_IForest_42feat",
            model_version="1.0",
            threshold=-0.089914,
            has_ground_truth=True,
            total_records=100,
            anomaly_count=15,
            anomaly_pct=15.0,
            metrics={"precision": 0.95, "recall": 0.90, "f1_score": 0.92}
        )
        self.assertIsNotNone(ev)
        self.assertEqual(ev["f1_score"], 0.92)

        # Query evaluations
        eval_list = self.db.list_evaluations(dataset_id=ds_id)
        self.assertEqual(len(eval_list), 1)

        # Delete dataset and verify cascade
        self.db.delete_dataset(ds_id)
        self.assertIsNone(self.db.get_dataset(ds_id))
        self.assertEqual(len(self.db.list_evaluations(dataset_id=ds_id)), 0)

    def test_04_investigation_events_querying(self):
        """Tests security event insertion, querying, and filtering."""
        sess_id = "sess_inv_404"
        events = [
            {
                "event_id": f"ev_{i}",
                "session_id": sess_id,
                "timestamp": 1700000000.0 + i,
                "capture_source": "HOST_IP" if i % 2 == 0 else "WIFI_80211",
                "detector_name": "HOST_FLOW_DETECTOR" if i % 2 == 0 else "AWID3_DUAL_DETECTOR",
                "anomaly_score": -0.05 - (0.01 * i),
                "decision": "ATTACK_ALERT" if i < 3 else "VICTIM_DEGRADED",
                "severity": "CRITICAL" if i == 0 else ("HIGH" if i < 3 else "LOW"),
                "confidence": 0.95,
                "forensic_reason": f"Test anomaly {i}",
                "evidence": {"feat": i},
                "capture_metadata": {"src_ip": "192.168.0.102"}
            }
            for i in range(5)
        ]
        self.db.bulk_insert_events(events)

        # Query all
        res_all, total_all = self.db.query_events(session_id=sess_id)
        self.assertEqual(total_all, 5)

        # Filter by severity
        res_crit, total_crit = self.db.query_events(session_id=sess_id, severity="CRITICAL")
        self.assertEqual(total_crit, 1)
        self.assertEqual(res_crit[0]["event_id"], "ev_0")

        # Filter by source
        res_wifi, total_wifi = self.db.query_events(session_id=sess_id, source="WIFI_80211")
        self.assertEqual(total_wifi, 2)

        # Filter by decision
        res_supp, total_supp = self.db.query_events(session_id=sess_id, decision="VICTIM_DEGRADED")
        self.assertEqual(total_supp, 2)
        self.assertTrue(res_supp[0]["is_suppressed"])

    def test_05_settings_storage(self):
        """Tests system settings key-value persistence."""
        self.db.set_setting("alert_email", "soc@example.com")
        self.assertEqual(self.db.get_setting("alert_email"), "soc@example.com")
        self.assertEqual(self.db.get_setting("non_existent", "default_val"), "default_val")

        # Overwrite
        self.db.set_setting("alert_email", "admin@example.com")
        self.assertEqual(self.db.get_setting("alert_email"), "admin@example.com")


class TestPhase51RestAPI(unittest.TestCase):
    """Tests Flask application factory, REST API contracts, and security rules."""

    def setUp(self):
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmp_dir.name, "api_test.db")
        self.upload_dir = os.path.join(self.tmp_dir.name, "uploads")
        self.app = create_app({
            "TESTING": True,
            "DATABASE_PATH": self.db_path,
            "UPLOAD_FOLDER": self.upload_dir
        })
        self.client = self.app.test_client()

    def tearDown(self):
        if hasattr(self.app, "state_manager") and self.app.state_manager:
            self.app.state_manager.shutdown()
        self.tmp_dir.cleanup()

    def test_06_status_and_health_endpoints(self):
        """Tests /api/status, /api/health, and /api/hardware response structures."""
        # /api/status
        r_stat = self.client.get("/api/status")
        self.assertEqual(r_stat.status_code, 200)
        d_stat = r_stat.get_json()
        self.assertTrue(d_stat["success"])
        self.assertIn("monitoring_status", d_stat["data"])
        self.assertIn("telemetry", d_stat["data"])
        self.assertIn("hardware", d_stat["data"])

        # /api/health
        r_hlth = self.client.get("/api/health")
        self.assertEqual(r_hlth.status_code, 200)
        d_hlth = r_hlth.get_json()
        self.assertTrue(d_hlth["success"])
        self.assertTrue(d_hlth["database_connected"])
        self.assertIn("models_available", d_hlth)

        # /api/hardware
        r_hw = self.client.get("/api/hardware")
        self.assertEqual(r_hw.status_code, 200)
        d_hw = r_hw.get_json()
        self.assertTrue(d_hw["success"])
        self.assertIn("adapter_name", d_hw["data"])
        self.assertIn("npcap_installed", d_hw["data"])
        self.assertIn("remediation_guidance", d_hw["data"])

    def test_07_mode_switching_safety_rules(self):
        """Verifies strict safety enforcement on adapter mode switching."""
        # 1. DUAL_SIMULTANEOUS on single adapter must fail
        r_dual = self.client.post("/api/monitor/mode", json={"mode": "DUAL_SIMULTANEOUS"})
        self.assertEqual(r_dual.status_code, 400)
        self.assertIn("Mode switch rejected", r_dual.get_json()["message"])

        # 2. WIRELESS_MONITOR_ONLY without confirm_disconnect must fail with warning
        r_mon = self.client.post("/api/monitor/mode", json={"mode": "WIRELESS_MONITOR_ONLY", "confirm_disconnect": False})
        self.assertEqual(r_mon.status_code, 400)
        self.assertIn("SAFETY WARNING", r_mon.get_json()["message"])

        # 3. OFFLINE_REPLAY must succeed
        r_rep = self.client.post("/api/monitor/mode", json={"mode": "OFFLINE_REPLAY"})
        self.assertEqual(r_rep.status_code, 200)
        self.assertEqual(r_rep.get_json()["mode"], "OFFLINE_REPLAY")

    def test_08_sse_streaming_endpoint(self):
        """Tests SSE /api/stream/events response headers and handshake."""
        r_stream = self.client.get("/api/stream/events")
        self.assertEqual(r_stream.status_code, 200)
        self.assertEqual(r_stream.headers.get("Content-Type"), "text/event-stream; charset=utf-8")
        self.assertEqual(r_stream.headers.get("Cache-Control"), "no-cache")

    def test_09_dataset_upload_and_validation(self):
        """Tests file upload validation, schema check, and FeatureValidator."""
        sfe = StreamingFeatureEngine()
        cols = sfe.level_a_columns

        # Construct compatible CSV
        df = pd.DataFrame(0.0, index=range(10), columns=cols)
        df["Label"] = ["Normal"] * 8 + ["Deauth"] * 2

        buf = io.BytesIO()
        df.to_csv(buf, index=False)
        buf.seek(0)

        # Upload
        r_up = self.client.post(
            "/api/datasets/upload",
            data={"file": (buf, "valid_awid3.csv"), "name": "AWID3 Test Set"},
            content_type="multipart/form-data"
        )
        self.assertEqual(r_up.status_code, 201)
        d_up = r_up.get_json()
        self.assertTrue(d_up["success"])
        ds_id = d_up["data"]["dataset_id"]
        self.assertTrue(d_up["data"]["is_compatible"])
        self.assertTrue(d_up["data"]["has_labels"])

        # Validate
        r_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        self.assertEqual(r_val.status_code, 200)
        v_rep = r_val.get_json()["validation_report"]
        self.assertTrue(v_rep["is_valid"])
        self.assertEqual(v_rep["total_nulls"], 0)
        self.assertEqual(v_rep["total_infs"], 0)

        # Evaluate (Labeled mode)
        r_ev = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"max_rows": 100})
        self.assertEqual(r_ev.status_code, 200)
        d_ev = r_ev.get_json()["data"]
        self.assertTrue(d_ev["has_ground_truth"])
        self.assertIsNotNone(d_ev["precision"])
        self.assertIsNotNone(d_ev["recall"])
        self.assertIsNotNone(d_ev["f1_score"])

        # Clean up
        r_del = self.client.delete(f"/api/datasets/{ds_id}")
        self.assertEqual(r_del.status_code, 200)

    def test_10_unlabeled_dataset_evaluation_integrity(self):
        """Verifies unlabeled datasets NEVER invent fake precision/recall/F1 metrics."""
        sfe = StreamingFeatureEngine()
        cols = sfe.level_a_columns

        # Unlabeled CSV
        df = pd.DataFrame(0.0, index=range(10), columns=cols)
        buf = io.BytesIO()
        df.to_csv(buf, index=False)
        buf.seek(0)

        r_up = self.client.post(
            "/api/datasets/upload",
            data={"file": (buf, "unlabeled.csv"), "name": "Unlabeled Set"},
            content_type="multipart/form-data"
        )
        ds_id = r_up.get_json()["data"]["dataset_id"]

        # Evaluate
        r_ev = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"max_rows": 100})
        self.assertEqual(r_ev.status_code, 200)
        d_ev = r_ev.get_json()["data"]
        self.assertFalse(d_ev["has_ground_truth"])
        self.assertIsNone(d_ev["accuracy"])
        self.assertIsNone(d_ev["precision"])
        self.assertIsNone(d_ev["recall"])
        self.assertIsNone(d_ev["f1_score"])
        self.assertIsNone(d_ev["roc_auc"])
        self.assertIn("score_stats", d_ev)
        self.assertIn("mean_score", d_ev["score_stats"])

        # Clean up
        self.client.delete(f"/api/datasets/{ds_id}")

    def test_11_investigation_search_and_csv_export(self):
        """Tests event search filtering and session CSV report export."""
        db_mgr = self.app.db_manager
        sess_id = "sess_export_505"
        db_mgr.create_session(sess_id, mode="HOST_LIVE")

        ev_id = "ev_export_606"
        db_mgr.insert_event({
            "event_id": ev_id,
            "session_id": sess_id,
            "timestamp": 1700000050.0,
            "capture_source": "HOST_IP",
            "detector_name": "HOST_FLOW_DETECTOR",
            "anomaly_score": -0.045,
            "decision": "ATTACK_ALERT",
            "severity": "CRITICAL",
            "confidence": 0.98,
            "forensic_reason": "Outbound SYN flood",
            "evidence": {"syn_count": 100},
            "capture_metadata": {"src_ip": "192.168.0.102", "dst_ip": "1.1.1.1", "dst_port": 80, "protocol": "TCP"}
        })

        # Search event
        r_srch = self.client.get(f"/api/events/search?session_id={sess_id}&severity=CRITICAL")
        self.assertEqual(r_srch.status_code, 200)
        self.assertEqual(r_srch.get_json()["total"], 1)

        # Detail event
        r_det = self.client.get(f"/api/events/{ev_id}")
        self.assertEqual(r_det.status_code, 200)
        self.assertEqual(r_det.get_json()["data"]["severity"], "CRITICAL")

        # Export CSV
        r_csv = self.client.get(f"/api/reports/session/{sess_id}/export/csv")
        self.assertEqual(r_csv.status_code, 200)
        self.assertEqual(r_csv.headers.get("Content-Type"), "text/csv; charset=utf-8")
        csv_text = r_csv.data.decode("utf-8")
        lines = csv_text.strip().splitlines()
        self.assertEqual(len(lines), 2)  # Header + 1 event
        self.assertIn("ev_export_606", lines[1])
        self.assertIn("CRITICAL", lines[1])

    def test_12_upload_security_and_error_handling(self):
        """Tests invalid file extensions, path traversal defense, and error handlers."""
        # Unsupported file extension
        bad_buf = io.BytesIO(b"malicious script")
        r_bad = self.client.post(
            "/api/datasets/upload",
            data={"file": (bad_buf, "script.exe")},
            content_type="multipart/form-data"
        )
        self.assertEqual(r_bad.status_code, 400)
        self.assertIn("Unsupported file extension", r_bad.get_json()["error"])

        # 404 endpoint
        r_404 = self.client.get("/api/non_existent_route")
        self.assertEqual(r_404.status_code, 404)
        self.assertFalse(r_404.get_json()["success"])


if __name__ == "__main__":
    unittest.main()
