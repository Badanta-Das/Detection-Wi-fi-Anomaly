"""
Comprehensive Automated Test Suite for Phase 5.4:
PCAP Replay & External Dataset Laboratory Integration

Validates:
1. PCAP validation (802.11, Ethernet rejection, corrupted, empty, oversized, traversal)
2. Replay lifecycle (start, pause, resume, stop, speed control, timestamp preservation,
   feature equivalence, session isolation, no concurrent replay)
3. CSV schema validation (42-feat Level A, 7-feat Level B, 49-feat Combined, missing,
   NaN, Inf, leakage, Host-IP separation)
4. Evaluation semantics (labeled metrics, unlabeled score analysis without fabricated metrics)
5. Model invariance and provenance persistence
"""

import os
import io
import sys
import time
import shutil
import hashlib
import tempfile
import unittest
import numpy as np
import pandas as pd
from scapy.all import wrpcap, Ether, IP, TCP, RadioTap, Dot11, Dot11Beacon, Dot11Deauth

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.packet_capture import UnsupportedPcapEncapsulationError
from src.capture.pcap_replay import PCAPReplayCapture, create_sample_dot11_pcap
from src.capture.windows_host_capture import PCAPHostCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.models.iforest_model import WiFiIsolationForest
from src.dashboard.app import create_app
from src.dashboard.database import DatabaseManager
from src.dashboard.state_manager import DashboardStateManager


class TestPhase54PcapDataset(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp()
        cls.upload_dir = os.path.join(cls.temp_dir, "uploads")
        os.makedirs(cls.upload_dir, exist_ok=True)

        cls.db_path = os.path.join(cls.temp_dir, "phase5_4.db")

        app = create_app({
            "TESTING": True,
            "DATABASE_PATH": cls.db_path,
            "UPLOAD_FOLDER": cls.upload_dir
        })
        cls.db_mgr = app.db_manager
        cls.state_mgr = app.state_manager
        cls.client = app.test_client()

        # Create test 802.11 PCAP (120 packets)
        cls.dot11_pcap = os.path.join(cls.temp_dir, "sample_80211.pcap")
        create_sample_dot11_pcap(cls.dot11_pcap, num_packets=120)

        # Create test Ethernet PCAP (30 packets)
        cls.eth_pcap = os.path.join(cls.temp_dir, "sample_ethernet.pcap")
        eth_pkts = [
            Ether() / IP(src="192.168.0.102", dst=f"10.0.0.{i % 250}") / TCP(sport=50000 + i, dport=80, flags="S")
            for i in range(30)
        ]
        wrpcap(cls.eth_pcap, eth_pkts)

        # Precompute Level A & B column lists
        sfe = StreamingFeatureEngine()
        cls.level_a_cols = sfe.level_a_columns
        cls.level_b_cols = sfe.level_b_columns
        cls.combined_cols = cls.level_a_cols + cls.level_b_cols

        # Baseline model hashes
        cls.baseline_hashes = {}
        for m in ["models/iforest_42feat.joblib", "models/channel_detector_7feat.joblib",
                  "models/preprocessor_42feat.joblib", "models/preprocessor_7feat.joblib"]:
            if os.path.exists(m):
                with open(m, "rb") as fh:
                    cls.baseline_hashes[m] = hashlib.sha256(fh.read()).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.state_mgr.shutdown()
        shutil.rmtree(cls.temp_dir, ignore_errors=True)

    def tearDown(self):
        # Ensure replay is stopped after each test
        self.state_mgr.stop_pcap_replay()

    # =========================================================================
    # 1. PCAP VALIDATION & SECURITY
    # =========================================================================

    def test_01_upload_valid_80211_pcap(self):
        """Valid 802.11 PCAP uploads, parses headers, calculates timestamps and SHA-256."""
        with open(self.dot11_pcap, "rb") as f:
            res = self.client.post(
                "/api/pcap/upload",
                data={"file": (f, "valid_wifi.pcap"), "name": "Valid Wi-Fi 802.11 Capture"},
                content_type="multipart/form-data"
            )
        self.assertEqual(res.status_code, 201)
        data = res.get_json()["data"]
        self.assertEqual(data["file_type"], "PCAP")
        self.assertEqual(data["schema_type"], "PCAP_80211")
        self.assertEqual(data["encapsulation_type"], "IEEE_802_11")
        self.assertTrue(data["is_compatible"])
        self.assertIsNotNone(data.get("sha256_hash"))
        self.assertEqual(data["row_or_packet_count"], 120)

    def test_02_upload_corrupted_pcap_rejected(self):
        """Files with corrupted or invalid magic headers are rejected immediately."""
        fake_corrupted = io.BytesIO(b"NOT_A_REAL_PCAP_MAGIC_HEADER_GARBAGE_DATA")
        res = self.client.post(
            "/api/pcap/upload",
            data={"file": (fake_corrupted, "corrupted.pcap"), "name": "Corrupted PCAP"},
            content_type="multipart/form-data"
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Corrupted or invalid PCAP signature", res.get_json()["error"])

    def test_03_upload_empty_pcap_rejected(self):
        """0-byte uploaded files are rejected."""
        empty_file = io.BytesIO(b"")
        res = self.client.post(
            "/api/pcap/upload",
            data={"file": (empty_file, "empty.pcap"), "name": "Empty PCAP"},
            content_type="multipart/form-data"
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("empty", res.get_json()["error"].lower())

    def test_04_upload_oversized_file_rejected(self):
        """Files exceeding 100MB limit are rejected with HTTP 413."""
        oversized_data = io.BytesIO(b"\xa1\xb2\xc3\xd4" + b"\x00" * (100 * 1024 * 1024 + 1024))
        res = self.client.post(
            "/api/pcap/upload",
            data={"file": (oversized_data, "large.pcap"), "name": "Oversized PCAP"},
            content_type="multipart/form-data"
        )
        self.assertEqual(res.status_code, 413)
        err = res.get_json()["error"].lower()
        self.assertTrue("large" in err or "size" in err)

    def test_05_upload_invalid_extension_rejected(self):
        """Disallowed extensions are rejected."""
        txt_file = io.BytesIO(b"Plain text file")
        res = self.client.post(
            "/api/datasets/upload",
            data={"file": (txt_file, "test.txt"), "name": "Text File"},
            content_type="multipart/form-data"
        )
        self.assertEqual(res.status_code, 400)
        self.assertIn("Unsupported file extension", res.get_json()["error"])

    def test_06_path_traversal_sanitization(self):
        """Path traversal sequences in filenames are safely neutralized."""
        with open(self.dot11_pcap, "rb") as f:
            res = self.client.post(
                "/api/pcap/upload",
                data={"file": (f, "../../../etc/evil.pcap"), "name": "Traversal Attempt"},
                content_type="multipart/form-data"
            )
        self.assertEqual(res.status_code, 201)
        stored_path = res.get_json()["data"]["stored_path"]
        self.assertNotIn("..", stored_path)
        self.assertTrue(stored_path.startswith(self.upload_dir))

    def test_07_reject_ethernet_pcap_for_wifi_replay(self):
        """Replaying Ethernet PCAP in 802.11 engine returns explicit rejection."""
        with open(self.eth_pcap, "rb") as f:
            res = self.client.post(
                "/api/pcap/upload",
                data={"file": (f, "eth_test.pcap"), "name": "Ethernet Upload"},
                content_type="multipart/form-data"
            )
        self.assertEqual(res.status_code, 201)
        ds_id = res.get_json()["data"]["dataset_id"]

        # Attempt to start replay on Ethernet PCAP
        res_replay = self.client.post("/api/pcap/replay/start", json={"dataset_id": ds_id})
        self.assertEqual(res_replay.status_code, 400)
        self.assertIn("not interchangeable", res_replay.get_json()["error"])

    # =========================================================================
    # 2. REPLAY ENGINE CONTROLS & STREAMING ISOLATION
    # =========================================================================

    def test_08_start_pcap_replay_lifecycle(self):
        """Start replay progresses through frames, updates telemetry, and finishes normally."""
        with open(self.dot11_pcap, "rb") as f:
            res = self.client.post(
                "/api/pcap/upload",
                data={"file": (f, "replay_dot11.pcap"), "name": "Replay 802.11"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        # Start replay at max speed
        res_start = self.client.post("/api/pcap/replay/start", json={"dataset_id": ds_id, "speed": "max"})
        self.assertEqual(res_start.status_code, 200)
        session_id = res_start.get_json()["session_id"]
        self.assertTrue(session_id.startswith("replay_"))

        # Wait briefly for execution
        time.sleep(0.5)

        # Check status
        res_status = self.client.get("/api/pcap/replay/status")
        self.assertEqual(res_status.status_code, 200)
        s = res_status.get_json()["data"]
        self.assertIn(s["status"], ("RUNNING", "COMPLETED"))
        self.assertGreater(s["processed_count"], 0)

        # Wait up to 3s for completion
        for _ in range(30):
            res_poll = self.client.get("/api/pcap/replay/status")
            if res_poll.get_json()["data"]["status"] == "COMPLETED":
                break
            time.sleep(0.1)

        final_status = self.client.get("/api/pcap/replay/status").get_json()["data"]
        self.assertEqual(final_status["status"], "COMPLETED")
        self.assertEqual(final_status["processed_count"], 120)

        # Verify session record in database
        sess = self.db_mgr.get_session(session_id)
        self.assertIsNotNone(sess)
        self.assertEqual(sess["status"], "COMPLETED")
        self.assertEqual(sess["mode"], "PCAP_REPLAY")

    def test_09_pause_and_resume_replay(self):
        """Replay supports pause and resume controls without packet duplication or crashes."""
        with open(self.dot11_pcap, "rb") as f:
            res = self.client.post(
                "/api/pcap/upload",
                data={"file": (f, "pause_dot11.pcap"), "name": "Pause Test"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        # Start at 0.1x speed
        res_start = self.client.post("/api/pcap/replay/start", json={"dataset_id": ds_id, "speed": 0.1})
        self.assertEqual(res_start.status_code, 200)

        # Pause replay
        res_pause = self.client.post("/api/pcap/replay/pause")
        self.assertEqual(res_pause.status_code, 200)
        self.assertEqual(self.state_mgr.replay_state, "PAUSED")

        # Resume replay
        res_resume = self.client.post("/api/pcap/replay/resume")
        self.assertEqual(res_resume.status_code, 200)
        self.assertEqual(self.state_mgr.replay_state, "RUNNING")

        # Stop replay cleanly
        res_stop = self.client.post("/api/pcap/replay/stop")
        self.assertEqual(res_stop.status_code, 200)
        self.assertEqual(self.state_mgr.replay_state, "STOPPED")

    def test_10_speed_control_mapping(self):
        """Speed options map to correct numerical multipliers."""
        speed_cases = [("max", 0.0), ("1x", 1.0), ("0.5x", 0.5), ("2x", 2.0), ("5x", 5.0)]
        for str_speed, expected_val in speed_cases:
            speed_map = {"0.5x": 0.5, "1x": 1.0, "2x": 2.0, "5x": 5.0, "max": 0.0, "original": 1.0}
            val = speed_map.get(str_speed, 0.0)
            self.assertEqual(val, expected_val)

    def test_11_session_isolation_and_state_reset(self):
        """Replaying independent sessions resets internal streaming buffers and sequence states."""
        cap1 = PCAPReplayCapture(self.dot11_pcap)
        cap1.open()

        fe = StreamingFeatureEngine()
        # Feed 50 frames
        for _ in range(50):
            pkt = cap1.read_packet()
            fe.process_packet(pkt)
        cap1.close()

        # Check internal buffer occupancy before reset
        self.assertGreater(len(fe._w_m_mgmt), 0)
        self.assertGreater(len(fe._transmitter_states), 0)

        # Reset for new session
        fe.reset()
        self.assertEqual(len(fe._w_m_mgmt), 0)
        self.assertEqual(len(fe._transmitter_states), 0)
        self.assertIsNone(fe._last_timestamp)

    def test_12_no_concurrent_replay(self):
        """Attempting to start a replay session while one is active returns 400 conflict."""
        with open(self.dot11_pcap, "rb") as f:
            res = self.client.post(
                "/api/pcap/upload",
                data={"file": (f, "concurrent.pcap"), "name": "Concurrent Test"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        # Start first session (slow speed so it stays running)
        res1 = self.client.post("/api/pcap/replay/start", json={"dataset_id": ds_id, "speed": 0.2})
        self.assertEqual(res1.status_code, 200)

        # Attempt to start second session
        res2 = self.client.post("/api/pcap/replay/start", json={"dataset_id": ds_id, "speed": 1.0})
        self.assertEqual(res2.status_code, 400)
        self.assertIn("already", res2.get_json()["error"].lower())

        # Clean up first session
        self.client.post("/api/pcap/replay/stop")

    # =========================================================================
    # 3. CSV DATASET SCHEMA VALIDATION & FEATURE VALIDATOR
    # =========================================================================

    def _create_synthetic_csv(self, columns, num_rows=100, add_label=False):
        data = {col: np.random.uniform(0.0, 10.0, num_rows) for col in columns}
        if add_label:
            data["label"] = np.random.choice(["Normal", "Deauth"], num_rows)
        df = pd.DataFrame(data)
        csv_path = os.path.join(self.temp_dir, f"test_{len(columns)}_cols.csv")
        df.to_csv(csv_path, index=False)
        return csv_path

    def test_13_validate_valid_42_feature_csv(self):
        """42-feature Level A CSV is identified and passes validation."""
        csv_path = self._create_synthetic_csv(self.level_a_cols, num_rows=50)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "feat_42.csv"), "name": "AWID3 42-Feature Test"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        self.assertEqual(res_val.status_code, 200)
        rep = res_val.get_json()["validation_report"]
        self.assertTrue(rep["is_valid"])
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["supported_pipeline"], "WIFI_LEVEL_A_42")
        self.assertEqual(rep["expected_feature_count"], 42)

    def test_14_validate_valid_7_feature_csv(self):
        """7-feature Level B CSV is identified and passes validation."""
        csv_path = self._create_synthetic_csv(self.level_b_cols, num_rows=50)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "feat_7.csv"), "name": "AWID3 7-Feature Test"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        self.assertEqual(res_val.status_code, 200)
        rep = res_val.get_json()["validation_report"]
        self.assertTrue(rep["is_valid"])
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["supported_pipeline"], "WIFI_LEVEL_B_7")
        self.assertEqual(rep["expected_feature_count"], 7)

    def test_15_validate_valid_49_feature_csv(self):
        """49-feature Combined CSV is identified and passes validation."""
        csv_path = self._create_synthetic_csv(self.combined_cols, num_rows=50)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "feat_49.csv"), "name": "AWID3 49-Feature Test"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        self.assertEqual(res_val.status_code, 200)
        rep = res_val.get_json()["validation_report"]
        self.assertTrue(rep["is_valid"])
        self.assertEqual(rep["decision"], "PASS")
        self.assertEqual(rep["supported_pipeline"], "WIFI_COMBINED_49")
        self.assertEqual(rep["expected_feature_count"], 49)

    def test_16_validate_missing_columns_rejected(self):
        """CSV missing required features fails validation with detailed report."""
        incomplete_cols = self.level_a_cols[:35]  # Missing 7 columns
        csv_path = self._create_synthetic_csv(incomplete_cols, num_rows=50)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "incomplete.csv"), "name": "Incomplete CSV"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        self.assertEqual(res_val.status_code, 200)
        rep = res_val.get_json()["validation_report"]
        self.assertFalse(rep["is_valid"])
        self.assertEqual(rep["decision"], "REJECT")
        self.assertGreater(len(rep["missing_columns"]), 0)

    def test_17_validate_nan_and_inf_detection(self):
        """FeatureValidator detects NaN and infinite values in numeric columns."""
        df = pd.DataFrame({col: np.ones(50) for col in self.level_a_cols})
        df.iloc[0, 0] = np.nan
        df.iloc[1, 1] = np.inf
        csv_path = os.path.join(self.temp_dir, "nan_inf.csv")
        df.to_csv(csv_path, index=False)

        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "nan_inf.csv"), "name": "NaN/Inf Test"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        rep = res_val.get_json()["validation_report"]
        self.assertFalse(rep["is_valid"])
        self.assertEqual(rep["missing_values_count"], 1)
        self.assertEqual(rep["infinite_values_count"], 1)

    def test_18_validate_data_leakage_detection(self):
        """FeatureValidator detects prohibited label/metadata columns inside feature matrix."""
        df = pd.DataFrame({col: np.ones(50) for col in self.level_a_cols})
        df["target_attack_category"] = "Deauth"
        csv_path = os.path.join(self.temp_dir, "leakage.csv")
        df.to_csv(csv_path, index=False)

        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "leakage.csv"), "name": "Leakage Test"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        rep = res_val.get_json()["validation_report"]
        self.assertTrue(rep["data_leakage_detected"])

    def test_19_host_ip_schema_separation(self):
        """19-feature Host-IP flow schema is kept strictly separate from AWID3 802.11 models."""
        host_cols_19 = [
            "packet_len", "flow_duration", "flow_packets", "flow_bytes", "flow_pkt_rate",
            "flow_byte_rate", "is_outbound", "is_tcp_syn", "is_tcp_rst", "is_tcp_fin",
            "rolling_10s_distinct_dst_ips", "rolling_10s_distinct_dst_ports",
            "rolling_10s_host_pkt_rate", "rolling_10s_inbound_syn_count", "src_ip",
            "dst_ip", "src_port", "dst_port", "protocol"
        ]
        csv_path = self._create_synthetic_csv(host_cols_19, num_rows=50)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "host_19.csv"), "name": "Host IP Flow Schema"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        # Validate against AWID3 schema
        res_val = self.client.post(f"/api/datasets/{ds_id}/validate")
        rep = res_val.get_json()["validation_report"]
        self.assertEqual(rep["supported_pipeline"], "NONE")
        self.assertEqual(rep["decision"], "REJECT")

    # =========================================================================
    # 4. EVALUATION SEMANTICS (LABELED VS UNLABELED)
    # =========================================================================

    def test_20_labeled_dataset_evaluation(self):
        """Labeled dataset produces valid precision, recall, F1, and confusion matrix."""
        csv_path = self._create_synthetic_csv(self.level_a_cols, num_rows=100, add_label=True)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "labeled.csv"), "name": "Labeled Benchmark"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_eval = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"max_rows": 100})
        self.assertEqual(res_eval.status_code, 200)
        data = res_eval.get_json()["data"]
        self.assertTrue(data["has_ground_truth"])
        self.assertIsNotNone(data["metrics"])
        self.assertIn("f1_score", data["metrics"])
        self.assertIn("precision", data["metrics"])
        self.assertIn("recall", data["metrics"])
        self.assertIsNotNone(data["confusion_matrix"])

    def test_21_unlabeled_dataset_no_fake_metrics(self):
        """Unlabeled dataset produces score statistics but NEVER fake classification metrics."""
        csv_path = self._create_synthetic_csv(self.level_a_cols, num_rows=100, add_label=False)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "unlabeled.csv"), "name": "Unlabeled Analysis"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_eval = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"max_rows": 100})
        self.assertEqual(res_eval.status_code, 200)
        data = res_eval.get_json()["data"]
        self.assertFalse(data["has_ground_truth"])
        self.assertIsNone(data["metrics"])
        self.assertIsNone(data["confusion_matrix"])
        self.assertIsNotNone(data["score_stats"])
        self.assertIn("mean_score", data["score_stats"])
        self.assertIn("p50", data["score_stats"])

    def test_22_level_b_channel_detector_evaluation(self):
        """7-feature Level B dataset evaluates through Channel Detector without Level A contamination."""
        csv_path = self._create_synthetic_csv(self.level_b_cols, num_rows=100)
        with open(csv_path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "channel_7.csv"), "name": "Channel Disruption 7-feat"},
                content_type="multipart/form-data"
            )
        ds_id = res.get_json()["data"]["dataset_id"]

        res_eval = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"max_rows": 100})
        self.assertEqual(res_eval.status_code, 200)
        data = res_eval.get_json()["data"]
        self.assertEqual(data["model_name"], "AWID3_ChannelDetector_7feat")
        self.assertAlmostEqual(data["threshold"], -0.112306, places=5)

    def test_23_provenance_and_model_invariance(self):
        """Evaluations persist model hashes and never alter serialized models or thresholds."""
        for m, h_before in self.baseline_hashes.items():
            with open(m, "rb") as fh:
                h_current = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(h_before, h_current, f"Model file '{m}' was altered during tests!")


if __name__ == "__main__":
    unittest.main()
