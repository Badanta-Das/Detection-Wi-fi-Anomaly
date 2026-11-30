"""
Unit and Integration Tests for:
1. PCAP Encapsulation Rejection (Ethernet vs Raw 802.11)
2. Feature Equivalence between Replay and Streaming Ingestion
3. Dataset Integrity & Model Invariance (Zero retraining, invariant thresholds)
"""

import os
import sys
import tempfile
import hashlib
import unittest
import numpy as np
import pandas as pd
from scapy.all import wrpcap, Ether, IP, TCP, RadioTap, Dot11, Dot11Beacon, Dot11Deauth

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.packet_capture import UnsupportedPcapEncapsulationError, PacketRecord
from src.capture.pcap_replay import PCAPReplayCapture, create_sample_dot11_pcap
from src.capture.windows_host_capture import PCAPHostCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.models.iforest_model import WiFiIsolationForest
from src.dashboard.app import create_app
from src.dashboard.database import DatabaseManager
from src.dashboard.state_manager import DashboardStateManager


class TestPcapEncapsulationAndIntegrity(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp()
        cls.db_path = os.path.join(cls.temp_dir, "test_integrity.db")
        cls.db_mgr = DatabaseManager(cls.db_path)
        cls.db_mgr.init_db()

        cls.state_mgr = DashboardStateManager.get_instance(db_manager=cls.db_mgr, force_new=True)

        app = create_app({
            "TESTING": True,
            "DATABASE_PATH": cls.db_path,
            "UPLOAD_FOLDER": os.path.join(cls.temp_dir, "uploads")
        })
        app.config["STATE_MANAGER"] = cls.state_mgr
        app.config["DB_MANAGER"] = cls.db_mgr
        cls.client = app.test_client()

        # Create test Ethernet PCAP
        cls.eth_pcap = os.path.join(cls.temp_dir, "test_eth.pcap")
        eth_pkts = [
            Ether() / IP(src="192.168.0.102", dst=f"10.0.0.{i}") / TCP(sport=50000 + i, dport=80, flags="S")
            for i in range(25)
        ]
        wrpcap(cls.eth_pcap, eth_pkts)

        # Create test 802.11 PCAP
        cls.dot11_pcap = os.path.join(cls.temp_dir, "test_dot11.pcap")
        create_sample_dot11_pcap(cls.dot11_pcap, num_packets=100)

        # Record baseline model hashes
        cls.model_files = [
            "models/iforest_42feat.joblib",
            "models/channel_detector_7feat.joblib",
            "models/preprocessor_42feat.joblib",
            "models/preprocessor_7feat.joblib"
        ]
        cls.baseline_hashes = {}
        for f in cls.model_files:
            if os.path.exists(f):
                with open(f, "rb") as fh:
                    cls.baseline_hashes[f] = hashlib.sha256(fh.read()).hexdigest()

    # =========================================================================
    # 1. PCAP ENCAPSULATION REJECTION TESTS
    # =========================================================================

    def test_01_pcap_replay_capture_rejects_ethernet_pcap(self):
        """Ethernet PCAP must be rejected by 802.11 PCAPReplayCapture, not treated as compatible."""
        cap = PCAPReplayCapture(self.eth_pcap)
        with self.assertRaises(UnsupportedPcapEncapsulationError) as ctx:
            cap.open()
        
        self.assertIn("Unsupported PCAP encapsulation", str(ctx.exception))
        self.assertIn("Ethernet", str(ctx.exception))
        self.assertEqual(ctx.exception.detected_format, "ETHERNET")
        self.assertEqual(ctx.exception.expected_format, "IEEE_802_11")

    def test_02_pcap_host_capture_rejects_80211_pcap(self):
        """Raw 802.11 PCAP must be rejected by PCAPHostCapture, not treated as compatible."""
        cap = PCAPHostCapture(self.dot11_pcap)
        with self.assertRaises(UnsupportedPcapEncapsulationError) as ctx:
            cap.open()

        self.assertIn("Unsupported PCAP encapsulation", str(ctx.exception))
        self.assertIn("IEEE 802.11", str(ctx.exception))
        self.assertEqual(ctx.exception.detected_format, "IEEE_802_11")
        self.assertEqual(ctx.exception.expected_format, "ETHERNET")

    def test_03_compatible_pcaps_open_successfully(self):
        """Verify that matching PCAPs open and read correctly without false rejections."""
        # 802.11 PCAP into PCAPReplayCapture
        cap_dot11 = PCAPReplayCapture(self.dot11_pcap)
        cap_dot11.open()
        pkt1 = cap_dot11.read_packet()
        self.assertIsNotNone(pkt1)
        self.assertIsInstance(pkt1, PacketRecord)
        cap_dot11.close()

        # Ethernet PCAP into PCAPHostCapture
        cap_host = PCAPHostCapture(self.eth_pcap)
        cap_host.open()
        pkt2 = cap_host.read_packet()
        self.assertIsNotNone(pkt2)
        self.assertEqual(pkt2.src_ip, "192.168.0.102")
        cap_host.close()

    def test_04_dataset_inspector_identifies_encapsulation(self):
        """Dataset inspector must distinguish PCAP_80211 from PCAP_ETHERNET."""
        info_eth = self.state_mgr.inspect_dataset_file(self.eth_pcap, "test_eth.pcap")
        self.assertEqual(info_eth["encapsulation_type"], "ETHERNET")
        self.assertEqual(info_eth["schema_type"], "PCAP_ETHERNET")
        self.assertEqual(info_eth["compatible_pipeline"], "HOST_IP")
        self.assertFalse(info_eth["is_compatible_wifi_80211"])
        self.assertTrue(info_eth["is_compatible_host_ip"])

        info_dot11 = self.state_mgr.inspect_dataset_file(self.dot11_pcap, "test_dot11.pcap")
        self.assertEqual(info_dot11["encapsulation_type"], "IEEE_802_11")
        self.assertEqual(info_dot11["schema_type"], "PCAP_80211")
        self.assertEqual(info_dot11["compatible_pipeline"], "WIFI_80211")
        self.assertTrue(info_dot11["is_compatible_wifi_80211"])
        self.assertFalse(info_dot11["is_compatible_host_ip"])

    # =========================================================================
    # 2. FEATURE & SCORE EQUIVALENCE TESTS
    # =========================================================================

    def test_05_feature_and_score_equivalence_replay_vs_streaming(self):
        """
        Replaying supported 802.11 packets from a PCAP must produce exact equivalent
        features and continuous anomaly scores to direct streaming processing.
        """
        cap1 = PCAPReplayCapture(self.dot11_pcap)
        cap1.open()
        pkts = []
        while True:
            p = cap1.read_packet()
            if p is None:
                break
            pkts.append(p)
        cap1.close()

        self.assertGreater(len(pkts), 50)

        # Pass A: Streaming ingestion
        fe_stream = StreamingFeatureEngine()
        mr_stream = ModelRunner()
        mr_stream.initialize()

        feats_stream = []
        scores_stream = []
        for p in pkts:
            f42, f7, fd = fe_stream.process_packet(p)
            out = mr_stream.score_features(f42, f7, fd)
            feats_stream.append(f42)
            scores_stream.append(out["score_a"])

        # Pass B: PCAP Replay
        cap2 = PCAPReplayCapture(self.dot11_pcap)
        cap2.open()
        fe_replay = StreamingFeatureEngine()
        mr_replay = ModelRunner()
        mr_replay.initialize()

        feats_replay = []
        scores_replay = []
        while True:
            p = cap2.read_packet()
            if p is None:
                break
            f42, f7, fd = fe_replay.process_packet(p)
            out = mr_replay.score_features(f42, f7, fd)
            feats_replay.append(f42)
            scores_replay.append(out["score_a"])
        cap2.close()

        # Validate counts
        self.assertEqual(len(feats_stream), len(feats_replay))

        # Check maximum absolute difference
        max_feat_diff = np.max(np.abs(np.array(feats_stream) - np.array(feats_replay)))
        max_score_diff = np.max(np.abs(np.array(scores_stream) - np.array(scores_replay)))

        self.assertEqual(max_feat_diff, 0.0, f"Features differ between replay and stream: {max_feat_diff}")
        self.assertEqual(max_score_diff, 0.0, f"Scores differ between replay and stream: {max_score_diff}")

    # =========================================================================
    # 3. DATASET INTEGRITY & MODEL INVARIANCE TESTS
    # =========================================================================

    def test_06_api_eval_rejects_ethernet_pcap_for_wifi_model(self):
        """API must reject evaluating an Ethernet PCAP against the 802.11 AWID3 model."""
        with open(self.eth_pcap, "rb") as f:
            r = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "test_eth.pcap"), "name": "Ethernet Upload Test"},
                content_type="multipart/form-data"
            )
        self.assertEqual(r.status_code, 201)
        ds_id = r.get_json()["data"]["dataset_id"]

        # Attempt to evaluate Ethernet PCAP
        r_eval = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"max_rows": 100})
        self.assertEqual(r_eval.status_code, 400)
        data = r_eval.get_json()
        self.assertFalse(data["success"])
        self.assertIn("not interchangeable", data["error"])

    def test_07_model_invariance_and_threshold_integrity(self):
        """
        Uploading datasets and running evaluations must NEVER modify model files on disk
        or change calibrated thresholds.
        """
        # Load model threshold before
        model_before = WiFiIsolationForest.load("models/iforest_42feat.joblib")
        thresh_before = float(model_before.threshold)

        # Upload and evaluate 802.11 PCAP
        with open(self.dot11_pcap, "rb") as f:
            r = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "test_dot11.pcap"), "name": "Dot11 Upload Test"},
                content_type="multipart/form-data"
            )
        self.assertEqual(r.status_code, 201)
        ds_id = r.get_json()["data"]["dataset_id"]

        r_eval = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"max_rows": 50})
        self.assertEqual(r_eval.status_code, 200)

        # Check threshold after
        model_after = WiFiIsolationForest.load("models/iforest_42feat.joblib")
        thresh_after = float(model_after.threshold)
        self.assertEqual(thresh_before, thresh_after)
        self.assertAlmostEqual(thresh_after, -0.089914, places=6)

        # Verify SHA-256 hashes of all model and preprocessor artifacts remain 100.0% unchanged
        for f, h_before in self.baseline_hashes.items():
            with open(f, "rb") as fh:
                h_after = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(h_before, h_after, f"Model file '{f}' was modified! Hash mismatch.")


if __name__ == "__main__":
    unittest.main()
