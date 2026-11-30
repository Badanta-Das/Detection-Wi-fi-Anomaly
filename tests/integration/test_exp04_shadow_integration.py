"""
Phase 5.8.4: EXP-04 Controlled Integration & Shadow Evaluation Test Suite
========================================================================
Verifies the integration, schema protection, and shadow evaluation of the EXP-04 candidate detector:
1. AWID3 evaluation capture benchmark.
2. PCAP replay shadow execution.
3. Dataset Lab evaluation API integration.
4. Repeated model loading & memory stability.
5. Invalid feature schema rejection (42 features, missing features, order mismatch).
6. Missing model artifacts handling.
7. Model hash mismatch detection.
8. Concurrent baseline and candidate inference.

Test Category: integration
"""

import os
import sys
import time
import tempfile
import unittest
import threading
import numpy as np
import pandas as pd
import joblib

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from src.features.exp04_schema import (
    EXP04_36_FEATURES,
    EXP04_PRUNED_FEATURES,
    EXP04SchemaValidator,
    EXP04SchemaError,
    EXP04ExtraFeaturesError,
    EXP04MissingFeaturesError,
    EXP04OrderingError
)
from src.inference.experimental_model_runner import (
    EXP04ModelRunner,
    ArtifactIntegrityError,
    CANDIDATE_THRESHOLD
)
from src.inference.experimental_pipeline_registry import (
    ExperimentalPipelineRegistry,
    ShadowScoringResult
)
from src.inference.model_runner import ModelRunner
from src.dashboard.app import create_app
from src.dashboard.database import DatabaseManager
from src.data.dataset_loader import AWID3DatasetLoader
from src.models.channel_detector import CHANNEL_7_FEATURES
from src.capture.packet_capture import PacketRecord


class TestEXP04ShadowIntegration(unittest.TestCase):
    """Controlled integration test suite for EXP-04 candidate detector."""

    @classmethod
    def setUpClass(cls):
        cls.data_root = os.path.abspath("data/processed")
        cls.loader = AWID3DatasetLoader(cls.data_root)

        cls.app = create_app()
        cls.client = cls.app.test_client()

        # Temporary database for test isolation
        cls.temp_db_fd, cls.temp_db_path = tempfile.mkstemp(suffix=".db")
        os.close(cls.temp_db_fd)
        cls.db_mgr = DatabaseManager(cls.temp_db_path)

        # Initialize runners
        cls.exp04_runner = EXP04ModelRunner()
        cls.exp04_runner.initialize()

        cls.prod_runner = ModelRunner()
        cls.prod_runner.initialize()

        cls.registry = ExperimentalPipelineRegistry(
            prod_runner=cls.prod_runner,
            exp04_runner=cls.exp04_runner
        )
        cls.registry.initialize()

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.temp_db_path):
            try:
                os.remove(cls.temp_db_path)
            except Exception:
                pass

    # -------------------------------------------------------------------------
    # TEST 1: AWID3 EVALUATION CAPTURE BENCHMARK
    # -------------------------------------------------------------------------
    def test_01_awid3_evaluation_benchmark(self):
        """Test scoring on an actual AWID3 capture file using the 36-feature schema."""
        df_raw, y_raw = self.loader.load_single_split("1.Deauth", "Deauth_30", nrows=2000)

        cols_42 = [c for c in self.loader.expected_features if c not in CHANNEL_7_FEATURES]
        df_36 = EXP04SchemaValidator.extract_from_42_features(df_raw[cols_42])

        self.assertEqual(len(df_36.columns), 36)
        self.assertEqual(list(df_36.columns), EXP04_36_FEATURES)

        scores, preds, meta = self.exp04_runner.score_batch(df_36)
        self.assertEqual(len(scores), 2000)
        self.assertEqual(len(preds), 2000)
        self.assertIn("throughput_pps", meta)
        self.assertGreater(meta["throughput_pps"], 10000.0)

        # Verify candidate threshold consistency
        expected_preds = (scores >= CANDIDATE_THRESHOLD).astype(int)
        np.testing.assert_array_equal(preds, expected_preds)

    # -------------------------------------------------------------------------
    # TEST 2: PCAP REPLAY SHADOW EXECUTION
    # -------------------------------------------------------------------------
    def test_02_pcap_replay_shadow_mode(self):
        """Test concurrent production and shadow scoring on simulated packet streaming."""
        f42 = np.zeros(42, dtype=np.float64)
        f7 = np.zeros(7, dtype=np.float64)
        fdict = {name: 0.0 for name in self.loader.expected_features}
        fdict["frame_len"] = 128.0
        fdict["is_data"] = 1.0

        pkt = PacketRecord(
            timestamp=time.time(),
            frame_len=128,
            fc_type=2,
            fc_subtype=0,
            seq=101.0,
            ta="00:11:22:33:44:55"
        )

        prod_event, shadow_rec = self.registry.execute_shadow_scoring(
            feat_42_arr=f42,
            feat_7_arr=f7,
            feat_dict=fdict,
            packet_id=1,
            pkt_record=pkt,
            capture_source="pcap_replay_test"
        )

        # Production event must be valid and authoritative
        self.assertIsNotNone(prod_event)
        self.assertIn(prod_event.arbitration_decision, ["NORMAL", "ATTACK_VECTOR", "VICTIM_DEGRADED", "UNCERTAIN"])

        # Shadow record must be populated independently
        self.assertIsNotNone(shadow_rec)
        self.assertIsInstance(shadow_rec, ShadowScoringResult)
        self.assertEqual(shadow_rec.exp04_model_version, "1.0-EXP04-Ablated-36feat")
        self.assertEqual(shadow_rec.exp04_schema_version, "1.0-EXP04-36FEAT")
        self.assertEqual(shadow_rec.exp04_threshold, CANDIDATE_THRESHOLD)
        self.assertEqual(shadow_rec.capture_source, "pcap_replay_test")

        # Record in test database
        row_id = self.db_mgr.record_shadow_evaluation({
            "session_id": "test_session_01",
            "capture_source": shadow_rec.capture_source,
            "timestamp": shadow_rec.timestamp,
            "packet_id": shadow_rec.packet_id,
            "prod_score": shadow_rec.prod_score,
            "prod_is_anomaly": shadow_rec.prod_is_anomaly,
            "prod_threshold": shadow_rec.prod_threshold,
            "prod_channel_disrupted": shadow_rec.prod_channel_disrupted,
            "prod_channel_state": shadow_rec.prod_channel_state,
            "prod_arbitration_decision": shadow_rec.prod_arbitration_decision,
            "prod_is_alert": shadow_rec.prod_is_alert,
            "prod_model_version": shadow_rec.prod_model_version,
            "prod_model_hash": shadow_rec.prod_model_hash,
            "exp04_score": shadow_rec.exp04_score,
            "exp04_is_anomaly": shadow_rec.exp04_is_anomaly,
            "exp04_threshold": shadow_rec.exp04_threshold,
            "exp04_model_version": shadow_rec.exp04_model_version,
            "exp04_model_hash": shadow_rec.exp04_model_hash,
            "exp04_schema_version": shadow_rec.exp04_schema_version,
            "is_divergent": shadow_rec.is_divergent,
            "divergence_type": shadow_rec.divergence_type,
            "score_delta": shadow_rec.score_delta
        })
        self.assertGreater(row_id, 0)

        # Verify summary query
        summary = self.db_mgr.get_shadow_summary("test_session_01")
        self.assertEqual(summary["total_frames"], 1)

    # -------------------------------------------------------------------------
    # TEST 3: DATASET LAB EVALUATION API INTEGRATION
    # -------------------------------------------------------------------------
    def test_03_dataset_lab_evaluation_api(self):
        """Test API endpoints for candidate discovery and dataset evaluation."""
        # 1. Candidate discovery endpoint
        resp = self.client.get("/api/evaluations/candidates")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertTrue(data["success"])
        pipeline_ids = [c["pipeline_id"] for c in data["candidates"]]
        self.assertIn("PROD_BASELINE", pipeline_ids)
        self.assertIn("EXP_04", pipeline_ids)
        self.assertIn("HOST_IP", pipeline_ids)

        # 2. Shadow telemetry endpoint
        resp = self.client.get("/api/shadow/telemetry")
        self.assertEqual(resp.status_code, 200)
        t_data = resp.get_json()
        self.assertTrue(t_data["success"])
        self.assertIn("live_telemetry", t_data)
        self.assertIn("historical_summary", t_data)

    # -------------------------------------------------------------------------
    # TEST 4: REPEATED MODEL LOADING & MEMORY STABILITY
    # -------------------------------------------------------------------------
    def test_04_repeated_model_loading_and_stability(self):
        """Test that EXP-04 can be initialized 30 times without leaks or divergence."""
        scores_baseline = None
        test_vec = np.zeros(36, dtype=np.float64)
        test_vec[0] = 512.0  # frame_len
        test_vec[3] = 1.0    # is_data

        for i in range(30):
            runner = EXP04ModelRunner()
            runner.initialize()
            res = runner.score_sample(test_vec)
            if scores_baseline is None:
                scores_baseline = res["score"]
            else:
                self.assertAlmostEqual(res["score"], scores_baseline, places=6)

    # -------------------------------------------------------------------------
    # TEST 5: INVALID FEATURE SCHEMA REJECTION
    # -------------------------------------------------------------------------
    def test_05_invalid_feature_schema_rejection(self):
        """Verify strict schema validation: rejects 42 features, missing features, order mismatch."""
        # A. Passing 42 features directly must raise EXP04ExtraFeaturesError
        df_42 = pd.DataFrame(np.zeros((5, 42)))
        with self.assertRaises(EXP04ExtraFeaturesError):
            EXP04SchemaValidator.validate_36_features(df_42)

        # B. Missing a feature must raise EXP04MissingFeaturesError
        df_35 = pd.DataFrame(np.zeros((5, 35)), columns=EXP04_36_FEATURES[:-1])
        with self.assertRaises(EXP04MissingFeaturesError):
            EXP04SchemaValidator.validate_36_features(df_35)

        # C. Incorrect ordering must raise EXP04OrderingError
        reversed_cols = list(reversed(EXP04_36_FEATURES))
        df_rev = pd.DataFrame(np.zeros((5, 36)), columns=reversed_cols)
        with self.assertRaises(EXP04OrderingError):
            EXP04SchemaValidator.validate_36_features(df_rev)

        # D. Presence of NaNs without allow_nan must raise EXP04SchemaError
        df_nan = pd.DataFrame(np.zeros((5, 36)), columns=EXP04_36_FEATURES)
        df_nan.iloc[0, 0] = np.nan
        with self.assertRaises(EXP04SchemaError):
            EXP04SchemaValidator.validate_36_features(df_nan, allow_nan=False)

    # -------------------------------------------------------------------------
    # TEST 6: MISSING MODEL ARTIFACTS
    # -------------------------------------------------------------------------
    def test_06_missing_model_artifacts(self):
        """Verify clean FileNotFoundError when candidate artifacts are absent."""
        runner = EXP04ModelRunner(
            model_path="experiments/phase5_8/non_existent_model.joblib",
            preprocessor_path="experiments/phase5_8/non_existent_scaler.joblib"
        )
        with self.assertRaises(FileNotFoundError):
            runner.initialize()

    # -------------------------------------------------------------------------
    # TEST 7: MODEL HASH MISMATCH DETECTION
    # -------------------------------------------------------------------------
    def test_07_model_hash_mismatch_detection(self):
        """Verify ArtifactIntegrityError is raised when an artifact has been tampered with."""
        fd, temp_tampered_model = tempfile.mkstemp(suffix=".joblib")
        with os.fdopen(fd, "wb") as f:
            f.write(b"CORRUPTED_FAKE_MODEL_BYTES_PHASE_5_8_4")

        runner = EXP04ModelRunner(
            model_path=temp_tampered_model,
            enforce_hash_check=True
        )
        try:
            with self.assertRaises(ArtifactIntegrityError):
                runner.initialize()
        finally:
            if os.path.exists(temp_tampered_model):
                os.remove(temp_tampered_model)

    # -------------------------------------------------------------------------
    # TEST 8: CONCURRENT BASELINE AND CANDIDATE INFERENCE
    # -------------------------------------------------------------------------
    def test_08_concurrent_baseline_and_candidate_inference(self):
        """Test concurrent multi-threaded execution of production and candidate models."""
        n_iterations = 200
        errors = []

        def worker_prod():
            try:
                vec_42 = np.zeros(42, dtype=np.float64)
                vec_7 = np.zeros(7, dtype=np.float64)
                fdict = {name: 0.0 for name in self.loader.expected_features}
                for _ in range(n_iterations):
                    res = self.prod_runner.score_features(vec_42, vec_7, fdict)
                    self.assertIn("score_a", res)
            except Exception as e:
                errors.append(f"Prod Worker Error: {e}")

        def worker_exp04():
            try:
                vec_36 = np.zeros(36, dtype=np.float64)
                for _ in range(n_iterations):
                    res = self.exp04_runner.score_sample(vec_36)
                    self.assertIn("score", res)
            except Exception as e:
                errors.append(f"EXP-04 Worker Error: {e}")

        t1 = threading.Thread(target=worker_prod)
        t2 = threading.Thread(target=worker_exp04)

        t1.start()
        t2.start()

        t1.join(timeout=10.0)
        t2.join(timeout=10.0)

        self.assertEqual(len(errors), 0, f"Concurrent inference encountered errors: {errors}")


if __name__ == "__main__":
    unittest.main()
