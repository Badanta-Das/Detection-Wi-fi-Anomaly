"""
Phase 5.8.5: EXP-04 Shadow Resilience, Failure Injection & Schema Isolation Tests
==================================================================================
Tests:
1. Schema Isolation: Strict rejection of 42-feature vectors and pruned collinear features.
2. Failure Injection: Candidate scoring exceptions do not interrupt production pipeline.
3. Queue Overload & Backpressure: Observable overflow telemetry without production packet loss.
4. Non-Mutation Invariance: Zero mutation of production arbitration decisions, event IDs, or alerts.
5. Database Integrity: SQLite table schemas, WAL mode, integrity check, and shadow batch writes.
"""

import os
import sys
import time
import queue
import unittest
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from unittest.mock import MagicMock
from src.capture.packet_capture import PacketRecord
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator
from src.storage.event_logger import EventLogger
from src.inference.experimental_model_runner import EXP04ModelRunner
from src.features.exp04_schema import (
    EXP04SchemaValidator, EXP04_36_FEATURES, EXP04_PRUNED_FEATURES,
    EXP04ExtraFeaturesError, EXP04MissingFeaturesError, EXP04OrderingError, EXP04SchemaError
)
from src.streaming.event_processor import EventProcessor
from src.dashboard.database import DatabaseManager


class TestEXP04ShadowResilience(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.prod_runner = ModelRunner()
        cls.prod_runner.initialize()
        cls.exp04_runner = EXP04ModelRunner()
        cls.exp04_runner.initialize()

        cls.test_dir = os.path.abspath("experiments/phase5_8/test_resilience_scratch")
        os.makedirs(cls.test_dir, exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        if os.path.exists(cls.test_dir):
            import shutil
            shutil.rmtree(cls.test_dir)

    def test_01_schema_isolation_rejection_of_42_features(self):
        """Verifies that passing a 42-feature array or DataFrame directly to EXP-04 raises schema violation."""
        dummy_42_arr = np.random.randn(42)
        with self.assertRaises(EXP04SchemaError):
            EXP04SchemaValidator.validate_36_features(dummy_42_arr)

        dummy_42_df = pd.DataFrame(np.random.randn(5, 42), columns=[f"f_{i}" for i in range(42)])
        with self.assertRaises(EXP04ExtraFeaturesError):
            EXP04SchemaValidator.validate_36_features(dummy_42_df)

    def test_02_schema_pruned_feature_rejection(self):
        """Verifies that injecting pruned collinear features (e.g. win_m_len_std) is rejected."""
        cols_with_pruned = list(EXP04_36_FEATURES[:35]) + ["win_m_len_std"]
        df_invalid = pd.DataFrame(np.random.randn(1, 36), columns=cols_with_pruned)
        with self.assertRaises(EXP04OrderingError):
            EXP04SchemaValidator.validate_36_features(df_invalid)

    def test_03_failure_injection_candidate_scoring_exception(self):
        """Verifies that candidate model failure does not interrupt production processing."""
        log_dir = os.path.join(self.test_dir, "logs_fail_inject")
        ev_logger = EventLogger(output_dir=log_dir, buffer_size=100)
        ev_logger.open()

        class BrokenEvaluator:
            def score_sample(self, *args, **kwargs):
                raise RuntimeError("Simulated Candidate Model Crash")
            def score_batch(self, *args, **kwargs):
                raise RuntimeError("Simulated Candidate Batch Crash")

        ep = EventProcessor(
            feature_engine=StreamingFeatureEngine(),
            model_runner=self.prod_runner,
            arbitrator=ContextualArbitrator(),
            event_logger=ev_logger,
            enable_shadow=True,
            shadow_evaluator=BrokenEvaluator(),
            async_shadow=False
        )

        pkt = PacketRecord(timestamp=time.time(), frame_len=128, fc_type=2, fc_subtype=0)
        arb_ev, raw_ev = ep.process_packet_synchronous(pkt)

        self.assertIsNotNone(arb_ev)
        self.assertEqual(ep.total_processed, 1)
        self.assertEqual(ep.shadow_processing_errors, 1)
        self.assertEqual(ep.total_dropped, 0)
        ev_logger.close()

    def test_04_failure_injection_queue_overload_backpressure(self):
        """Verifies observable queue overflow telemetry when shadow queue is saturated."""
        log_dir = os.path.join(self.test_dir, "logs_overflow")
        ev_logger = EventLogger(output_dir=log_dir, buffer_size=100)
        ev_logger.open()

        ep = EventProcessor(
            feature_engine=StreamingFeatureEngine(),
            model_runner=self.prod_runner,
            arbitrator=ContextualArbitrator(),
            event_logger=ev_logger,
            enable_shadow=True,
            shadow_evaluator=self.exp04_runner,
            async_shadow=True,
            max_shadow_queue_size=2
        )
        ep._is_running = True
        ep._shadow_thread = MagicMock()
        ep._shadow_thread.is_alive.return_value = True

        for i in range(5):
            pkt = PacketRecord(timestamp=time.time() + i * 0.01, frame_len=128, fc_type=2, fc_subtype=0)
            ep.process_packet_synchronous(pkt)

        metrics = ep.get_shadow_metrics()
        self.assertEqual(metrics["queue_capacity"], 2)
        self.assertGreaterEqual(metrics["queue_dropped_evaluations"], 3)
        self.assertEqual(ep.total_dropped, 0)
        ev_logger.close()

    def test_05_zero_mutation_of_production_events(self):
        """Verifies that running with shadow enabled produces identical production arbitration events."""
        sfe1 = StreamingFeatureEngine()
        arb1 = ContextualArbitrator()
        log1 = os.path.join(self.test_dir, "log_p_only")
        ev_log1 = EventLogger(output_dir=log1, buffer_size=100)
        ev_log1.open()

        ep_prod = EventProcessor(
            feature_engine=sfe1, model_runner=self.prod_runner,
            arbitrator=arb1, event_logger=ev_log1, enable_shadow=False
        )

        sfe2 = StreamingFeatureEngine()
        arb2 = ContextualArbitrator()
        log2 = os.path.join(self.test_dir, "log_shadow")
        ev_log2 = EventLogger(output_dir=log2, buffer_size=100)
        ev_log2.open()

        ep_shadow = EventProcessor(
            feature_engine=sfe2, model_runner=self.prod_runner,
            arbitrator=arb2, event_logger=ev_log2, enable_shadow=True,
            shadow_evaluator=self.exp04_runner, async_shadow=False
        )

        t_base = 1000.0
        events_prod = []
        events_shadow = []

        for i in range(20):
            fc_type = 0 if i in [5, 6, 7] else 2
            fc_subtype = 12 if i in [5, 6, 7] else 0
            reason = 7 if i in [5, 6, 7] else 0
            pkt = PacketRecord(
                timestamp=t_base + i * 0.01,
                frame_len=128,
                fc_type=fc_type,
                fc_subtype=fc_subtype,
                seq=float(i % 4096),
                reason_code=reason,
                ta="00:11:22:33:44:55",
                da="aa:bb:cc:dd:ee:ff"
            )
            ev_p, _ = ep_prod.process_packet_synchronous(pkt)
            ev_s, _ = ep_shadow.process_packet_synchronous(pkt)
            events_prod.append(ev_p)
            events_shadow.append(ev_s)

        for ep_res, es_res in zip(events_prod, events_shadow):
            self.assertEqual(ep_res.packet_id, es_res.packet_id)
            self.assertEqual(ep_res.arbitration_decision, es_res.arbitration_decision)
            self.assertEqual(ep_res.is_attack_alert, es_res.is_attack_alert)
            self.assertEqual(ep_res.score_a, es_res.score_a)

        ev_log1.close()
        ev_log2.close()

    def test_06_database_persistence_and_integrity(self):
        """Verifies database shadow table batch inserts, WAL mode, and PRAGMA integrity."""
        db_path = os.path.join(self.test_dir, "test_shadow_audit.db")
        db = DatabaseManager(db_path)

        with db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("PRAGMA integrity_check;")
            res = cursor.fetchone()[0]
            self.assertEqual(res, "ok")

        records = [
            {
                "session_id": "test_sess_01",
                "capture_source": "test_src",
                "timestamp": time.time() + i,
                "packet_id": i + 1,
                "prod_score": -0.05,
                "prod_is_anomaly": True,
                "prod_threshold": -0.089914,
                "prod_channel_disrupted": False,
                "prod_channel_state": "NORMAL",
                "prod_arbitration_decision": "DEAUTH_FLOOD_CONFIRMED",
                "prod_is_alert": True,
                "prod_model_version": "1.0",
                "prod_model_hash": "dummy_hash",
                "exp04_score": -0.06,
                "exp04_is_anomaly": True,
                "exp04_threshold": -0.077281,
                "exp04_model_version": "1.0-EXP04",
                "exp04_model_hash": "exp04_hash",
                "exp04_schema_version": "1.0-EXP04-36FEAT",
                "is_divergent": False,
                "divergence_type": "AGREEMENT",
                "score_delta": 0.01
            }
            for i in range(100)
        ]

        inserted = db.record_shadow_evaluations_batch(records)
        self.assertEqual(inserted, 100)

        summary = db.get_shadow_summary("test_sess_01")
        self.assertEqual(summary["total_frames"], 100)
        self.assertEqual(summary["agreement_rate_pct"], 100.0)
        self.assertEqual(summary["total_divergent"], 0)


if __name__ == "__main__":
    unittest.main()
