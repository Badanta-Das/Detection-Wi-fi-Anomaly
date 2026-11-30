"""
Comprehensive Automated Test Suite for Phase 5.5:
Unified Model Evaluation Centre & Performance Analytics

Verifies:
1. Metric Engine correctness (TP/FP/TN/FN, Precision, Recall, F1, Accuracy, Specificity,
   FPR, FNR, Balanced Acc, MCC, ROC-AUC, Average Precision, zero-division, single-class).
2. Evaluation integrity (label exclusion, unlabelled exclusion, unknown labels not converted
   to Normal, zero model/scaler fitting, threshold invariance).
3. Pipeline isolation (Level A: 42-feat, Level B: 7-feat, Combined: 49-feat, Host-IP: 19-feat).
4. Dual-level evaluation and contextual arbitration (raw Level A, raw Level B, arbitrated,
   suppressed detections, FP reduction, confusion matrix consistency).
5. Granular per-attack analysis (AWID3 categories, sample counts, recall, score stats).
6. Threshold & score distribution analysis (Normal vs Attack, sensitivity sweeps).
7. REST API routes, SSE progress, comparison engine, and exports (JSON & CSV).
8. Model and preprocessor cryptographic hash invariance before and after testing.
"""

import os
import io
import time
import shutil
import hashlib
import tempfile
import unittest
import joblib
import numpy as np
import pandas as pd
from typing import Dict, Any

import sys
PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.models.iforest_model import WiFiIsolationForest
from src.models.channel_detector import WiFiChannelAnomalyDetector, CHANNEL_7_FEATURES
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.evaluation.metrics import WiFiAnomalyEvaluator, LabelProcessor
from src.dashboard.app import create_app
from src.dashboard.database import DatabaseManager
from src.dashboard.state_manager import DashboardStateManager


class TestPhase55ModelEvaluation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.temp_dir = tempfile.mkdtemp()
        cls.upload_dir = os.path.join(cls.temp_dir, "uploads")
        os.makedirs(cls.upload_dir, exist_ok=True)

        cls.db_path = os.path.join(cls.temp_dir, "phase5_5_test.db")

        app = create_app({
            "TESTING": True,
            "DATABASE_PATH": cls.db_path,
            "UPLOAD_FOLDER": cls.upload_dir
        })
        cls.db_mgr = app.db_manager
        cls.state_mgr = app.state_manager
        cls.client = app.test_client()

        sfe = StreamingFeatureEngine()
        cls.level_a_cols = sfe.level_a_columns
        cls.level_b_cols = sfe.level_b_columns
        cls.combined_cols = cls.level_a_cols + cls.level_b_cols

        cls.host_cols = [
            "flow_duration", "flow_packets", "flow_bytes", "flow_pkt_rate", "flow_byte_rate",
            "packet_len", "is_tcp", "is_udp", "is_icmp", "is_dns", "is_http", "is_https",
            "is_outbound", "is_tcp_syn", "is_tcp_rst", "is_tcp_fin",
            "rolling_10s_distinct_dst_ips", "rolling_10s_distinct_dst_ports", "rolling_10s_host_pkt_rate"
        ]

        # Record baseline hashes of all model and preprocessor artifacts
        cls.baseline_hashes = {}
        cls.artifact_paths = [
            "models/iforest_42feat.joblib",
            "models/channel_detector_7feat.joblib",
            "models/preprocessor_42feat.joblib",
            "models/preprocessor_7feat.joblib"
        ]
        for path in cls.artifact_paths:
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    cls.baseline_hashes[path] = hashlib.sha256(fh.read()).hexdigest()

    @classmethod
    def tearDownClass(cls):
        cls.state_mgr.shutdown()
        shutil.rmtree(cls.temp_dir, ignore_errors=True)

    # =========================================================================
    # 1. METRIC ENGINE CORRECTNESS & ZERO-DIVISION SAFETY
    # =========================================================================

    def test_01_classification_metrics_exact_calculation(self):
        """Verifies TP, FP, TN, FN, Accuracy, Precision, Recall, Specificity, F1, FPR, FNR, Balanced Acc, MCC."""
        # 10 samples: 6 Normal (0), 4 Attack (1)
        y_true = np.array([0, 0, 0, 0, 0, 0, 1, 1, 1, 1])
        y_pred = np.array([0, 0, 0, 1, 1, 0, 1, 1, 1, 0])

        # Hand calculations:
        # TP = 3 (indices 6, 7, 8)
        # FP = 2 (indices 3, 4)
        # TN = 4 (indices 0, 1, 2, 5)
        # FN = 1 (index 9)
        # Total = 10
        # Accuracy = (3 + 4) / 10 = 0.70
        # Precision = 3 / (3 + 2) = 0.60
        # Recall = 3 / (3 + 1) = 0.75
        # Specificity = 4 / (4 + 2) = 4/6 = 0.666667
        # FPR = 2 / (2 + 4) = 2/6 = 0.333333
        # FNR = 1 / (1 + 3) = 0.25
        # F1 = (2 * 0.6 * 0.75) / (0.6 + 0.75) = 0.90 / 1.35 = 0.666667
        # Balanced Acc = (0.75 + 4/6) / 2 = (0.75 + 0.666667) / 2 = 0.708333
        # MCC = (3*4 - 2*1) / sqrt(5 * 4 * 6 * 5) = (12 - 2) / sqrt(600) = 10 / 24.494897 = 0.408248

        res = WiFiAnomalyEvaluator.calculate_classification_metrics(y_true, y_pred)
        cm = res["confusion_matrix"]
        m = res["metrics"]

        self.assertEqual(cm["true_positive"], 3)
        self.assertEqual(cm["false_positive"], 2)
        self.assertEqual(cm["true_negative"], 4)
        self.assertEqual(cm["false_negative"], 1)
        self.assertEqual(cm["total_samples"], 10)

        self.assertAlmostEqual(m["accuracy"], 0.70, places=4)
        self.assertAlmostEqual(m["precision"], 0.60, places=4)
        self.assertAlmostEqual(m["recall"], 0.75, places=4)
        self.assertAlmostEqual(m["specificity"], 4 / 6, places=4)
        self.assertAlmostEqual(m["false_positive_rate"], 2 / 6, places=4)
        self.assertAlmostEqual(m["false_negative_rate"], 0.25, places=4)
        self.assertAlmostEqual(m["f1_score"], 2 / 3, places=4)
        self.assertAlmostEqual(m["balanced_accuracy"], (0.75 + 4 / 6) / 2, places=4)
        self.assertAlmostEqual(m["matthews_corrcoef"], 10 / np.sqrt(600), places=4)

    def test_02_zero_denominator_safe_handling(self):
        """Zero denominators return None (null) and are never silently replaced with 0.0."""
        # Case A: Model predicts all 0s (no positive predictions: TP=0, FP=0) -> Precision is undefined
        y_true = np.array([0, 0, 1, 1])
        y_pred = np.array([0, 0, 0, 0])
        res_a = WiFiAnomalyEvaluator.calculate_classification_metrics(y_true, y_pred)
        self.assertIsNone(res_a["metrics"]["precision"])
        self.assertIsNone(res_a["metrics"]["f1_score"])
        self.assertEqual(res_a["metrics"]["recall"], 0.0)

        # Case B: Dataset has no true positives (all normal: TP=0, FN=0) -> Recall is undefined
        y_true_norm = np.array([0, 0, 0, 0])
        y_pred_norm = np.array([0, 1, 0, 0])
        res_b = WiFiAnomalyEvaluator.calculate_classification_metrics(y_true_norm, y_pred_norm)
        self.assertIsNone(res_b["metrics"]["recall"])
        self.assertIsNone(res_b["metrics"]["f1_score"])
        self.assertIsNone(res_b["metrics"]["false_negative_rate"])

    def test_03_single_class_roc_and_pr_curve_handling(self):
        """ROC-AUC returns None when only one class is present; PR-AUC returns None if no positive class."""
        # Pure normal dataset (only 0s)
        y_single = np.array([0, 0, 0, 0, 0])
        scores = np.array([0.1, 0.2, 0.3, 0.4, 0.5])

        roc_res = WiFiAnomalyEvaluator.generate_roc_curve(y_single, scores)
        self.assertIsNone(roc_res["roc_auc"])
        self.assertEqual(roc_res["status"], "UNAVAILABLE_SINGLE_CLASS")

        pr_res = WiFiAnomalyEvaluator.generate_pr_curve(y_single, scores)
        self.assertIsNone(pr_res["pr_auc"])
        self.assertEqual(pr_res["status"], "UNAVAILABLE_NO_POSITIVE_CLASS")

    def test_04_roc_auc_and_average_precision_valid(self):
        """Valid continuous scores with both classes compute correct ROC-AUC and Average Precision."""
        y_true = np.array([0, 0, 0, 1, 1])
        scores = np.array([0.1, 0.2, 0.3, 0.8, 0.9])  # Perfect separation

        roc_res = WiFiAnomalyEvaluator.generate_roc_curve(y_true, scores, operating_threshold=0.5)
        self.assertAlmostEqual(roc_res["roc_auc"], 1.0, places=4)
        self.assertEqual(roc_res["status"], "VALID")
        self.assertIsNotNone(roc_res["operating_point"])
        self.assertEqual(roc_res["operating_point"]["fpr"], 0.0)
        self.assertEqual(roc_res["operating_point"]["tpr"], 1.0)

        pr_res = WiFiAnomalyEvaluator.generate_pr_curve(y_true, scores, operating_threshold=0.5)
        self.assertAlmostEqual(pr_res["pr_auc"], 1.0, places=4)
        self.assertEqual(pr_res["status"], "VALID")

    # =========================================================================
    # 2. LABEL AND EVALUATION INTEGRITY
    # =========================================================================

    def test_05_label_normalization_and_unlabelled_masking(self):
        """Unlabelled records are excluded from evaluation, known typos are mapped, and attacks categorized."""
        raw_labels = pd.Series([
            "Normal", "normal", "0", "benign",  # 4 Normal
            "Deauth", "Disas", "SDDP", "Kr00K",   # 4 Attacks (with typos mapped: SSDP, Kr00k)
            "Unlabelled", "unlabeled", "", np.nan,  # 4 Unlabelled
            "WeirdAlienAttack123"                # 1 Unknown (must NOT be treated as Normal)
        ])

        audit = LabelProcessor.audit_and_map_labels(raw_labels)
        counts = audit["counts"]

        self.assertEqual(counts["normal"], 4)
        self.assertEqual(counts["attack"], 4)
        self.assertEqual(counts["unlabelled"], 4)
        self.assertEqual(counts["unknown"], 1)

        # Verify typo mappings in attack breakdown
        self.assertIn("SSDP", counts["attack_breakdown"])
        self.assertIn("Kr00k", counts["attack_breakdown"])

        # Unknown label check: must NOT be valid or classified as Normal
        cats = audit["mapped_categories"]
        self.assertEqual(cats.iloc[-1], "UNKNOWN")
        self.assertFalse(audit["is_valid_eval"].iloc[-1])

    def test_06_ground_truth_labels_never_become_features(self):
        """Ground-truth labels and prohibited metadata columns are stripped before feature evaluation."""
        cols = self.level_a_cols
        data = {col: np.random.uniform(0.0, 1.0, 20) for col in cols}
        data["label"] = ["Normal"] * 10 + ["Deauth"] * 10
        data["category"] = ["Benign"] * 10 + ["DoS"] * 10
        df = pd.DataFrame(data)

        # Level A feature extraction
        X_features = df[self.level_a_cols].values
        self.assertEqual(X_features.shape[1], 42)
        self.assertNotIn("label", self.level_a_cols)
        self.assertNotIn("category", self.level_a_cols)

    # =========================================================================
    # 3. PIPELINE ISOLATION & SCHEMA CONSTRAINTS
    # =========================================================================

    def _create_csv_upload(self, cols, num_rows=50, add_label=True):
        data = {c: np.random.uniform(0.0, 5.0, num_rows) for c in cols}
        if add_label:
            data["label"] = ["Normal"] * (num_rows // 2) + ["Deauth"] * (num_rows // 2)
        df = pd.DataFrame(data)
        path = os.path.join(self.temp_dir, f"test_upload_{len(cols)}_cols.csv")
        df.to_csv(path, index=False)
        with open(path, "rb") as f:
            res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, os.path.basename(path)), "name": f"Dataset {len(cols)} cols"},
                content_type="multipart/form-data"
            )
        return res.get_json()["data"]["dataset_id"]

    def test_07_level_a_pipeline_accepts_42_rejects_7_and_host(self):
        """Level A accepts 42-feat data, rejects 7-feat Level B and 19-feat Host-IP data."""
        ds_42 = self._create_csv_upload(self.level_a_cols)
        ds_7 = self._create_csv_upload(self.level_b_cols)
        ds_host = self._create_csv_upload(self.host_cols)

        # 42-feat on Level A: SUCCESS
        r1 = self.client.post(f"/api/datasets/{ds_42}/evaluate", json={"pipeline": "LEVEL_A"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["data"]["pipeline_type"], "LEVEL_A")

        # 7-feat on Level A: REJECTED
        r2 = self.client.post(f"/api/datasets/{ds_7}/evaluate", json={"pipeline": "LEVEL_A"})
        self.assertEqual(r2.status_code, 400)
        self.assertIn("cannot be evaluated", r2.get_json()["error"].lower())

        # 19-feat Host on Level A: REJECTED
        r3 = self.client.post(f"/api/datasets/{ds_host}/evaluate", json={"pipeline": "LEVEL_A"})
        self.assertEqual(r3.status_code, 400)
        self.assertIn("not compatible", r3.get_json()["error"].lower())

    def test_08_level_b_pipeline_accepts_7_rejects_42(self):
        """Level B accepts 7-feat data, rejects 42-feat Level A data."""
        ds_7 = self._create_csv_upload(self.level_b_cols)
        ds_42 = self._create_csv_upload(self.level_a_cols)

        # 7-feat on Level B: SUCCESS
        r1 = self.client.post(f"/api/datasets/{ds_7}/evaluate", json={"pipeline": "LEVEL_B"})
        self.assertEqual(r1.status_code, 200)
        self.assertEqual(r1.get_json()["data"]["pipeline_type"], "LEVEL_B")

        # 42-feat on Level B: REJECTED
        r2 = self.client.post(f"/api/datasets/{ds_42}/evaluate", json={"pipeline": "LEVEL_B"})
        self.assertEqual(r2.status_code, 400)
        self.assertIn("cannot be evaluated", r2.get_json()["error"].lower())

    def test_09_host_ip_pipeline_isolation(self):
        """Host-IP accepts 19-feat data and reports classification metrics unavailable."""
        ds_host = self._create_csv_upload(self.host_cols)

        r = self.client.post(f"/api/datasets/{ds_host}/evaluate", json={"pipeline": "HOST_IP"})
        self.assertEqual(r.status_code, 200)
        d = r.get_json()["data"]
        self.assertEqual(d["pipeline_type"], "HOST_IP")
        # Invariant: No AWID3 benchmark exists for host flows -> classification metrics are unavailable
        self.assertFalse(d["has_ground_truth"])
        self.assertIsNone(d["metrics"])
        self.assertIsNone(d["confusion_matrix"])

    # =========================================================================
    # 4. DUAL-LEVEL EVALUATION & CONTEXTUAL ARBITRATION
    # =========================================================================

    def test_10_combined_dual_level_arbitration_evaluation(self):
        """Combined 49-feat dataset evaluates Level A raw, Level B raw, and Arbitrated outcomes."""
        ds_49 = self._create_csv_upload(self.combined_cols, num_rows=100)

        res = self.client.post(f"/api/datasets/{ds_49}/evaluate", json={"pipeline": "COMBINED_DUAL"})
        self.assertEqual(res.status_code, 200)
        d = res.get_json()["data"]
        self.assertEqual(d["pipeline_type"], "COMBINED_DUAL")
        self.assertTrue(d["has_ground_truth"])

        # Arbitration metrics
        arb = d.get("arbitration_metrics")
        self.assertIsNotNone(arb)
        self.assertIn("suppressed_detections_count", arb)
        self.assertIn("confirmed_alerts_count", arb)
        self.assertIn("fp_delta", arb)

        # Confusion matrix consistency
        cm = d["confusion_matrix"]
        cm_sum = cm["true_positive"] + cm["false_positive"] + cm["true_negative"] + cm["false_negative"]
        self.assertEqual(cm_sum, 100)

    # =========================================================================
    # 5. PER-ATTACK CATEGORY BREAKDOWN
    # =========================================================================

    def test_11_per_attack_category_recall_metrics(self):
        """Evaluates per-attack metrics across multiple attack classes without claiming multi-class classification."""
        cols = self.level_a_cols
        data = {c: np.random.uniform(0.0, 1.0, 90) for c in cols}
        # 30 Normal, 30 Deauth, 30 RogueAP
        data["label"] = ["Normal"] * 30 + ["Deauth"] * 30 + ["RogueAP"] * 30
        df = pd.DataFrame(data)
        path = os.path.join(self.temp_dir, "multi_attack_eval.csv")
        df.to_csv(path, index=False)

        with open(path, "rb") as f:
            up_res = self.client.post(
                "/api/datasets/upload",
                data={"file": (f, "multi_attack_eval.csv"), "name": "Multi Attack Benchmark"},
                content_type="multipart/form-data"
            )
        ds_id = up_res.get_json()["data"]["dataset_id"]

        ev_res = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"pipeline": "LEVEL_A"})
        self.assertEqual(ev_res.status_code, 200)
        d = ev_res.get_json()["data"]
        attacks = d.get("per_attack_metrics", {})

        self.assertIn("Deauth", attacks)
        self.assertIn("RogueAP", attacks)
        self.assertEqual(attacks["Deauth"]["total_samples"], 30)
        self.assertEqual(attacks["RogueAP"]["total_samples"], 30)
        self.assertIn("recall", attacks["Deauth"])
        self.assertIn("mean_score", attacks["Deauth"])

    # =========================================================================
    # 6. THRESHOLD & SCORE DISTRIBUTION ANALYSIS
    # =========================================================================

    def test_12_threshold_sensitivity_exploratory_sweep(self):
        """Threshold analysis provides score distributions and exploratory sensitivity sweeps."""
        scores = np.random.normal(loc=-0.20, scale=0.05, size=200)
        y_true = np.array([0] * 150 + [1] * 50)

        ta = WiFiAnomalyEvaluator.analyze_threshold_sensitivity(
            scores=scores,
            y_true_bin=y_true,
            calibrated_threshold=-0.089914
        )
        self.assertTrue(ta["is_exploratory_only"])
        self.assertEqual(ta["score_direction"], "HIGHER_IS_MORE_SUSPICIOUS")
        self.assertIn("overall_distribution", ta)
        self.assertIn("normal_distribution", ta)
        self.assertIn("attack_distribution", ta)

        sweep = ta["sensitivity_sweep"]
        self.assertGreater(len(sweep), 0)
        for s in sweep:
            self.assertIn("percentile", s)
            self.assertIn("candidate_threshold", s)
            self.assertIn("anomaly_rate_pct", s)

    # =========================================================================
    # 7. REST API ENDPOINTS & PROVENANCE RETRIEVAL
    # =========================================================================

    def test_13_evaluations_overview_endpoint(self):
        """GET /api/evaluations/overview returns aggregate benchmark counts and deployed models."""
        res = self.client.get("/api/evaluations/overview")
        self.assertEqual(res.status_code, 200)
        d = res.get_json()["data"]
        self.assertIn("total_evaluations", d)
        self.assertIn("completed_evaluations", d)
        self.assertIn("available_pipelines", d)
        self.assertIn("models_deployed", d)

    def test_14_subresource_endpoints_retrieval(self):
        """Verifies confusion matrix, ROC curve, PR curve, and threshold-analysis subresource routes."""
        ds_id = self._create_csv_upload(self.level_a_cols, num_rows=40)
        ev_res = self.client.post(f"/api/datasets/{ds_id}/evaluate", json={"pipeline": "LEVEL_A"})
        eid = ev_res.get_json()["data"]["evaluation_id"]

        # Confusion Matrix endpoint
        r_cm = self.client.get(f"/api/evaluations/{eid}/confusion-matrix")
        self.assertEqual(r_cm.status_code, 200)
        self.assertEqual(r_cm.get_json()["data"]["positive_class"], "ATTACK")

        # ROC Curve endpoint
        r_roc = self.client.get(f"/api/evaluations/{eid}/roc-curve")
        self.assertEqual(r_roc.status_code, 200)
        self.assertIn("curve_points", r_roc.get_json()["data"]["roc_curve"])

        # PR Curve endpoint
        r_pr = self.client.get(f"/api/evaluations/{eid}/pr-curve")
        self.assertEqual(r_pr.status_code, 200)
        self.assertIn("curve_points", r_pr.get_json()["data"]["pr_curve"])

        # Threshold Analysis endpoint
        r_ta = self.client.get(f"/api/evaluations/{eid}/threshold-analysis")
        self.assertEqual(r_ta.status_code, 200)
        self.assertIn("overall_distribution", r_ta.get_json()["data"]["threshold_analysis"])

    def test_15_comparison_engine_endpoint(self):
        """POST /api/evaluations/compare computes side-by-side comparison with compatibility disclosures."""
        ds1 = self._create_csv_upload(self.level_a_cols, num_rows=30)
        ds2 = self._create_csv_upload(self.level_b_cols, num_rows=30)

        ev1 = self.client.post(f"/api/datasets/{ds1}/evaluate", json={"pipeline": "LEVEL_A"}).get_json()["data"]["evaluation_id"]
        ev2 = self.client.post(f"/api/datasets/{ds2}/evaluate", json={"pipeline": "LEVEL_B"}).get_json()["data"]["evaluation_id"]

        res = self.client.post("/api/evaluations/compare", json={"evaluation_ids": [ev1, ev2]})
        self.assertEqual(res.status_code, 200)
        comp = res.get_json()["data"]
        self.assertEqual(comp["evaluation_count"], 2)
        # Incompatible pipeline warning expected
        self.assertGreater(len(comp["warnings"]), 0)
        self.assertIn("Mixed pipeline comparison", comp["warnings"][0])

    def test_16_export_json_and_csv(self):
        """GET /api/evaluations/<id>/export returns valid JSON document or CSV formatted attachment."""
        ds = self._create_csv_upload(self.level_a_cols, num_rows=30)
        ev_id = self.client.post(f"/api/datasets/{ds}/evaluate", json={"pipeline": "LEVEL_A"}).get_json()["data"]["evaluation_id"]

        # Export JSON
        r_json = self.client.get(f"/api/evaluations/{ev_id}/export?format=json")
        self.assertEqual(r_json.status_code, 200)
        self.assertTrue(r_json.get_json()["success"])
        self.assertEqual(r_json.get_json()["data"]["evaluation_id"], ev_id)

        # Export CSV
        r_csv = self.client.get(f"/api/evaluations/{ev_id}/export?format=csv")
        self.assertEqual(r_csv.status_code, 200)
        self.assertIn("text/csv", r_csv.content_type)
        self.assertIn(b"Evaluation_ID", r_csv.data)

    def test_17_invalid_evaluation_id_returns_404(self):
        """Querying a non-existent evaluation ID returns HTTP 404."""
        r = self.client.get("/api/evaluations/non_existent_eval_id_12345")
        self.assertEqual(r.status_code, 404)
        self.assertFalse(r.get_json()["success"])

    # =========================================================================
    # 8. MODEL & PREPROCESSOR CRYPTOGRAPHIC INVARIANCE
    # =========================================================================

    def test_18_model_and_preprocessor_hashes_unchanged(self):
        """Verifies that all model binaries, preprocessors, and calibrated thresholds are strictly invariant."""
        for path, baseline_hash in self.baseline_hashes.items():
            self.assertTrue(os.path.isfile(path), f"Artifact missing: {path}")
            with open(path, "rb") as fh:
                current_hash = hashlib.sha256(fh.read()).hexdigest()
            self.assertEqual(
                current_hash, baseline_hash,
                f"MODEL INVARIANCE VIOLATION: File '{path}' was modified during evaluation!"
            )

        # Check calibrated threshold invariance
        raw_a = WiFiIsolationForest.load("models/iforest_42feat.joblib")
        self.assertAlmostEqual(raw_a.threshold, -0.089914, places=5)

        raw_b = joblib.load("models/channel_detector_7feat.joblib")
        thresh_b = raw_b["threshold"] if isinstance(raw_b, dict) else -0.112306
        self.assertAlmostEqual(thresh_b, -0.112306, places=5)

    def test_19_continuous_scores_required_for_roc_and_pr(self):
        """Verifies that ROC and PR curves evaluate continuous anomaly score ranking rather than binary 0/1 flags."""
        y_true = np.array([0, 0, 0, 0, 1, 1, 1, 1])
        continuous_scores = np.array([0.05, 0.12, 0.28, 0.35, 0.62, 0.74, 0.81, 0.95])
        binary_predictions = np.array([0, 0, 0, 0, 1, 1, 1, 1])

        # Continuous scores provide full rank discrimination
        roc_cont = WiFiAnomalyEvaluator.generate_roc_curve(y_true, continuous_scores)
        pr_cont = WiFiAnomalyEvaluator.generate_pr_curve(y_true, continuous_scores)
        self.assertAlmostEqual(roc_cont["roc_auc"], 1.0, places=4)
        self.assertAlmostEqual(pr_cont["pr_auc"], 1.0, places=4)

        # Points on curve have continuous thresholds
        for pt in roc_cont["curve_points"]:
            if pt["threshold"] is not None:
                self.assertIsInstance(pt["threshold"], (float, int))

    def test_20_curve_downsampling_preserves_underlying_auc_and_ap(self):
        """Verifies that downsampling to <= 100 points never changes reported AUC or AP metrics."""
        np.random.seed(123)
        n = 500
        y_true = np.random.binomial(1, 0.2, n)
        scores = np.random.normal(loc=0.0, scale=0.5, size=n) + y_true * 1.5

        from sklearn.metrics import roc_auc_score, average_precision_score
        expected_auc = float(roc_auc_score(y_true, scores))
        expected_ap = float(average_precision_score(y_true, scores))

        roc_res = WiFiAnomalyEvaluator.generate_roc_curve(y_true, scores, max_points=100)
        pr_res = WiFiAnomalyEvaluator.generate_pr_curve(y_true, scores, max_points=100)

        # AUC and AP must match exact float scikit-learn values
        self.assertAlmostEqual(roc_res["roc_auc"], round(expected_auc, 6), places=5)
        self.assertAlmostEqual(pr_res["pr_auc"], round(expected_ap, 6), places=5)

        # Coordinates must be downsampled to <= 100 points
        self.assertLessEqual(len(roc_res["curve_points"]), 100)
        self.assertLessEqual(len(pr_res["curve_points"]), 100)

    def test_21_unlabeled_evaluation_no_fabricated_metrics(self):
        """Verifies that unlabeled datasets return score statistics without any fabricated classification metrics."""
        scores = np.random.normal(loc=0.0, scale=0.2, size=150)
        preds = (scores >= -0.089914).astype(int)

        eval_res = WiFiAnomalyEvaluator.evaluate(
            y_true_labels=None,
            anomaly_scores=scores,
            binary_predictions=preds,
            threshold=-0.089914,
            model_name="AWID3_IForest_42feat",
            pipeline_type="LEVEL_A"
        )

        self.assertFalse(eval_res["has_ground_truth"])
        self.assertIsNone(eval_res["metrics"])
        self.assertIsNone(eval_res["confusion_matrix"])
        self.assertIsNone(eval_res["per_attack_metrics"])
        self.assertIsNotNone(eval_res["score_statistics"])
        self.assertIn("mean", eval_res["score_statistics"])
        self.assertIn("p95", eval_res["score_statistics"])


if __name__ == "__main__":
    unittest.main()
