"""
Comprehensive Evaluation Metrics Module for Wi-Fi Network Anomaly Detection
Calculates full classification metrics, threshold-independent metrics (ROC-AUC, Average Precision),
confusion matrices, per-attack recall breakdowns, ROC/PR curves, threshold sensitivity,
and dual-detector arbitration impact.

Strictly preserves:
- Model Invariance: Pure evaluation; never modifies model parameters or thresholds.
- Data Integrity: Ground-truth labels are excluded from feature inputs.
- Safe Zero Handling: Returns None (JSON null) when metrics are mathematically undefined.
- Single-Class Handling: Returns None for ROC-AUC/PR-AUC when required classes are absent.
- Label Integrity: Distinguishes NORMAL, ATTACK, UNLABELLED, UNKNOWN, and INVALID.
"""

from typing import Dict, Any, List, Optional, Tuple
import math
import numpy as np
import pandas as pd
from sklearn.metrics import (
    roc_auc_score,
    average_precision_score,
    roc_curve as sklearn_roc_curve,
    precision_recall_curve as sklearn_pr_curve
)

# Canonical AWID3 Attack Categories and Aliases
KNOWN_AWID3_ATTACKS = {
    "deauth": "Deauth",
    "disas": "Disas",
    "rogueap": "RogueAP",
    "rogue_ap": "RogueAP",
    "kr00k": "Kr00k",
    "kr00k_": "Kr00k",
    "(re)assoc": "(Re)Assoc",
    "reassoc": "(Re)Assoc",
    "assoc": "(Re)Assoc",
    "krack": "Krack",
    "evil_twin": "Evil_Twin",
    "eviltwin": "Evil_Twin",
    "beacon_flood": "Beacon_Flood",
    "probe_req": "Probe_Req",
    "auth": "Auth",
    "deauth_broadcast": "Deauth_Broadcast",
    "sql_injection": "SQL_Injection",
    "ssdp": "SSDP",
    "sddp": "SSDP",  # Known typographical error in AWID3 annotation
    "botnet": "Botnet",
    "website_spoofing": "Website_spoofing"
}

BENIGN_ALIASES = {"normal", "benign", "0", "clean", "baseline"}
UNLABELLED_ALIASES = {"unlabelled", "unlabeled", "", "nan", "null", "none"}


class LabelProcessor:
    """Standardizes, normalizes, and audits ground-truth label series."""

    @staticmethod
    def audit_and_map_labels(y_raw: pd.Series) -> Dict[str, Any]:
        """
        Categorizes each record into NORMAL, ATTACK, UNLABELLED, or UNKNOWN.
        Returns mapped categories, canonical attack names, and audit statistics.
        """
        mapped_categories = []
        canonical_attacks = []
        is_valid_eval = []

        counts = {
            "total": len(y_raw),
            "normal": 0,
            "attack": 0,
            "unlabelled": 0,
            "unknown": 0,
            "attack_breakdown": {}
        }

        for val in y_raw:
            if pd.isna(val) or val is None:
                cat = "UNLABELLED"
                atk = None
                valid = False
                counts["unlabelled"] += 1
            else:
                str_val = str(val).strip()
                lower_val = str_val.lower()

                if lower_val in BENIGN_ALIASES or str_val == "0":
                    cat = "NORMAL"
                    atk = None
                    valid = True
                    counts["normal"] += 1
                elif lower_val in UNLABELLED_ALIASES:
                    cat = "UNLABELLED"
                    atk = None
                    valid = False
                    counts["unlabelled"] += 1
                elif lower_val in KNOWN_AWID3_ATTACKS:
                    cat = "ATTACK"
                    atk = KNOWN_AWID3_ATTACKS[lower_val]
                    valid = True
                    counts["attack"] += 1
                    counts["attack_breakdown"][atk] = counts["attack_breakdown"].get(atk, 0) + 1
                elif str_val in ("1", "1.0", "Attack", "attack", "anomaly", "Anomaly"):
                    cat = "ATTACK"
                    atk = "Generic_Attack"
                    valid = True
                    counts["attack"] += 1
                    counts["attack_breakdown"][atk] = counts["attack_breakdown"].get(atk, 0) + 1
                else:
                    # Unknown label - must NOT be silently classified as Normal!
                    cat = "UNKNOWN"
                    atk = str_val
                    valid = False
                    counts["unknown"] += 1

            mapped_categories.append(cat)
            canonical_attacks.append(atk)
            is_valid_eval.append(valid)

        return {
            "mapped_categories": pd.Series(mapped_categories, index=y_raw.index),
            "canonical_attacks": pd.Series(canonical_attacks, index=y_raw.index),
            "is_valid_eval": pd.Series(is_valid_eval, index=y_raw.index),
            "counts": counts
        }


class WiFiAnomalyEvaluator:
    """
    Centralized evaluation engine for Wi-Fi anomaly detection models.
    Supports single-model and dual-level contextual arbitration evaluation.
    """

    @staticmethod
    def calculate_classification_metrics(
        y_true_bin: np.ndarray,
        y_pred_bin: np.ndarray
    ) -> Dict[str, Any]:
        """
        Computes standard classification metrics with safe zero-denominator handling.
        Returns None (JSON null) when a metric cannot be calculated.
        """
        y_true = np.asarray(y_true_bin, dtype=int)
        y_pred = np.asarray(y_pred_bin, dtype=int)

        tp = int(np.sum((y_true == 1) & (y_pred == 1)))
        fp = int(np.sum((y_true == 0) & (y_pred == 1)))
        tn = int(np.sum((y_true == 0) & (y_pred == 0)))
        fn = int(np.sum((y_true == 1) & (y_pred == 0)))
        total = tp + fp + tn + fn

        accuracy = (tp + tn) / total if total > 0 else None
        precision = tp / (tp + fp) if (tp + fp) > 0 else None
        recall = tp / (tp + fn) if (tp + fn) > 0 else None
        specificity = tn / (tn + fp) if (tn + fp) > 0 else None
        fpr = fp / (fp + tn) if (fp + tn) > 0 else None
        fnr = fn / (fn + tp) if (fn + tp) > 0 else None

        f1_score = None
        if precision is not None and recall is not None and (precision + recall) > 0:
            f1_score = (2.0 * precision * recall) / (precision + recall)

        balanced_accuracy = None
        if recall is not None and specificity is not None:
            balanced_accuracy = (recall + specificity) / 2.0

        mcc = None
        denom_sq = float((tp + fp) * (tp + fn) * (tn + fp) * (tn + fn))
        if denom_sq > 0:
            denom = math.sqrt(denom_sq)
            mcc = float((tp * tn) - (fp * fn)) / denom

        return {
            "confusion_matrix": {
                "true_positive": tp,
                "false_positive": fp,
                "true_negative": tn,
                "false_negative": fn,
                "total_samples": total
            },
            "metrics": {
                "accuracy": round(accuracy, 6) if accuracy is not None else None,
                "precision": round(precision, 6) if precision is not None else None,
                "recall": round(recall, 6) if recall is not None else None,
                "specificity": round(specificity, 6) if specificity is not None else None,
                "f1_score": round(f1_score, 6) if f1_score is not None else None,
                "false_positive_rate": round(fpr, 6) if fpr is not None else None,
                "false_negative_rate": round(fnr, 6) if fnr is not None else None,
                "balanced_accuracy": round(balanced_accuracy, 6) if balanced_accuracy is not None else None,
                "matthews_corrcoef": round(mcc, 6) if mcc is not None else None
            }
        }

    @staticmethod
    def generate_roc_curve(
        y_true_bin: np.ndarray,
        anomaly_scores: np.ndarray,
        operating_threshold: Optional[float] = None,
        max_points: int = 100
    ) -> Dict[str, Any]:
        """
        Computes ROC curve and ROC-AUC.
        Returns None for AUC if only one class is present.
        Downsamples curve points uniformly along FPR for efficient frontend rendering.
        """
        classes = np.unique(y_true_bin)
        if len(classes) < 2 or not (0 in classes and 1 in classes):
            return {
                "roc_auc": None,
                "curve_points": [],
                "operating_point": None,
                "status": "UNAVAILABLE_SINGLE_CLASS"
            }

        try:
            auc_val = float(roc_auc_score(y_true_bin, anomaly_scores))
        except Exception:
            auc_val = None

        fpr_arr, tpr_arr, thresh_arr = sklearn_roc_curve(y_true_bin, anomaly_scores)

        # Uniform downsampling across FPR space
        n_pts = len(fpr_arr)
        if n_pts > max_points:
            indices = np.linspace(0, n_pts - 1, max_points, dtype=int)
            indices = np.unique(indices)
            fpr_sub = fpr_arr[indices]
            tpr_sub = tpr_arr[indices]
            thresh_sub = thresh_arr[indices]
        else:
            fpr_sub = fpr_arr
            tpr_sub = tpr_arr
            thresh_sub = thresh_arr

        points = [
            {
                "fpr": round(float(f), 5),
                "tpr": round(float(t), 5),
                "threshold": None if (np.isinf(th) or np.isnan(th)) else round(float(th), 6)
            }
            for f, t, th in zip(fpr_sub, tpr_sub, thresh_sub)
        ]

        # Operating point at calibrated threshold
        operating_point = None
        if operating_threshold is not None:
            preds_op = (anomaly_scores >= operating_threshold).astype(int)
            tp_op = int(np.sum((y_true_bin == 1) & (preds_op == 1)))
            fp_op = int(np.sum((y_true_bin == 0) & (preds_op == 1)))
            fn_op = int(np.sum((y_true_bin == 1) & (preds_op == 0)))
            tn_op = int(np.sum((y_true_bin == 0) & (preds_op == 0)))
            tpr_op = tp_op / (tp_op + fn_op) if (tp_op + fn_op) > 0 else 0.0
            fpr_op = fp_op / (fp_op + tn_op) if (fp_op + tn_op) > 0 else 0.0
            operating_point = {
                "threshold": float(operating_threshold),
                "fpr": round(float(fpr_op), 5),
                "tpr": round(float(tpr_op), 5)
            }

        return {
            "roc_auc": round(auc_val, 6) if auc_val is not None else None,
            "curve_points": points,
            "operating_point": operating_point,
            "status": "VALID"
        }

    @staticmethod
    def generate_pr_curve(
        y_true_bin: np.ndarray,
        anomaly_scores: np.ndarray,
        operating_threshold: Optional[float] = None,
        max_points: int = 100
    ) -> Dict[str, Any]:
        """
        Computes Precision-Recall curve and Average Precision (PR-AUC definition).
        Returns None for AP if positive class is absent.
        """
        if 1 not in y_true_bin:
            return {
                "pr_auc": None,
                "curve_points": [],
                "operating_point": None,
                "status": "UNAVAILABLE_NO_POSITIVE_CLASS"
            }

        try:
            ap_val = float(average_precision_score(y_true_bin, anomaly_scores))
        except Exception:
            ap_val = None

        prec_arr, rec_arr, thresh_arr = sklearn_pr_curve(y_true_bin, anomaly_scores)

        # Downsample along recall
        n_pts = len(prec_arr)
        if n_pts > max_points:
            indices = np.linspace(0, n_pts - 1, max_points, dtype=int)
            indices = np.unique(indices)
            prec_sub = prec_arr[indices]
            rec_sub = rec_arr[indices]
            # thresh_arr has len = len(prec_arr) - 1
            thresh_sub = [thresh_arr[min(i, len(thresh_arr) - 1)] for i in indices]
        else:
            prec_sub = prec_arr
            rec_sub = rec_arr
            thresh_sub = list(thresh_arr) + [thresh_arr[-1]] if len(thresh_arr) > 0 else [0.0]

        points = [
            {
                "recall": round(float(r), 5),
                "precision": round(float(p), 5),
                "threshold": None if (np.isinf(th) or np.isnan(th)) else round(float(th), 6)
            }
            for r, p, th in zip(rec_sub, prec_sub, thresh_sub)
        ]

        operating_point = None
        if operating_threshold is not None:
            preds_op = (anomaly_scores >= operating_threshold).astype(int)
            tp_op = int(np.sum((y_true_bin == 1) & (preds_op == 1)))
            fp_op = int(np.sum((y_true_bin == 0) & (preds_op == 1)))
            fn_op = int(np.sum((y_true_bin == 1) & (preds_op == 0)))
            rec_op = tp_op / (tp_op + fn_op) if (tp_op + fn_op) > 0 else 0.0
            prec_op = tp_op / (tp_op + fp_op) if (tp_op + fp_op) > 0 else 0.0
            operating_point = {
                "threshold": float(operating_threshold),
                "recall": round(float(rec_op), 5),
                "precision": round(float(prec_op), 5)
            }

        return {
            "pr_auc": round(ap_val, 6) if ap_val is not None else None,
            "metric_definition": "Average Precision (sklearn.metrics.average_precision_score)",
            "curve_points": points,
            "operating_point": operating_point,
            "status": "VALID"
        }

    @staticmethod
    def evaluate_per_attack(
        canonical_attacks: pd.Series,
        y_pred_bin: np.ndarray,
        anomaly_scores: np.ndarray
    ) -> Dict[str, Dict[str, Any]]:
        """
        Computes per-attack-family recall and score statistics.
        Does NOT claim exact attack classification from anomaly scores.
        """
        attack_metrics = {}
        unique_attacks = sorted([str(a) for a in canonical_attacks.dropna().unique() if a is not None])

        for atk in unique_attacks:
            mask = (canonical_attacks == atk).values
            total = int(np.sum(mask))
            if total == 0:
                continue

            detected = int(np.sum((y_pred_bin == 1) & mask))
            missed = total - detected
            recall = detected / total if total > 0 else 0.0
            scores_atk = anomaly_scores[mask]

            attack_metrics[atk] = {
                "attack_family": atk,
                "total_samples": total,
                "detected_samples": detected,
                "missed_samples": missed,
                "recall": round(float(recall), 6),
                "detection_rate": round(float(recall), 6),
                "false_negative_count": missed,
                "mean_score": round(float(np.mean(scores_atk)), 6),
                "median_score": round(float(np.median(scores_atk)), 6),
                "std_score": round(float(np.std(scores_atk)), 6) if total > 1 else 0.0
            }

        return attack_metrics

    @staticmethod
    def analyze_threshold_sensitivity(
        scores: np.ndarray,
        y_true_bin: Optional[np.ndarray] = None,
        calibrated_threshold: float = -0.089914,
        percentiles: Tuple[float, ...] = (90.0, 95.0, 98.0, 99.0, 99.5, 99.9)
    ) -> Dict[str, Any]:
        """
        Produces exploratory threshold analysis without modifying deployed settings.
        Includes normal vs attack score distributions and sensitivity sweeps.
        """
        # Overall score distribution
        dist = {
            "mean": round(float(np.mean(scores)), 6),
            "std": round(float(np.std(scores)), 6),
            "min": round(float(np.min(scores)), 6),
            "max": round(float(np.max(scores)), 6),
            "median": round(float(np.median(scores)), 6),
            "mean_score": round(float(np.mean(scores)), 6),
            "std_score": round(float(np.std(scores)), 6),
            "min_score": round(float(np.min(scores)), 6),
            "max_score": round(float(np.max(scores)), 6),
            "p25": round(float(np.percentile(scores, 25)), 6),
            "p50": round(float(np.percentile(scores, 50)), 6),
            "p75": round(float(np.percentile(scores, 75)), 6),
            "p90": round(float(np.percentile(scores, 90)), 6),
            "p95": round(float(np.percentile(scores, 95)), 6),
            "p99": round(float(np.percentile(scores, 99)), 6),
            "p99_9": round(float(np.percentile(scores, 99.9)), 6)
        }

        # Normal vs Attack split
        normal_dist = None
        attack_dist = None
        if y_true_bin is not None:
            norm_scores = scores[y_true_bin == 0]
            if len(norm_scores) > 0:
                normal_dist = {
                    "count": len(norm_scores),
                    "mean": round(float(np.mean(norm_scores)), 6),
                    "std": round(float(np.std(norm_scores)), 6),
                    "median": round(float(np.median(norm_scores)), 6),
                    "p95": round(float(np.percentile(norm_scores, 95)), 6),
                    "p99": round(float(np.percentile(norm_scores, 99)), 6)
                }
            atk_scores = scores[y_true_bin == 1]
            if len(atk_scores) > 0:
                attack_dist = {
                    "count": len(atk_scores),
                    "mean": round(float(np.mean(atk_scores)), 6),
                    "std": round(float(np.std(atk_scores)), 6),
                    "median": round(float(np.median(atk_scores)), 6),
                    "p95": round(float(np.percentile(atk_scores, 95)), 6),
                    "p99": round(float(np.percentile(atk_scores, 99)), 6)
                }

        # Sensitivity sweep
        sensitivity_sweep = []
        for pct in percentiles:
            cand_thresh = float(np.percentile(scores, pct))
            preds = (scores >= cand_thresh).astype(int)
            anom_pct = float(np.mean(preds) * 100.0)

            sweep_item = {
                "percentile": pct,
                "candidate_threshold": round(cand_thresh, 6),
                "anomaly_rate_pct": round(anom_pct, 4),
                "is_deployed": bool(abs(cand_thresh - calibrated_threshold) < 1e-4)
            }

            if y_true_bin is not None:
                cm_res = WiFiAnomalyEvaluator.calculate_classification_metrics(y_true_bin, preds)
                m = cm_res["metrics"]
                sweep_item["precision"] = m["precision"]
                sweep_item["recall"] = m["recall"]
                sweep_item["f1_score"] = m["f1_score"]
                sweep_item["fpr"] = m["false_positive_rate"]

            sensitivity_sweep.append(sweep_item)

        return {
            "score_direction": "HIGHER_IS_MORE_SUSPICIOUS",
            "score_formula": "Score = -decision_function(X)",
            "calibrated_threshold": calibrated_threshold,
            "overall_distribution": dist,
            "normal_distribution": normal_dist,
            "attack_distribution": attack_dist,
            "sensitivity_sweep": sensitivity_sweep,
            "is_exploratory_only": True
        }

    @staticmethod
    def evaluate(
        y_true_labels: Optional[pd.Series],
        anomaly_scores: np.ndarray,
        binary_predictions: np.ndarray,
        threshold: float,
        model_name: str = "Model",
        pipeline_type: str = "LEVEL_A"
    ) -> Dict[str, Any]:
        """
        Unified evaluation endpoint for a single model pipeline.
        Distinguishes labeled vs unlabeled datasets, excluding unlabelled/unknown from ground truth.
        """
        total_records = len(anomaly_scores)
        anom_count = int(np.sum(binary_predictions == 1))
        anom_pct = round((anom_count / max(1, total_records)) * 100.0, 4)

        has_ground_truth = False
        audit_info = None
        class_metrics = None
        roc_data = None
        pr_data = None
        per_attack = None

        if y_true_labels is not None and not y_true_labels.empty:
            audit = LabelProcessor.audit_and_map_labels(y_true_labels)
            audit_info = audit["counts"]
            valid_mask = audit["is_valid_eval"].values

            # Labeled evaluation requires at least one valid sample
            if np.sum(valid_mask) > 0:
                has_ground_truth = True
                y_valid_cats = audit["mapped_categories"][valid_mask]
                y_valid_bin = (y_valid_cats == "ATTACK").astype(int).values
                scores_valid = anomaly_scores[valid_mask]
                preds_valid = binary_predictions[valid_mask]
                canonical_atks = audit["canonical_attacks"][valid_mask]

                class_metrics = WiFiAnomalyEvaluator.calculate_classification_metrics(
                    y_valid_bin, preds_valid
                )
                roc_data = WiFiAnomalyEvaluator.generate_roc_curve(
                    y_valid_bin, scores_valid, operating_threshold=threshold
                )
                pr_data = WiFiAnomalyEvaluator.generate_pr_curve(
                    y_valid_bin, scores_valid, operating_threshold=threshold
                )
                per_attack = WiFiAnomalyEvaluator.evaluate_per_attack(
                    canonical_atks, preds_valid, scores_valid
                )

        # Threshold analysis (score distributions)
        y_eval_bin = None
        if has_ground_truth:
            y_eval_bin = (audit["mapped_categories"][valid_mask] == "ATTACK").astype(int).values
            eval_scores = anomaly_scores[valid_mask]
        else:
            eval_scores = anomaly_scores

        thresh_analysis = WiFiAnomalyEvaluator.analyze_threshold_sensitivity(
            scores=eval_scores,
            y_true_bin=y_eval_bin,
            calibrated_threshold=threshold
        )

        # Flat metric compatibility bundle
        flat_metrics = None
        cm_dict = None
        if class_metrics:
            flat_metrics = dict(class_metrics["metrics"])
            flat_metrics["roc_auc"] = roc_data["roc_auc"] if roc_data else None
            flat_metrics["pr_auc"] = pr_data["pr_auc"] if pr_data else None
            cm_dict = class_metrics["confusion_matrix"]

        return {
            "model_name": model_name,
            "pipeline_type": pipeline_type,
            "threshold": float(threshold),
            "total_records": total_records,
            "anomaly_count": anom_count,
            "anomaly_pct": anom_pct,
            "has_ground_truth": has_ground_truth,
            "label_audit": audit_info,
            "confusion_matrix": cm_dict,
            "metrics": flat_metrics,
            "roc_curve": roc_data,
            "pr_curve": pr_data,
            "per_attack_metrics": per_attack,
            "threshold_analysis": thresh_analysis,
            "score_statistics": thresh_analysis["overall_distribution"]
        }

    @staticmethod
    def evaluate_dual_pipeline_arbitration(
        y_true_labels: Optional[pd.Series],
        score_a: np.ndarray,
        pred_a: np.ndarray,
        threshold_a: float,
        score_b: np.ndarray,
        pred_b: np.ndarray,
        threshold_b: float,
        arbitrated_alert: np.ndarray,
        arbitration_decision: List[str]
    ) -> Dict[str, Any]:
        """
        Evaluates Combined Dual-Level Pipeline (Level A 42-feat + Level B 7-feat).
        Maintains distinct result streams:
          1. Raw Level A (Packet Anomaly)
          2. Raw Level B (Channel Disruption)
          3. Final Arbitrated Alerts
          4. Suppressed Detections Accounting
        Reports how arbitration alters TP, FP, TN, FN, Precision, Recall, F1, and FPR.
        """
        eval_a = WiFiAnomalyEvaluator.evaluate(
            y_true_labels=y_true_labels,
            anomaly_scores=score_a,
            binary_predictions=pred_a,
            threshold=threshold_a,
            model_name="Level_A_IsolationForest",
            pipeline_type="LEVEL_A"
        )

        eval_b = WiFiAnomalyEvaluator.evaluate(
            y_true_labels=y_true_labels,
            anomaly_scores=score_b,
            binary_predictions=pred_b,
            threshold=threshold_b,
            model_name="Level_B_ChannelDetector",
            pipeline_type="LEVEL_B"
        )

        eval_arb = WiFiAnomalyEvaluator.evaluate(
            y_true_labels=y_true_labels,
            anomaly_scores=score_a,  # Anomaly score from primary packet detector
            binary_predictions=arbitrated_alert.astype(int),
            threshold=threshold_a,
            model_name="Combined_DualDetector_Arbitrated",
            pipeline_type="COMBINED_DUAL"
        )

        # Arbitration action breakdown
        decisions_series = pd.Series(arbitration_decision)
        decision_counts = decisions_series.value_counts().to_dict()

        # Suppressed alert accounting: Level A was anomalous, but final alert was suppressed
        suppressed_mask = (pred_a == 1) & (arbitrated_alert == 0)
        suppressed_count = int(np.sum(suppressed_mask))
        confirmed_count = int(np.sum(arbitrated_alert == 1))

        # Comparative deltas between Raw Level A and Final Arbitrated
        arbitration_impact = {
            "suppressed_detections_count": suppressed_count,
            "confirmed_alerts_count": confirmed_count,
            "decision_distribution": decision_counts,
            "tp_delta": None,
            "fp_delta": None,
            "precision_delta": None,
            "recall_delta": None,
            "f1_delta": None,
            "fpr_reduction": None
        }

        if eval_a["has_ground_truth"] and eval_arb["has_ground_truth"]:
            cm_a = eval_a["confusion_matrix"]
            cm_arb = eval_arb["confusion_matrix"]
            m_a = eval_a["metrics"]
            m_arb = eval_arb["metrics"]

            tp_d = cm_arb["true_positive"] - cm_a["true_positive"]
            fp_d = cm_arb["false_positive"] - cm_a["false_positive"]
            prec_d = (m_arb["precision"] - m_a["precision"]) if (m_arb["precision"] and m_a["precision"]) else None
            rec_d = (m_arb["recall"] - m_a["recall"]) if (m_arb["recall"] and m_a["recall"]) else None
            f1_d = (m_arb["f1_score"] - m_a["f1_score"]) if (m_arb["f1_score"] and m_a["f1_score"]) else None
            fpr_red = (m_a["false_positive_rate"] - m_arb["false_positive_rate"]) if (m_a["false_positive_rate"] and m_arb["false_positive_rate"]) else None

            arbitration_impact.update({
                "tp_delta": tp_d,
                "fp_delta": fp_d,
                "precision_delta": round(prec_d, 6) if prec_d is not None else None,
                "recall_delta": round(rec_d, 6) if rec_d is not None else None,
                "f1_delta": round(f1_d, 6) if f1_d is not None else None,
                "fpr_reduction": round(fpr_red, 6) if fpr_red is not None else None
            })

        return {
            "pipeline_type": "COMBINED_DUAL",
            "level_a_raw": eval_a,
            "level_b_raw": eval_b,
            "arbitrated": eval_arb,
            "arbitration_impact": arbitration_impact
        }
