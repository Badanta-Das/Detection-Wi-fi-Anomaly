"""
src/pipeline/awid2_pipeline/stage_5_evaluator.py
================================================
Post-scoring evaluation module for Stage 5 AWID2 50k Experiment.
Strictly decoupled from model training and scoring:
Labels are loaded ONLY after anomaly scores are fully generated and persisted.
Excludes UNKNOWN_TRUNCATED labels from evaluation metrics.
Computes ROC-AUC, PR-AUC, confusion matrices, per-attack breakdowns, and Plotly visualizations.
"""

import os
import json
import numpy as np
import pandas as pd
from typing import Dict, List, Any, Optional, Tuple
from sklearn.metrics import (
    roc_auc_score,
    average_precision_score,
    roc_curve,
    precision_recall_curve,
    confusion_matrix
)
import plotly.graph_objects as go
from plotly.subplots import make_subplots


def compute_binary_metrics(
    y_true: np.ndarray,
    preds: np.ndarray,
    threshold: float
) -> Dict[str, Any]:
    """Calculates full binary confusion matrix and classification metrics."""
    tn, fp, fn, tp = confusion_matrix(y_true, preds, labels=[0, 1]).ravel()
    total = int(tp + fp + tn + fn)

    accuracy = float((tp + tn) / total) if total > 0 else 0.0
    precision = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
    specificity = float(tn / (tn + fp)) if (tn + fp) > 0 else 0.0
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0

    f1 = float(2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "threshold": round(float(threshold), 6),
        "true_positives": int(tp),
        "false_positives": int(fp),
        "true_negatives": int(tn),
        "false_negatives": int(fn),
        "total_samples": total,
        "accuracy": round(accuracy, 6),
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "specificity": round(specificity, 6),
        "false_positive_rate": round(fpr, 6),
        "false_negative_rate": round(fnr, 6),
        "f1_score": round(f1, 6)
    }


def compute_per_attack_recall(
    y_str_labels: pd.Series,
    preds: np.ndarray,
    scores: np.ndarray
) -> Dict[str, Dict[str, Any]]:
    """Calculates recall and score distribution per attack class."""
    breakdown = {}
    df = pd.DataFrame({"label": y_str_labels, "pred": preds, "score": scores})

    for lbl, group in df.groupby("label"):
        cnt = len(group)
        tp = int((group["pred"] == 1).sum()) if lbl != "normal" else int((group["pred"] == 0).sum())
        rate = round(tp / cnt * 100.0, 2)
        breakdown[str(lbl)] = {
            "sample_count": cnt,
            "correctly_classified": tp,
            "rate_pct": rate,
            "mean_score": round(float(group["score"].mean()), 6),
            "median_score": round(float(group["score"].median()), 6),
            "std_score": round(float(group["score"].std()), 6) if cnt > 1 else 0.0
        }
    return breakdown


def evaluate_model_performance(
    model_name: str,
    scores: np.ndarray,
    y_raw_cls: pd.Series,
    y_raw_atk: pd.Series,
    train_thresholds: Dict[str, float],
    inference_duration: float,
    peak_memory_mb: float
) -> Dict[str, Any]:
    """
    Evaluates anomaly detection scores against ground truth labels.
    Only called AFTER model scoring is complete.
    """
    # 1. Filter out any UNKNOWN_TRUNCATED records
    valid_mask = (y_raw_cls != "UNKNOWN_TRUNCATED") & (y_raw_cls.notna())
    n_excluded = int((~valid_mask).sum())
    if n_excluded > 0:
        print(f"[!] Warning: Excluded {n_excluded} UNKNOWN_TRUNCATED records from evaluation.")

    scores_val = scores[valid_mask.values]
    cls_val = y_raw_cls[valid_mask].astype(str).str.lower()
    atk_val = y_raw_atk[valid_mask].astype(str).str.lower()

    # Binary ground truth: 0 = normal, 1 = attack
    y_true_bin = (cls_val != "normal").astype(int).values

    n_normal = int((y_true_bin == 0).sum())
    n_attack = int((y_true_bin == 1).sum())
    total_eval = len(y_true_bin)

    print(f"[*] Evaluation ground truth ({model_name}): Total={total_eval:,} (Normal={n_normal:,}, Attack={n_attack:,})")

    # 2. Threshold-independent metrics
    roc_auc = float(roc_auc_score(y_true_bin, scores_val))
    pr_auc = float(average_precision_score(y_true_bin, scores_val))

    # ROC & PR curves for plotting
    fpr_arr, tpr_arr, roc_th = roc_curve(y_true_bin, scores_val)
    prec_arr, rec_arr, pr_th = precision_recall_curve(y_true_bin, scores_val)

    # 3. Threshold-dependent binary evaluations across training-derived operating points
    threshold_evaluations = {}
    for th_name, th_val in train_thresholds.items():
        preds = (scores_val >= th_val).astype(int)
        metrics = compute_binary_metrics(y_true_bin, preds, th_val)
        threshold_evaluations[th_name] = metrics

    # Primary operating point: 95th percentile of training data
    primary_th_key = "train_p95" if "train_p95" in threshold_evaluations else list(train_thresholds.keys())[0]
    primary_metrics = threshold_evaluations[primary_th_key]
    primary_preds = (scores_val >= train_thresholds[primary_th_key]).astype(int)

    # 4. Attack breakdown at primary operating point
    macro_breakdown = compute_per_attack_recall(cls_val, primary_preds, scores_val)
    micro_breakdown = compute_per_attack_recall(atk_val, primary_preds, scores_val)

    # 5. Score distribution separation
    norm_scores = scores_val[y_true_bin == 0]
    atk_scores = scores_val[y_true_bin == 1]

    score_distributions = {
        "normal": {
            "count": len(norm_scores),
            "min": round(float(np.min(norm_scores)), 6),
            "p25": round(float(np.percentile(norm_scores, 25)), 6),
            "median": round(float(np.median(norm_scores)), 6),
            "mean": round(float(np.mean(norm_scores)), 6),
            "p75": round(float(np.percentile(norm_scores, 75)), 6),
            "p95": round(float(np.percentile(norm_scores, 95)), 6),
            "p99": round(float(np.percentile(norm_scores, 99)), 6),
            "max": round(float(np.max(norm_scores)), 6),
            "std": round(float(np.std(norm_scores)), 6)
        },
        "attack": {
            "count": len(atk_scores),
            "min": round(float(np.min(atk_scores)), 6),
            "p25": round(float(np.percentile(atk_scores, 25)), 6),
            "median": round(float(np.median(atk_scores)), 6),
            "mean": round(float(np.mean(atk_scores)), 6),
            "p75": round(float(np.percentile(atk_scores, 75)), 6),
            "p95": round(float(np.percentile(atk_scores, 95)), 6),
            "p99": round(float(np.percentile(atk_scores, 99)), 6),
            "max": round(float(np.max(atk_scores)), 6),
            "std": round(float(np.std(atk_scores)), 6)
        }
    }

    # Downsample curves for JSON storage
    max_pts = 100
    indices = np.linspace(0, len(fpr_arr) - 1, min(max_pts, len(fpr_arr)), dtype=int)
    roc_points = [{"fpr": round(float(fpr_arr[i]), 5), "tpr": round(float(tpr_arr[i]), 5)} for i in indices]

    indices_pr = np.linspace(0, len(rec_arr) - 1, min(max_pts, len(rec_arr)), dtype=int)
    pr_points = [{"recall": round(float(rec_arr[i]), 5), "precision": round(float(prec_arr[i]), 5)} for i in indices_pr]

    results = {
        "model_name": model_name,
        "total_evaluated_records": total_eval,
        "ground_truth_counts": {"normal": n_normal, "attack": n_attack},
        "roc_auc": round(roc_auc, 6),
        "average_precision_pr_auc": round(pr_auc, 6),
        "primary_operating_threshold": primary_metrics,
        "all_operating_thresholds": threshold_evaluations,
        "score_distributions": score_distributions,
        "macro_attack_breakdown": macro_breakdown,
        "micro_attack_breakdown": micro_breakdown,
        "curve_samples": {"roc": roc_points, "pr": pr_points},
        "inference_duration_seconds": round(inference_duration, 3),
        "inference_throughput_fps": round(total_eval / inference_duration, 1) if inference_duration > 0 else 0.0,
        "peak_memory_mb": round(peak_memory_mb, 2)
    }

    print(f"[+] {model_name} Evaluation: ROC-AUC={roc_auc:.4f}, PR-AUC={pr_auc:.4f}, Primary F1={primary_metrics['f1_score']:.4f}")
    return results, (fpr_arr, tpr_arr, prec_arr, rec_arr)


def generate_evaluation_plots(
    iforest_res: Dict[str, Any],
    pca_res: Dict[str, Any],
    iforest_curves: Tuple,
    pca_curves: Tuple,
    pca_explained_variance: List[float],
    pca_cumulative_variance: List[float],
    output_dir: str
):
    """Generates interactive Plotly visualizations and saves HTML files."""
    os.makedirs(output_dir, exist_ok=True)

    # 1. Combined ROC Curve
    fig_roc = go.Figure()
    fig_roc.add_trace(go.Scatter(
        x=iforest_curves[0], y=iforest_curves[1],
        mode="lines", name=f"Isolation Forest (AUC = {iforest_res['roc_auc']:.4f})",
        line=dict(color="#1f77b4", width=2.5)
    ))
    fig_roc.add_trace(go.Scatter(
        x=pca_curves[0], y=pca_curves[1],
        mode="lines", name=f"PCA Reconstruction (AUC = {pca_res['roc_auc']:.4f})",
        line=dict(color="#ff7f0e", width=2.5)
    ))
    fig_roc.add_trace(go.Scatter(
        x=[0, 1], y=[0, 1], mode="lines", name="Random Guess",
        line=dict(color="gray", dash="dash")
    ))
    fig_roc.update_layout(
        title="ROC Curves — AWID2 50k Baseline Model Comparison",
        xaxis_title="False Positive Rate",
        yaxis_title="True Positive Rate (Recall)",
        template="plotly_white",
        width=850, height=550
    )
    fig_roc.write_html(os.path.join(output_dir, "roc_curves.html"))

    # 2. Combined Precision-Recall Curve
    fig_pr = go.Figure()
    fig_pr.add_trace(go.Scatter(
        x=iforest_curves[3], y=iforest_curves[2],
        mode="lines", name=f"Isolation Forest (PR-AUC = {iforest_res['average_precision_pr_auc']:.4f})",
        line=dict(color="#1f77b4", width=2.5)
    ))
    fig_pr.add_trace(go.Scatter(
        x=pca_curves[3], y=pca_curves[2],
        mode="lines", name=f"PCA Reconstruction (PR-AUC = {pca_res['average_precision_pr_auc']:.4f})",
        line=dict(color="#ff7f0e", width=2.5)
    ))
    fig_pr.update_layout(
        title="Precision-Recall Curves — AWID2 50k Baseline Model Comparison",
        xaxis_title="Recall",
        yaxis_title="Precision",
        template="plotly_white",
        width=850, height=550
    )
    fig_pr.write_html(os.path.join(output_dir, "precision_recall_curves.html"))

    # 3. PCA Explained Variance Plot
    n_comp = len(pca_explained_variance)
    x_comps = list(range(1, n_comp + 1))
    fig_pca = make_subplots(specs=[[{"secondary_y": True}]])
    fig_pca.add_trace(
        go.Bar(x=x_comps, y=pca_explained_variance, name="Individual Explained Variance", marker_color="#4682b4"),
        secondary_y=False
    )
    fig_pca.add_trace(
        go.Scatter(x=x_comps, y=pca_cumulative_variance, name="Cumulative Explained Variance", line=dict(color="#d62728", width=3)),
        secondary_y=True
    )
    fig_pca.add_hline(y=0.90, line_dash="dash", line_color="green", annotation_text="90% Variance Threshold", secondary_y=True)
    fig_pca.add_hline(y=0.95, line_dash="dash", line_color="purple", annotation_text="95% Variance Threshold", secondary_y=True)
    fig_pca.update_layout(
        title="PCA Explained Variance by Component — AWID2 45 Features (50k Training)",
        xaxis_title="Principal Component Number",
        template="plotly_white",
        width=950, height=550
    )
    fig_pca.update_yaxes(title_text="Individual Variance Ratio", secondary_y=False)
    fig_pca.update_yaxes(title_text="Cumulative Variance Ratio", range=[0, 1.05], secondary_y=True)
    fig_pca.write_html(os.path.join(output_dir, "pca_explained_variance.html"))

    # 4. Score Distribution Histograms
    for res, name, fname in [
        (iforest_res, "Isolation Forest", "score_distributions_iforest.html"),
        (pca_res, "PCA Reconstruction Error", "score_distributions_pca.html")
    ]:
        dist = res["score_distributions"]
        fig_dist = go.Figure()
        fig_dist.add_trace(go.Box(
            q1=[dist["normal"]["p25"]], median=[dist["normal"]["median"]],
            q3=[dist["normal"]["p75"]], lowerfence=[dist["normal"]["min"]],
            upperfence=[dist["normal"]["p95"]], mean=[dist["normal"]["mean"]],
            name="Normal Frames", marker_color="#2ca02c"
        ))
        fig_dist.add_trace(go.Box(
            q1=[dist["attack"]["p25"]], median=[dist["attack"]["median"]],
            q3=[dist["attack"]["p75"]], lowerfence=[dist["attack"]["min"]],
            upperfence=[dist["attack"]["p95"]], mean=[dist["attack"]["mean"]],
            name="Attack Frames", marker_color="#d62728"
        ))
        fig_dist.update_layout(
            title=f"Score Distribution: Normal vs Attack — {name}",
            yaxis_title="Anomaly Score",
            template="plotly_white",
            width=750, height=500
        )
        fig_dist.write_html(os.path.join(output_dir, fname))

    print(f"[+] All interactive evaluation plots saved to {output_dir}")
