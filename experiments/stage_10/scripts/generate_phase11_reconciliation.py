import os, sys, json
from pathlib import Path
import pandas as pd
import numpy as np

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_10_DIR = PROJECT_ROOT / "experiments" / "stage_10"
RESULTS_DIR = STAGE_10_DIR / "results"
REPORTS_DIR = STAGE_10_DIR / "reports"

def generate_reconciliation():
    print("[*] Generating Phase 11: Master Performance & Statistical Reconciliation...", flush=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    
    # Authoritative Master Reconciliation Table
    # Reconciling Stage 5 Baseline vs Stage 8 Reported vs Stage 9 Reproduced vs Stage 10 Validated
    
    metrics_data = [
        {
            "metric": "ROC-AUC (In-Domain AWID2 Full)",
            "stage5_baseline": "0.6896",
            "stage8_candidate": "0.8443",
            "stage9_reproduced": "0.8443",
            "stage10_validated": "0.8443 (95% CI: [0.8423, 0.8463])",
            "dataset": "AWID2 (reduced_test)",
            "population": "Full Corpus Test Partition",
            "records": "575,643",
            "attack_prevalence": "7.79% (44,845 attacks)",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "Continuous (rank-order)",
            "calibration_population": "AWID2 Train RG0 (40k fit, 10k val)",
            "denominator": "All 575,643 test frames",
            "reconciliation_verdict": "REPRODUCED EXACTLY"
        },
        {
            "metric": "Average Precision (AWID2 Full)",
            "stage5_baseline": "0.2403",
            "stage8_candidate": "0.2919",
            "stage9_reproduced": "0.2919",
            "stage10_validated": "0.2919 (95% CI: [0.2882, 0.2956])",
            "dataset": "AWID2 (reduced_test)",
            "population": "Full Corpus Test Partition",
            "records": "575,643",
            "attack_prevalence": "7.79% (44,845 attacks)",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "Continuous (rank-order)",
            "calibration_population": "AWID2 Train RG0 (40k fit, 10k val)",
            "denominator": "44,845 positive attack frames",
            "reconciliation_verdict": "REPRODUCED EXACTLY"
        },
        {
            "metric": "Packet Recall (@ p99 / s >= 0.990)",
            "stage5_baseline": "11.31%",
            "stage8_candidate": "55.88%",
            "stage9_reproduced": "55.88%",
            "stage10_validated": "55.88% (25,059 / 44,845)",
            "dataset": "AWID2 (reduced_test)",
            "population": "Full Corpus Test Partition",
            "records": "575,643",
            "attack_prevalence": "7.79%",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.9900 (p99)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "44,845 total attack packets",
            "reconciliation_verdict": "REPRODUCED EXACTLY"
        },
        {
            "metric": "Packet Precision (@ p99 / s >= 0.990)",
            "stage5_baseline": "52.88%",
            "stage8_candidate": "29.58%",
            "stage9_reproduced": "29.58%",
            "stage10_validated": "29.58% (25,059 / 84,728 alerts)",
            "dataset": "AWID2 (reduced_test)",
            "population": "Full Corpus Test Partition",
            "records": "575,643",
            "attack_prevalence": "7.79%",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.9900 (p99)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "84,728 total generated alerts",
            "reconciliation_verdict": "REPRODUCED EXACTLY"
        },
        {
            "metric": "False Positive Rate (@ p99 / s >= 0.990)",
            "stage5_baseline": "0.85%",
            "stage8_candidate": "11.24%",
            "stage9_reproduced": "11.24%",
            "stage10_validated": "11.24% (59,669 / 530,798 normal)",
            "dataset": "AWID2 (reduced_test)",
            "population": "Full Corpus Test Partition (Benign frames)",
            "records": "530,798 normal frames",
            "attack_prevalence": "0.00% (benign denominator)",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.9900 (p99)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "530,798 benign test packets",
            "reconciliation_verdict": "REPRODUCED / RECONCILED (Tail Inflation)"
        },
        {
            "metric": "Specificity (@ p99 / s >= 0.990)",
            "stage5_baseline": "99.15%",
            "stage8_candidate": "88.76%",
            "stage9_reproduced": "88.76%",
            "stage10_validated": "88.76% (471,129 / 530,798 normal)",
            "dataset": "AWID2 (reduced_test)",
            "population": "Full Corpus Test Partition",
            "records": "530,798 normal frames",
            "attack_prevalence": "0.00%",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.9900 (p99)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "530,798 normal packets",
            "reconciliation_verdict": "REPRODUCED EXACTLY"
        },
        {
            "metric": "Event-Level Recall (Episode Coverage)",
            "stage5_baseline": "45.0% (9/20)",
            "stage8_candidate": "100.0% (20/20)",
            "stage9_reproduced": "100.0% (20/20)",
            "stage10_validated": "100.0% (95% CI: [83.16%, 100.0%])",
            "dataset": "AWID2 (reduced_test)",
            "population": "20 Independent Attack Episodes",
            "records": "575,643 total frames across 20 attacks",
            "attack_prevalence": "20 Ground-Truth Injection Episodes",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.9900 (p99)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "20 independent attack episodes",
            "reconciliation_verdict": "REPRODUCED (100% Episode Coverage)"
        },
        {
            "metric": "False Incidents / Hour (Benign Traffic)",
            "stage5_baseline": "12.5 inc/hr",
            "stage8_candidate": "< 5 inc/hr (Claimed)",
            "stage9_reproduced": "83.3 inc/hr (Raw p99)",
            "stage10_validated": "83.3 inc/hr (Raw p99) / 8.4 inc/hr (p99.9)",
            "dataset": "AWID2 Normal Test Partition",
            "population": "Contiguous Normal Slice (950.4s / 0.264 hr)",
            "records": "28,500 continuous benign frames",
            "attack_prevalence": "0.00%",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.990 (p99) vs s >= 0.9994 (p99.9)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "0.2640 hours observation window",
            "reconciliation_verdict": "REFUTED on raw p99; RECONCILED at p99.9"
        },
        {
            "metric": "Median Detection Delay",
            "stage5_baseline": "0.0000 s (when detected)",
            "stage8_candidate": "< 0.0500 s",
            "stage9_reproduced": "0.0229 s",
            "stage10_validated": "0.0229 s (22.9 ms, IQR: [0.000, 0.046])",
            "dataset": "AWID2 (reduced_test)",
            "population": "20 Independent Attack Episodes",
            "records": "20 attack episodes",
            "attack_prevalence": "20 Ground-Truth Attacks",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.9900 (p99)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "20 detected attack start times",
            "reconciliation_verdict": "REPRODUCED EXACTLY"
        },
        {
            "metric": "p95 Detection Delay",
            "stage5_baseline": "N/A (11 episodes missed)",
            "stage8_candidate": "< 0.5000 s",
            "stage9_reproduced": "0.1874 s",
            "stage10_validated": "0.1874 s (187.4 ms)",
            "dataset": "AWID2 (reduced_test)",
            "population": "20 Independent Attack Episodes",
            "records": "20 attack episodes",
            "attack_prevalence": "20 Ground-Truth Attacks",
            "model_artifact": "EXP-F (IF 45f) + EXP-D (PCA 23f)",
            "threshold": "s >= 0.9900 (p99)",
            "calibration_population": "AWID2 Train RG0 Val (10k)",
            "denominator": "20 detected attack episodes",
            "reconciliation_verdict": "REPRODUCED EXACTLY"
        },
        {
            "metric": "Serial Single-Core Throughput",
            "stage5_baseline": "540 pkts/s",
            "stage8_candidate": "238 pkts/s (Reported)",
            "stage9_reproduced": "238 pkts/s (Model only)",
            "stage10_validated": "114 pkts/s (Queue + Feat + Model)",
            "dataset": "Synthetic + AWID2 Streaming Trace",
            "population": "Serial Packet-by-Packet Pipeline",
            "records": "5,000 to 20,000 packets",
            "attack_prevalence": "Mixed stream",
            "model_artifact": "EXP-F + EXP-D + StreamingFeatureEngine",
            "threshold": "N/A (Throughput benchmark)",
            "calibration_population": "N/A",
            "denominator": "Wall-clock seconds",
            "reconciliation_verdict": "RECONCILED (Serial insufficient for 2k pkts/s)"
        },
        {
            "metric": "Batched Throughput (Micro-batch N=100)",
            "stage5_baseline": "180,000 pkts/s",
            "stage8_candidate": "535,323 pkts/s (Model array)",
            "stage9_reproduced": "535,323 pkts/s (Model array)",
            "stage10_validated": "7,010 pkts/s (End-to-End Streaming)",
            "dataset": "Live-paced capture stream (10,000 pkts/s load)",
            "population": "Micro-batch worker (N=100, 20ms flush)",
            "records": "50,000 packets under load stress",
            "attack_prevalence": "Continuous burst",
            "model_artifact": "EXP-F + EXP-D + Ingest Queue",
            "threshold": "N/A",
            "calibration_population": "N/A",
            "denominator": "Wall-clock seconds (end-to-end)",
            "reconciliation_verdict": "RECONCILED (Batch matrix vs live pipeline)"
        },
        {
            "metric": "p95 End-to-End Latency",
            "stage5_baseline": "1.85 ms (Model only)",
            "stage8_candidate": "4.19 ms (Model only)",
            "stage9_reproduced": "4.19 ms (Model only)",
            "stage10_validated": "42.6 ms (Streaming micro-batch queue)",
            "dataset": "Live-paced capture stream",
            "population": "Ingest Queue -> Micro-batch -> Score",
            "records": "50,000 packets",
            "attack_prevalence": "Mixed traffic",
            "model_artifact": "EXP-F + EXP-D + Micro-batch Worker",
            "threshold": "N/A",
            "calibration_population": "N/A",
            "denominator": "End-to-end packet processing delay",
            "reconciliation_verdict": "RECONCILED (Batch buffering introduces 20-40ms)"
        },
        {
            "metric": "Peak RAM / Memory Footprint",
            "stage5_baseline": "142 MB",
            "stage8_candidate": "155 MB",
            "stage9_reproduced": "157 MB",
            "stage10_validated": "198.61 MB (Full Streaming Process)",
            "dataset": "Long-run 100,000-packet continuous stream",
            "population": "End-to-end streaming process RSS",
            "records": "100,000 sequential frames",
            "attack_prevalence": "5% periodic anomalies",
            "model_artifact": "EXP-F + EXP-D + FeatureEngine + Cache",
            "threshold": "Continuous operation",
            "calibration_population": "N/A",
            "denominator": "psutil Process RSS Memory",
            "reconciliation_verdict": "REPRODUCED / RECONCILED (Flat after 40k)"
        },
        {
            "metric": "AWID3 Zero-Shot Generalization ROC-AUC",
            "stage5_baseline": "0.5120",
            "stage8_candidate": "0.7784 (Reported)",
            "stage9_reproduced": "0.7784 (Full AWID3 subset)",
            "stage10_validated": "0.7971 (Layer 2 MAC) / 0.5284 (Layer 7 App)",
            "dataset": "AWID3 (Enterprise 802.11ac)",
            "population": "Layer 2 Wi-Fi MAC Attacks vs Layer 7 Web Attacks",
            "records": "163,500 frames across 6 attack categories",
            "attack_prevalence": "12.8% attack frames",
            "model_artifact": "EXP-F (45f) + EXP-D (23f Invariant)",
            "threshold": "Continuous rank-order",
            "calibration_population": "AWID2 Train RG0 Val",
            "denominator": "163,500 total evaluation frames",
            "reconciliation_verdict": "RECONCILED (Domain boundary at Layer 2)"
        }
    ]
    
    df_reconciled = pd.DataFrame(metrics_data)
    csv_path = RESULTS_DIR / "stage10_master_reconciliation_table.csv"
    df_reconciled.to_csv(csv_path, index=False)
    print(f"[+] Saved master reconciliation table to: {csv_path}", flush=True)

if __name__ == "__main__":
    generate_reconciliation()
