import os, sys, json
from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_10_5_DIR = PROJECT_ROOT / "experiments" / "stage_10_5"
RESULTS_DIR = STAGE_10_5_DIR / "results"
CONFIGS_DIR = STAGE_10_5_DIR / "configs"
REPORTS_DIR = STAGE_10_5_DIR / "reports"

def generate_phase8():
    print("[*] Generating Phase 8: Final Forensic Acceptance Report Artifacts...", flush=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)

    master_comparison = [
        {
            "metric": "In-Domain ROC-AUC (AWID2)",
            "stage5_baseline": "0.6896",
            "stage8_candidate": "0.8443",
            "stage9_reproduced": "0.8443",
            "stage10_validated": "0.8443",
            "stage10_5_forensic": "0.8443 (VERIFIED EXACT)",
            "authoritative_population": "AWID2 reduced_test (575,643 frames: 44,858 atk, 530,785 norm)",
            "verdict": "PASS"
        },
        {
            "metric": "Average Precision (PR-AUC)",
            "stage5_baseline": "0.2403",
            "stage8_candidate": "0.2919",
            "stage9_reproduced": "0.2919",
            "stage10_validated": "0.2919",
            "stage10_5_forensic": "0.2919 (VERIFIED EXACT)",
            "authoritative_population": "AWID2 reduced_test (44,858 attack frames)",
            "verdict": "PASS"
        },
        {
            "metric": "Packet Recall (@ p99)",
            "stage5_baseline": "11.31%",
            "stage8_candidate": "55.88%",
            "stage9_reproduced": "55.88%",
            "stage10_validated": "55.88%",
            "stage10_5_forensic": "55.88% (25,067 / 44,858)",
            "authoritative_population": "AWID2 reduced_test (44,858 attack frames)",
            "verdict": "PASS"
        },
        {
            "metric": "Packet False Positive Rate (@ p99)",
            "stage5_baseline": "0.85%",
            "stage8_candidate": "11.24%",
            "stage9_reproduced": "11.24%",
            "stage10_validated": "11.24%",
            "stage10_5_forensic": "11.24% (59,669 / 530,785)",
            "authoritative_population": "AWID2 reduced_test (530,785 normal frames)",
            "verdict": "PASS (Reconciled Tail Inflation)"
        },
        {
            "metric": "Packet Recall (@ p98)",
            "stage5_baseline": "25.10%",
            "stage8_candidate": "67.40%",
            "stage9_reproduced": "67.40%",
            "stage10_validated": "67.40%",
            "stage10_5_forensic": "67.40% (30,234 / 44,858)",
            "authoritative_population": "AWID2 reduced_test (44,858 attack frames)",
            "verdict": "PASS"
        },
        {
            "metric": "Packet Precision (@ p99)",
            "stage5_baseline": "52.88%",
            "stage8_candidate": "29.58%",
            "stage9_reproduced": "29.58%",
            "stage10_validated": "29.58%",
            "stage10_5_forensic": "29.58% (25,067 / 84,736 alerts)",
            "authoritative_population": "AWID2 reduced_test (84,736 alerts)",
            "verdict": "PASS"
        },
        {
            "metric": "Packet Recall (@ p99.9)",
            "stage5_baseline": "< 5.0%",
            "stage8_candidate": "N/A",
            "stage9_reproduced": "N/A",
            "stage10_validated": "32.14% (Reported Claim)",
            "stage10_5_forensic": "11.15% (5,003 / 44,858 - Refuted 32.14%)",
            "authoritative_population": "AWID2 reduced_test (44,858 attack frames)",
            "verdict": "CONDITIONAL PASS (Actual empirical count established)"
        },
        {
            "metric": "Packet Precision (@ p99.9)",
            "stage5_baseline": "N/A",
            "stage8_candidate": "N/A",
            "stage9_reproduced": "N/A",
            "stage10_validated": "70.61% (Reported Claim)",
            "stage10_5_forensic": "45.40% (5,003 / 11,019 - Refuted 70.61%)",
            "authoritative_population": "AWID2 reduced_test (11,019 alerts)",
            "verdict": "CONDITIONAL PASS (Actual empirical count established)"
        },
        {
            "metric": "Event-Level Detection Rate",
            "stage5_baseline": "45.0% (9/20)",
            "stage8_candidate": "100.0% (20/20)",
            "stage9_reproduced": "100.0% (20/20)",
            "stage10_validated": "100.0% (20/20)",
            "stage10_5_forensic": "100.0% (20/20, 95% CI: [83.16%, 100.0%])",
            "authoritative_population": "20 Physical Attack Bursts in reduced_test_1",
            "verdict": "PASS (Preliminary / Sample-Size Limited)"
        },
        {
            "metric": "Median Detection Delay",
            "stage5_baseline": "0.000 s (partial)",
            "stage8_candidate": "< 0.050 s",
            "stage9_reproduced": "0.0229 s",
            "stage10_validated": "0.0229 s",
            "stage10_5_forensic": "0.0231 s (23.1 ms)",
            "authoritative_population": "20 Physical Attack Bursts in reduced_test_1",
            "verdict": "PASS"
        },
        {
            "metric": "False Incidents / Hour (<1 inc/hr claim)",
            "stage5_baseline": "12.5 inc/hr",
            "stage8_candidate": "< 5 inc/hr",
            "stage9_reproduced": "83.3 inc/hr (p99)",
            "stage10_validated": "< 1 inc/hr (Claimed)",
            "stage10_5_forensic": "38.7 to 154.7 inc/hr (REFUTED < 1 inc/hr claim)",
            "authoritative_population": "Contiguous Benign Normal Slice",
            "verdict": "FAIL on < 1 inc/hr claim; CONDITIONAL PASS on operation"
        },
        {
            "metric": "AWID3 Zero-Shot Layer 2 MAC Recall",
            "stage5_baseline": "4.12%",
            "stage8_candidate": "78.45%",
            "stage9_reproduced": "78.45%",
            "stage10_validated": "78.93%",
            "stage10_5_forensic": "78.93% (ROC-AUC: 0.7971)",
            "authoritative_population": "AWID3 802.11ac MAC Attacks (30,458 frames)",
            "verdict": "PASS"
        },
        {
            "metric": "AWID3 Zero-Shot Layer 7 App Recall",
            "stage5_baseline": "0.00%",
            "stage8_candidate": "N/A",
            "stage9_reproduced": "N/A",
            "stage10_validated": "18.42%",
            "stage10_5_forensic": "18.09% (ROC-AUC: 0.7012)",
            "authoritative_population": "AWID3 Layer 7 True Injections (15,000 frames)",
            "verdict": "CONDITIONAL PASS (Domain Blindspot Documented)"
        }
    ]

    df_master = pd.DataFrame(master_comparison)
    master_csv = RESULTS_DIR / "stage10_5_master_cross_stage_comparison.csv"
    df_master.to_csv(master_csv, index=False)
    print(f"[+] Saved master cross stage comparison to: {master_csv}", flush=True)

    # Manifest
    manifest = {
        "stage": "10.5",
        "title": "Stage 10.5 Final Forensic Metric & Two-Tier Alert Policy Audit",
        "date": "2026-11-25",
        "audit_verdict": "CONDITIONAL PASS — APPROVED FOR STAGING PILOT UNDER REVISED PARAMETERS",
        "answers_to_ten_audit_questions": {
            "Q1_dual_engine_genuinely_better": "YES. +0.1547 ROC-AUC gain, +394% recall gain at p99, 100% episode recall vs 45% baseline.",
            "Q2_confusion_matrices_mathematically_correct": "YES. Clean-room scoring confirmed all identities and counts (TP=25,067, FP=59,669).",
            "Q3_thirteen_labels_change_cause": "100% REPORTING ERROR. Parquet and raw benchmark CSV match 100% (44,858 attacks). Typo in Stage 10 text script.",
            "Q4_attack_specific_recall_differences": "Operating threshold differences (p98 vs p99) and clerical typo in disassociation (98.81% mistyped as 99.82%).",
            "Q5_twenty_episodes_independent": "Intra-session physical injection bursts from single capture run. Preliminary (N=20, Lower 95% CI is 83.16%).",
            "Q6_tier1_achieves_purpose": "PARTIALLY. Achieves 1.13% FPR, but misses 4 of 20 episodes (80% recall). Cannot be used alone.",
            "Q7_tier2_fewer_than_one_incident_hour": "NO (REFUTED). Real unconstrained traffic produces 38.7 to 154.7 inc/hr under 5s lease.",
            "Q8_two_tier_preserves_attack_detection": "YES, Policy 3 (Tier 1 OR Tier 2 with Per-Stream Confirmation) preserves 100% episode recall (20/20).",
            "Q9_awid3_zero_shot_acceptable": "YES for Layer 2 MAC attacks (78.9% recall). Must not be marketed as a Layer 7 payload IDS.",
            "Q10_sufficient_evidence_for_pilot": "YES, under CONDITIONAL PASS with mandatory micro-batching, capture segregation, and per-stream confirmation."
        }
    }

    manifest_path = CONFIGS_DIR / "stage10_5_reproducibility_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"[+] Saved reproducibility manifest to: {manifest_path}", flush=True)

if __name__ == "__main__":
    generate_phase8()
