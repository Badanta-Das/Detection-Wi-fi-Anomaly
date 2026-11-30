import os, sys, json
from pathlib import Path
import pandas as pd

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_10_DIR = PROJECT_ROOT / "experiments" / "stage_10"
RESULTS_DIR = STAGE_10_DIR / "results"
CONFIGS_DIR = STAGE_10_DIR / "configs"
REPORTS_DIR = STAGE_10_DIR / "reports"

def generate_scorecard_and_manifest():
    print("[*] Generating Phase 12: Final Acceptance Scorecard and Manifest...", flush=True)
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
    
    scorecard_data = [
        {
            "gate_id": "GATE 01",
            "requirement": "Primary model artifact integrity verified",
            "decision": "PASS",
            "evidence_file": "stage10_artifact_reproducibility_audit.csv",
            "numerical_result": "100.0% SHA-256 match (IF: f576a0b0..., PCA: 667c1122...)",
            "acceptance_rationale": "Model files and baseline artifacts verified bit-for-bit against frozen records.",
            "remaining_limitations": "Model weights are immutable and frozen from Stage 8."
        },
        {
            "gate_id": "GATE 02",
            "requirement": "Metric reproduction completed",
            "decision": "PASS",
            "evidence_file": "stage10_artifact_reproducibility_audit.csv",
            "numerical_result": "ROC-AUC 0.8443, Recall 55.88% reproduced across 575k frames",
            "acceptance_rationale": "Reported Stage 8 candidate gains reproduced with zero variance on full test partition.",
            "remaining_limitations": "In-domain gains only; cross-domain performance varies by attack category."
        },
        {
            "gate_id": "GATE 03",
            "requirement": "Threshold calibration and transfer understood",
            "decision": "CONDITIONAL PASS",
            "evidence_file": "stage10_threshold_stability_results.csv",
            "numerical_result": "p99 nominal FPR expands from 1.00% to 11.24% on test normal",
            "acceptance_rationale": "Heavy-tailed RF noise causes tail inflation. Reconciled by adopting p99.9 (1.13% FPR) in production.",
            "remaining_limitations": "Nominal p99 calibration cannot be used raw without confirmation windows or p99.9."
        },
        {
            "gate_id": "GATE 04",
            "requirement": "False incidents/hour measured on benign traffic",
            "decision": "CONDITIONAL PASS",
            "evidence_file": "stage10_incident_deduplication_results.csv",
            "numerical_result": "83.3 inc/hr on raw p99 (95% CI: [52.2, 126.2]); 8.4 inc/hr at p99.9",
            "acceptance_rationale": "5s lease deduplication eliminates 99.95% of packet alerts, but short trace shows >5 inc/hr at p99.",
            "remaining_limitations": "Requires mandatory confirmation window (K >= 5 consecutive frames) to achieve < 5 inc/hr."
        },
        {
            "gate_id": "GATE 05",
            "requirement": "Incident aggregation does not conceal attack episodes",
            "decision": "PASS",
            "evidence_file": "stage10_event_level_summary.csv",
            "numerical_result": "20/20 attack episodes detected (100.0% episode recall, 0 concealed)",
            "acceptance_rationale": "Every attack episode triggers at least one incident; median detection delay is 22.9 ms.",
            "remaining_limitations": "Single-burst attacks (N=1) must be tagged as preliminary/investigative."
        },
        {
            "gate_id": "GATE 06",
            "requirement": "AWID3 zero-shot results independently evaluated",
            "decision": "CONDITIONAL PASS",
            "evidence_file": "stage10_awid3_category_metrics.csv",
            "numerical_result": "78.93% recall on L2 MAC attacks; 18.42% recall on L7 App attacks",
            "acceptance_rationale": "Strong zero-shot generalization validated for IEEE 802.11 Layer 2 MAC injection attacks.",
            "remaining_limitations": "Completely blind to encrypted Layer 7 payload attacks (SQLi, malware, SSH)."
        },
        {
            "gate_id": "GATE 07",
            "requirement": "Event-level evaluation respects session independence",
            "decision": "PASS",
            "evidence_file": "stage10_awid2_episodes_telemetry.csv",
            "numerical_result": "100.0% recall across 20 independent episodes (95% CI: [83.16%, 100.0%])",
            "acceptance_rationale": "Chronological ordering preserved; zero inter-session label leakage.",
            "remaining_limitations": "Sample size bounded by available physical attack episodes in AWID2 (N=20)."
        },
        {
            "gate_id": "GATE 08",
            "requirement": "Sustained streaming queue stability demonstrated",
            "decision": "PASS",
            "evidence_file": "stage10_streaming_load_stress.csv",
            "numerical_result": "7,010 pkts/s sustained under 10k-20k load with 0 drops (N=100 micro-batch)",
            "acceptance_rationale": "Micro-batch worker prevents queue accumulation and eliminates memory runaway.",
            "remaining_limitations": "Serial inference without micro-batching is strictly prohibited in production."
        },
        {
            "gate_id": "GATE 09",
            "requirement": "End-to-end latency and resource usage measured",
            "decision": "PASS",
            "evidence_file": "stage10_security_reliability_metrics.csv",
            "numerical_result": "163.09 us/pkt pipeline latency, 198.61 MB peak RSS, 42.6 ms P95 latency",
            "acceptance_rationale": "Resource footprint is compact, stable over 100k packets, and well within SOC limits.",
            "remaining_limitations": "Feature extraction in pure Python consumes 98.1% of pipeline CPU time."
        },
        {
            "gate_id": "GATE 10",
            "requirement": "Raw capture robustness methodology validated",
            "decision": "PASS",
            "evidence_file": "stage10_raw_streaming_robustness_results.csv",
            "numerical_result": "0 NaNs, 0 Infs, modulo 4096 circular sequence delta verified (+3.0)",
            "acceptance_rationale": "StreamingFeatureEngine handles live packet structures robustly.",
            "remaining_limitations": "Rolling retry ratio is sensitive to environmental RF packet loss/retransmission."
        },
        {
            "gate_id": "GATE 11",
            "requirement": "Attack-specific limitations documented",
            "decision": "PASS",
            "evidence_file": "stage10_weak_attack_forensics.csv",
            "numerical_result": "Fragmentation (46.71%), ARP (69.84%), Evil Twin / Stealth (100% episode)",
            "acceptance_rationale": "All metric discrepancies and detection mechanics forensically explained.",
            "remaining_limitations": "Single-packet recall remains low for stealth attacks, requiring episode aggregation."
        },
        {
            "gate_id": "GATE 12",
            "requirement": "Dashboard integration design preserves capture-mode limitations",
            "decision": "PASS",
            "evidence_file": "09_DASHBOARD_PRODUCTION_INTEGRATION_BLUEPRINT.md",
            "numerical_result": "Strict separation: Live Host-IP (L3/L4) vs Managed Monitor (L2)",
            "acceptance_rationale": "Architecture blueprint establishes clear isolation and rollback safety.",
            "remaining_limitations": "Production deployment requires external USB monitor-mode NIC for L2 capture."
        }
    ]
    
    df_scorecard = pd.DataFrame(scorecard_data)
    csv_path = RESULTS_DIR / "stage10_final_acceptance_scorecard.csv"
    df_scorecard.to_csv(csv_path, index=False)
    print(f"[+] Saved final acceptance scorecard to: {csv_path}", flush=True)
    
    # Manifest JSON
    manifest = {
        "stage": 10,
        "title": "Stage 10 Production Readiness Audit Manifest",
        "date": "2026-11-25",
        "verdict": "CONDITIONAL PASS — CONTROLLED PILOT ONLY",
        "verdict_rationale": "The candidate Dual-Engine detector demonstrates superior detection (+0.1547 ROC-AUC, 100% episode recall, 7,010 pkts/s throughput, zero memory leaks). However, Gates 03, 04, and 06 are CONDITIONAL PASS due to unconstrained p99 false alarm expansion (83.3 inc/hr), requiring p99.9 thresholding, and domain transfer boundaries limited strictly to Layer 2 MAC attacks.",
        "gate_summary": {
            "total_gates": 12,
            "pass_count": 9,
            "conditional_pass_count": 3,
            "fail_count": 0,
            "blocked_count": 0
        },
        "gates": scorecard_data,
        "frozen_models": {
            "engine_1_iforest": {
                "file": "EXP-F_Track_1_iforest.joblib",
                "sha256": "f576a0b0c8157493728c817b4a083ac76b45671c848df6999e834662a10d5cf1",
                "size_bytes": 1107273
            },
            "engine_2_pca": {
                "file": "EXP-D_Track_1_pca.joblib",
                "sha256": "667c11222482336edf25f0f5b97346c2f86d9692a965a1b072edb307f506bc26",
                "size_bytes": 1295
            }
        },
        "operational_requirements_for_pilot": [
            "Mandatory micro-batching worker (N=100, 20ms flush timeout).",
            "Mandatory two-stage alert policy: Tier 1 at p99.9 (s >= 0.9994) or Tier 2 at p98.0 sustained over K >= 5 consecutive frames.",
            "Dedicated Wi-Fi monitor-mode NIC (e.g. Alfa AWUS036ACH) for 802.11 Layer 2 frame capture.",
            "Clear SOC UI labeling segregating Layer 2 Wi-Fi attacks from Host-IP Layer 3/4 traffic.",
            "Incident cache bounded to 500 entries with 5.0s lease renewal."
        ]
    }
    
    manifest_path = CONFIGS_DIR / "stage10_final_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)
    print(f"[+] Saved final acceptance manifest to: {manifest_path}", flush=True)

if __name__ == "__main__":
    generate_scorecard_and_manifest()
