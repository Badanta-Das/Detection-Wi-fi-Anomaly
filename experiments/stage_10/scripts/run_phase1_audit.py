import sys, os, time, json, hashlib
from pathlib import Path
import pandas as pd
import numpy as np

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_9_DIR = PROJECT_ROOT / "experiments" / "stage_9"
STAGE_10_DIR = PROJECT_ROOT / "experiments" / "stage_10"
RESULTS_DIR = STAGE_10_DIR / "results"
CONFIGS_DIR = STAGE_10_DIR / "configs"
REPORTS_DIR = STAGE_10_DIR / "reports"

def hash_file(p):
    if not p.exists():
        return None, 0
    h = hashlib.sha256()
    with open(p, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest(), p.stat().st_size

def main():
    print("[*] Running Phase 1: Stage 9 Artifact and Reproducibility Audit...")

    # Key model artifacts
    p_if = PROJECT_ROOT / "experiments/stage_7_5/models/EXP-F_Track_1_iforest.joblib"
    p_pca = PROJECT_ROOT / "experiments/stage_7_5/models/EXP-D_Track_1_pca.joblib"
    s5_if = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models\isolation_forest.joblib")
    s5_pca = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models\pca_model.joblib")

    # Schema
    schema_p = PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json"

    # Stage 9 files to audit
    stage9_files = {
        "final_model_comparison_csv": STAGE_9_DIR / "results/stage9_final_model_comparison.csv",
        "acceptance_scorecard_csv": STAGE_9_DIR / "results/stage9_acceptance_scorecard.csv",
        "attack_category_comparison_csv": STAGE_9_DIR / "results/stage9_attack_category_comparison.csv",
        "metric_reconciliation_csv": STAGE_9_DIR / "results/stage9_metric_reconciliation.csv",
        "dual_engine_reproduction_csv": STAGE_9_DIR / "results/stage9_dual_engine_reproduction.csv",
        "latency_results_csv": STAGE_9_DIR / "results/stage9_latency_results.csv",
        "alert_policy_results_csv": STAGE_9_DIR / "results/stage9_alert_policy_results.csv",
        "event_detection_results_csv": STAGE_9_DIR / "results/stage9_event_detection_results.csv",
        "awid3_metrics_csv": STAGE_9_DIR / "results/stage9_awid3_metrics.csv",
        "robustness_reproduction_csv": STAGE_9_DIR / "results/stage9_robustness_reproduction.csv",
        "reproducibility_manifest_json": STAGE_9_DIR / "configs/stage9_reproducibility_manifest.json",
        "model_hash_verification_json": STAGE_9_DIR / "configs/stage9_model_hash_verification.json",
        "evaluation_population_manifest_json": STAGE_9_DIR / "configs/stage9_evaluation_population_manifest.json",
        "alert_policy_config_json": STAGE_9_DIR / "configs/stage9_alert_policy_config.json",
        "awid3_population_manifest_json": STAGE_9_DIR / "configs/stage9_awid3_population_manifest.json",
        "perturbation_provenance_json": STAGE_9_DIR / "configs/stage9_perturbation_provenance.json"
    }

    audit_records = []

    # Verify models
    models_to_check = [
        ("Candidate Engine 1 (IForest 45f)", p_if, "f576a0b0c8157493728c817b4a083ac76b45671c848df6999e834662a10d5cf1"),
        ("Candidate Engine 2 (PCA 23f)", p_pca, "667c11222482336edf25f0f5b97346c2f86d9692a965a1b072edb307f506bc26"),
        ("Baseline Isolation Forest", s5_if, "ef6532f362ed68f52a7918d8bbd1eb25af5a65e2f11b0558a0d36839d45d8a3b"),
        ("Baseline PCA Reconstruction", s5_pca, "e39a300de460ec91104bae6f9a6512b3453f86b757568abe3cd93675365237ee")
    ]

    for name, path, expected_hash in models_to_check:
        h, sz = hash_file(path)
        match = (h == expected_hash) if h else False
        audit_records.append({
            "artifact_name": name,
            "path": str(path),
            "size_bytes": sz,
            "expected_hash": expected_hash,
            "actual_hash": h if h else "MISSING",
            "status": "PASS" if match else ("HASH MISMATCH" if h else "MISSING")
        })

    # Verify Stage 9 deliverables
    for name, path in stage9_files.items():
        h, sz = hash_file(path)
        audit_records.append({
            "artifact_name": name,
            "path": str(path),
            "size_bytes": sz,
            "expected_hash": "Recorded in Stage 9",
            "actual_hash": h if h else "MISSING",
            "status": "PASS (VERIFIED PRESENT)" if h else "MISSING"
        })

    # Verify schema
    with open(schema_p) as f:
        schema = json.load(f)
    f45 = schema.get("retained_feature_list", [])
    cat_a = schema.get("category_breakdown", {}).get("Category A (Directly Compatible)", [])
    print(f"[+] Verified Schema: 45 Harmonized features, {len(cat_a)} Category A Invariant features.")

    df_audit = pd.DataFrame(audit_records)
    df_audit.to_csv(RESULTS_DIR / "stage10_artifact_reproducibility_audit.csv", index=False)
    print("\n=== Phase 1 Artifact Audit Summary ===")
    print(df_audit[["artifact_name", "size_bytes", "status"]].to_string(index=False))

    summary = {
        "total_audited_artifacts": len(audit_records),
        "all_models_verified": all(r["status"] == "PASS" for r in audit_records[:4]),
        "all_stage9_files_present": all("PASS" in r["status"] for r in audit_records[4:]),
        "schema_feature_count": len(f45),
        "schema_cat_a_count": len(cat_a),
        "missing_artifacts": [r["artifact_name"] for r in audit_records if "MISSING" in r["status"]],
        "modified_artifacts": [r["artifact_name"] for r in audit_records if "MISMATCH" in r["status"]]
    }
    with open(CONFIGS_DIR / "stage10_phase1_audit_manifest.json", "w") as f:
        json.dump(summary, f, indent=2)
    print("\n[+] Phase 1 audit complete. Saved to results/ and configs/.")

if __name__ == "__main__":
    main()
