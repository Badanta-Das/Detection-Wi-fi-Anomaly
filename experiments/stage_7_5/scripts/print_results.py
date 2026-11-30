import json
from pathlib import Path

res_path = Path("experiments/stage_7_5/results/stage_7_5_master_benchmark_results.json")
with open(res_path, "r", encoding="utf-8") as f:
    d = json.load(f)

print(f"Total Suite Runtime: {d['suite_execution_time_seconds']} seconds\n")
for exp_name, exp_data in d["experiments"].items():
    print(f"================ {exp_name} ================")
    if "Stage5_IForest" in exp_data:
        print(f"  Stage 5 Baseline:")
        for k, v in exp_data.items():
            print(f"    {k}: {v}")
        continue

    for m_name in ["IsolationForest", "PCAReconstruction", "DeepAutoencoder", "DualDetectorArbitrated"]:
        if m_name in exp_data:
            m = exp_data[m_name]
            p99 = m.get("eval_p99", {})
            a2 = p99.get("awid2", {})
            a3 = p99.get("awid3", {})
            print(f"  [{m_name}]")
            print(f"    AWID2: ROC-AUC={a2.get('roc_auc')}, PR-AUC={a2.get('pr_auc')}, FPR={a2.get('actual_fpr')}, Recall={a2.get('overall_recall')}")
            print(f"    AWID3: ROC-AUC={a3.get('roc_auc')}, PR-AUC={a3.get('pr_auc')}, FPR={a3.get('actual_fpr')}, Recall={a3.get('overall_recall')}")
            if "injection_breakdown" in a2:
                inj = a2["injection_breakdown"]
                print(f"    AWID2 Injections Recall: { {k: v['recall'] for k, v in inj.items()} }")
    print()
