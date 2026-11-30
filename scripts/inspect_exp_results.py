import json

with open("reports/phase3/phase3_1_experiment_results.json", "r", encoding="utf-8") as f:
    exps = json.load(f)

print(f"{'Exp ID':<24} | {'Precision':>9} | {'Recall':>9} | {'F1':>9} | {'FPR':>9} | {'ROC-AUC':>9} | {'PR-AUC':>9}")
print("-" * 88)
for e in exps:
    m = e["metrics"]
    print(f"{e['exp_id']:<24} | {m['precision']*100:>8.2f}% | {m['recall']*100:>8.2f}% | {m['f1_score']*100:>8.2f}% | {m['false_positive_rate']*100:>8.2f}% | {m['roc_auc']:>9.4f} | {m['pr_auc']:>9.4f}")

# Detail for EXP_2C vs Baseline
print("\n" + "="*80)
print("DEEP DIVE: EXP_2C (No Time Windows) vs EXP_1 (Baseline)")
print("="*80)
e1 = exps[0]
e2c = next(e for e in exps if e["exp_id"] == "EXP_2C_NO_TIME_WINDOWS")

print(f"{'Attack Family':<22} | {'EXP_1 Recall':>15} | {'EXP_2C Recall':>15}")
print("-" * 58)
for att in sorted(e1["per_attack_metrics"].keys()):
    r1 = e1["per_attack_metrics"][att]["recall"] * 100
    r2c = e2c["per_attack_metrics"][att]["recall"] * 100
    print(f"{att:<22} | {r1:>14.2f}% | {r2c:>14.2f}%")

print("\nPer-File FPR Comparison:")
print(f"{'Capture Split':<35} | {'EXP_1 FPR':>12} | {'EXP_2C FPR':>12}")
print("-" * 65)
for f in sorted(e1["per_file_fpr"].keys()):
    f1 = e1["per_file_fpr"][f]["fpr"] * 100
    f2c = e2c["per_file_fpr"][f]["fpr"] * 100
    print(f"{f:<35} | {f1:>11.2f}% | {f2c:>11.2f}%")
