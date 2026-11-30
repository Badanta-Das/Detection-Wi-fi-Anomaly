import sys, os, time, json, re
from pathlib import Path
import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import roc_auc_score, average_precision_score, confusion_matrix
from sklearn.preprocessing import RobustScaler
from sklearn.ensemble import IsolationForest
from sklearn.decomposition import PCA
import pyarrow.parquet as pq

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
STAGE_8_DIR = PROJECT_ROOT / "experiments" / "stage_8"
RESULTS_DIR = STAGE_8_DIR / "results"
CONFIGS_DIR = STAGE_8_DIR / "configs"
REPORTS_DIR = STAGE_8_DIR / "reports"

RESULTS_DIR.mkdir(parents=True, exist_ok=True)
CONFIGS_DIR.mkdir(parents=True, exist_ok=True)
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

def main():
    with open(PROJECT_ROOT / "experiments/stage_7/schemas/common_feature_schema.json") as f:
        schema = json.load(f)
    features_45 = schema["retained_feature_list"]
    cat_a = schema["category_breakdown"]["Category A (Directly Compatible)"]

    AWID2_RAW_TRAIN = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet")
    AWID2_RAW_TEST = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet")
    AWID2_TEST_LABELS = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet")
    AWID3_DIR = PROJECT_ROOT / "data" / "processed"

    print("[*] Loading AWID2 partitions...")
    pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
    df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
    X_tr_a2 = df_rg0.iloc[:40000].copy()
    X_val_a2 = df_rg0.iloc[40000:50000].copy()

    df_te_feat_a2 = pd.read_parquet(AWID2_RAW_TEST, columns=features_45)
    df_te_atk_a2 = pd.read_parquet(AWID2_TEST_LABELS, columns=["label_atk"])
    is_atk_a2 = (df_te_atk_a2["label_atk"] != "normal")

    df_atk_rows = df_te_feat_a2[is_atk_a2]
    labels_atk_rows = df_te_atk_a2[is_atk_a2]
    df_norm_rows = df_te_feat_a2[~is_atk_a2].sample(n=15142, random_state=42)
    labels_norm_rows = df_te_atk_a2.loc[df_norm_rows.index]

    X_te_a2 = pd.concat([df_norm_rows, df_atk_rows], ignore_index=True)
    y_te_atk_a2 = pd.concat([labels_norm_rows, labels_atk_rows], ignore_index=True)["label_atk"].values
    y_te_bin_a2 = (y_te_atk_a2 != "normal").astype(int)

    print(f"AWID2 Test: Total={len(y_te_bin_a2)}, Attacks={y_te_bin_a2.sum()}, Normal={(y_te_bin_a2==0).sum()}")

    print("[*] Loading AWID3 partitions...")
    cats = sorted([d for d in AWID3_DIR.iterdir() if d.is_dir()])
    per_cat_tr = 40000 // len(cats)
    per_cat_val = 10000 // len(cats)
    per_cat_te = 40000 // len(cats)

    train_list, val_list, test_feat_list, test_lbl_list = [], [], [], []

    for cat in cats:
        feat_files = sorted(list(cat.glob("*_features.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        lbl_files = sorted(list(cat.glob("*_labels.csv.gz")), key=lambda p: int(re.search(r'_(\d+)_', p.name).group(1)))
        n_files = len(feat_files)
        n_tr_f = max(1, int(n_files * 0.6))
        n_val_f = max(1, int(n_files * 0.2))

        df_tr = pd.read_csv(feat_files[0], nrows=per_cat_tr, usecols=features_45)
        train_list.append(df_tr)

        val_idx = min(n_tr_f, n_files - 1)
        df_v = pd.read_csv(feat_files[val_idx], nrows=per_cat_val, usecols=features_45)
        val_list.append(df_v)

        test_idx = n_files - 1
        df_te = pd.read_csv(feat_files[test_idx], nrows=per_cat_te, usecols=features_45)
        df_te_l = pd.read_csv(lbl_files[test_idx], nrows=per_cat_te)
        test_feat_list.append(df_te)
        test_lbl_list.append(df_te_l)

    X_tr_a3 = pd.concat(train_list, ignore_index=True).head(40000)
    X_val_a3 = pd.concat(val_list, ignore_index=True).head(10000)
    X_te_a3 = pd.concat(test_feat_list, ignore_index=True).head(40000)
    y_test_lbl_a3 = pd.concat(test_lbl_list, ignore_index=True).iloc[:len(X_te_a3), 0].astype(str).str.strip().values
    y_te_bin_a3 = (pd.Series(y_test_lbl_a3).str.lower() != "normal").astype(int).values

    print(f"AWID3 Test: Total={len(y_te_bin_a3)}, Attacks={y_te_bin_a3.sum()}, Normal={(y_te_bin_a3==0).sum()}")

    # Evaluation functions
    def train_and_evaluate(X_train, X_val, X_test, y_test_bin, desc):
        scaler = RobustScaler()
        X_tr_s = scaler.fit_transform(X_train)
        X_val_s = scaler.transform(X_val)
        X_te_s = scaler.transform(X_test)

        iforest = IsolationForest(n_estimators=100, max_samples=1024, contamination=0.01, random_state=42, n_jobs=-1)
        iforest.fit(X_tr_s)

        val_scores = -iforest.score_samples(X_val_s)
        p99 = float(np.percentile(val_scores, 99.0))

        te_scores = -iforest.score_samples(X_te_s)
        preds = (te_scores >= p99)

        auc = float(roc_auc_score(y_test_bin, te_scores)) if len(np.unique(y_test_bin)) > 1 else 0.5
        ap = float(average_precision_score(y_test_bin, te_scores)) if len(np.unique(y_test_bin)) > 1 else 0.0

        cm = confusion_matrix(y_test_bin, preds, labels=[0, 1])
        tn, fp, fn, tp = cm.ravel()
        recall = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)
        prec = tp / max(1, tp + fp)

        return {
            "experiment": desc,
            "roc_auc": round(auc, 4),
            "average_precision": round(ap, 4),
            "recall": round(recall, 4),
            "fpr": round(fpr, 4),
            "precision": round(prec, 4)
        }

    def train_and_eval_pca_invar(X_train, X_val, X_test, y_test_bin, desc):
        pca = PCA(n_components=0.95, random_state=42)
        pca.fit(X_train)

        val_rec = pca.inverse_transform(pca.transform(X_val))
        val_scores = np.sum((X_val - val_rec)**2, axis=1)
        p99 = float(np.percentile(val_scores, 99.0))

        te_rec = pca.inverse_transform(pca.transform(X_test))
        te_scores = np.sum((X_test - te_rec)**2, axis=1)
        preds = (te_scores >= p99)

        auc = float(roc_auc_score(y_test_bin, te_scores)) if len(np.unique(y_test_bin)) > 1 else 0.5
        ap = float(average_precision_score(y_test_bin, te_scores)) if len(np.unique(y_test_bin)) > 1 else 0.0

        cm = confusion_matrix(y_test_bin, preds, labels=[0, 1])
        tn, fp, fn, tp = cm.ravel()
        recall = tp / max(1, tp + fn)
        fpr = fp / max(1, fp + tn)
        prec = tp / max(1, tp + fp)

        return {
            "experiment": desc,
            "roc_auc": round(auc, 4),
            "average_precision": round(ap, 4),
            "recall": round(recall, 4),
            "fpr": round(fpr, 4),
            "precision": round(prec, 4)
        }

    results = []
    print("\n--- Running Cross-Dataset Generalization Experiments ---")

    # A. Train AWID2, Test AWID2 (In-Domain AWID2)
    res_a = train_and_evaluate(X_tr_a2.values, X_val_a2.values, X_te_a2.values, y_te_bin_a2, "A. Train AWID2 -> Test AWID2 (45 feat)")
    results.append(res_a)
    print(f"Exp A (A2->A2): AUC={res_a['roc_auc']:.4f}, Recall={res_a['recall']*100:.2f}%, FPR={res_a['fpr']*100:.2f}%")

    # B. Train AWID3, Test AWID3 (In-Domain AWID3)
    res_b = train_and_evaluate(X_tr_a3.values, X_val_a3.values, X_te_a3.values, y_te_bin_a3, "B. Train AWID3 -> Test AWID3 (45 feat)")
    results.append(res_b)
    print(f"Exp B (A3->A3): AUC={res_b['roc_auc']:.4f}, Recall={res_b['recall']*100:.2f}%, FPR={res_b['fpr']*100:.2f}%")

    # C. Train AWID2, Test AWID3 (Zero-Shot Cross-Domain 45 feat)
    res_c = train_and_evaluate(X_tr_a2.values, X_val_a2.values, X_te_a3.values, y_te_bin_a3, "C. Train AWID2 -> Test AWID3 (45 feat)")
    results.append(res_c)
    print(f"Exp C (A2->A3 45f): AUC={res_c['roc_auc']:.4f}, Recall={res_c['recall']*100:.2f}%, FPR={res_c['fpr']*100:.2f}%")

    # D. Train AWID3, Test AWID2 (Zero-Shot Cross-Domain 45 feat)
    res_d = train_and_evaluate(X_tr_a3.values, X_val_a3.values, X_te_a2.values, y_te_bin_a2, "D. Train AWID3 -> Test AWID2 (45 feat)")
    results.append(res_d)
    print(f"Exp D (A3->A2 45f): AUC={res_d['roc_auc']:.4f}, Recall={res_d['recall']*100:.2f}%, FPR={res_d['fpr']*100:.2f}%")

    # E. Train Pooled (Balanced 20k A2 + 20k A3), Test AWID2 and Test AWID3
    X_tr_pool = pd.concat([X_tr_a2.iloc[:20000], X_tr_a3.iloc[:20000]], ignore_index=True)
    X_val_pool = pd.concat([X_val_a2.iloc[:5000], X_val_a3.iloc[:5000]], ignore_index=True)
    res_e1 = train_and_evaluate(X_tr_pool.values, X_val_pool.values, X_te_a2.values, y_te_bin_a2, "E1. Pooled Train -> Test AWID2 (45 feat)")
    res_e2 = train_and_evaluate(X_tr_pool.values, X_val_pool.values, X_te_a3.values, y_te_bin_a3, "E2. Pooled Train -> Test AWID3 (45 feat)")
    results.append(res_e1)
    results.append(res_e2)
    print(f"Exp E1 (Pool->A2): AUC={res_e1['roc_auc']:.4f}, Recall={res_e1['recall']*100:.2f}%, FPR={res_e1['fpr']*100:.2f}%")
    print(f"Exp E2 (Pool->A3): AUC={res_e2['roc_auc']:.4f}, Recall={res_e2['recall']*100:.2f}%, FPR={res_e2['fpr']*100:.2f}%")

    # F. Invariant Transfer (Train AWID2 on Category A, Test AWID3 on Category A)
    res_f = train_and_eval_pca_invar(X_tr_a2[cat_a].values, X_val_a2[cat_a].values, X_te_a3[cat_a].values, y_te_bin_a3, "F. Invariant PCA: Train AWID2 -> Test AWID3 (Cat A Invar)")
    results.append(res_f)
    print(f"Exp F (Invar A2->A3): AUC={res_f['roc_auc']:.4f}, Recall={res_f['recall']*100:.2f}%, FPR={res_f['fpr']*100:.2f}%")

    # Save deliverables
    df_results = pd.DataFrame(results)
    df_results.to_csv(RESULTS_DIR / "phase8_generalization_results.csv", index=False)
    print(f"\n[+] Saved phase8_generalization_results.csv")

    config_data = {
        "awid2_train_records": len(X_tr_a2),
        "awid3_train_records": len(X_tr_a3),
        "awid2_test_records": len(X_te_a2),
        "awid3_test_records": len(X_te_a3),
        "features_evaluated": ["45 Harmonized Features", "Category A Invariant Features"]
    }
    with open(CONFIGS_DIR / "phase8_generalization_config.json", "w") as f:
        json.dump(config_data, f, indent=2)
    print("[+] Saved phase8_generalization_config.json")

if __name__ == "__main__":
    main()
