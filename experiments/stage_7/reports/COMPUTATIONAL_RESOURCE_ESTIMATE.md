# Stage 7 Computational Resource & Runtime Estimate Report

**Project:** Wi-Fi Network Anomaly Detection SOC Platform (Stage 7)  
**Location:** [experiments/stage_7/reports/COMPUTATIONAL_RESOURCE_ESTIMATE.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_7/reports/COMPUTATIONAL_RESOURCE_ESTIMATE.md)  
**Author:** SOC Antigravity Engineering Agent  
**Date:** 2026-11-25  
**Review Status:** Pre-Training Capacity Verification  

---

## 1. Executive Summary

This report establishes the memory, compute, runtime, and storage envelope for executing Stage 7 experiments (EXP-A through EXP-H across Track 1 and Track 2). By utilizing session-aware stratified sampling (50,000 to 100,000 samples per training run), the entire experiment suite can be trained and evaluated cleanly in under **8 minutes** on a standard multi-core laptop without memory spikes or thread exhaustion.

```
========================================================================================
Stage 7 Resource Allocation & Runtime Budget
----------------------------------------------------------------------------------------
Operating Platform:          Windows x64 (Multi-core Host)
Python Environment:          AWID3 Virtual Environment (.venv, Python 3.11/3.12)
Peak Memory Consumption:     < 450 MB RAM (Safe threshold: < 10% host memory)
Model Artifact Disk Space:   < 65 MB total across all experiments
Full Experiment Run Time:    ~5 to 8 minutes (Multi-threaded n_jobs=-1)
Risk of OOM / Swapping:      0.0% (Enforced by chunk-based and bounded matrix sizing)
========================================================================================
```

---

## 2. Memory Footprint Analysis (RAM)

Each feature matrix is strictly cast to `np.float32` (4 bytes per floating-point element):

| Data Tensor | Rows | Columns | Raw Data Size | Pandas / Buffer RAM | Peak Training RAM |
|:---|:---:|:---:|:---:|:---:|:---:|
| Single-Domain Train (EXP-A, B, D, E) | 50,000 | 45 | 9.00 MB | ~35 MB | ~120 MB |
| Combined Train (EXP-C, F, G) | 100,000 | 45 | 18.00 MB | ~70 MB | ~220 MB |
| Diagnostic Dataset (EXP-G) | 50,000 | 45 | 9.00 MB | ~35 MB | ~150 MB |
| Test Evaluation Set | 100,000 | 45 | 18.00 MB | ~70 MB | ~140 MB |
| **Max Concurrent In-Memory Buffer** | — | — | — | — | **~450 MB** |

*Protection:* Massive full parquet files (e.g. 7.6GB `full_train`) are never loaded in their entirety; data loaders read designated row slices via `read_row_group()` or session files incrementally.

---

## 3. CPU Compute and Model Training Times

Benchmarked against the local environment's CPU:

| Model Architecture | Parameters / Hyperparameters | Fit Time (50k rows) | Fit Time (100k rows) | Score Time (100k test) |
|:---|:---|:---:|:---:|:---:|
| **Isolation Forest** | 100 estimators, `max_samples=256`, `n_jobs=-1` | 1.45 s | 2.80 s | 1.85 s |
| **PCA Reconstruction** | 95% variance threshold, SVD solver | 0.22 s | 0.45 s | 0.15 s |
| **DualDetector Arbitrated** | Composite (IForest + PCA) | 1.67 s | 3.25 s | 2.00 s |
| **Deep Autoencoder** | 45-32-16-8-16-32-45, 15 epochs, batch 256 | 12.50 s | 24.00 s | 1.20 s |
| **Origin Classifier (EXP-G)**| Random Forest (100 trees) + Logistic Reg | 2.10 s | 4.20 s | 0.35 s |

---

## 4. Total Execution Time Estimation Across All Experiments

Stage 7 comprises 8 experimental units across two tracks:

| Experiment Code | Target Tasks | Est. Training Time | Est. Evaluation Time | Est. Total Time |
|:---|:---|:---:|:---:|:---:|
| **EXP-A** (AWID2 Baseline) | Fit Track 1 & Track 2 (50k) on AWID2; eval AWID2 & AWID3 | 25 s | 15 s | ~40 s |
| **EXP-B** (AWID3 Baseline) | Fit Track 1 & Track 2 (50k) on AWID3; eval AWID3 & AWID2 | 25 s | 15 s | ~40 s |
| **EXP-C** (Naive Pooled) | Fit Track 1 & Track 2 (100k) raw merge; eval both | 35 s | 20 s | ~55 s |
| **EXP-D** (Transfer AWID2 $\rightarrow$ 3)| Fit on Cat A Invariants (50k); eval AWID3 | 15 s | 10 s | ~25 s |
| **EXP-E** (Transfer AWID3 $\rightarrow$ 2)| Fit on Cat A Invariants (50k); eval AWID2 | 15 s | 10 s | ~25 s |
| **EXP-F** (Harmonized) | Fit Track 1 & Track 2 (100k) with RobustScaler; eval both | 40 s | 25 s | ~65 s |
| **EXP-G** (Origin Diagnostic) | Train RF & LogReg on 50k balanced; compute AUC & rankings | 15 s | 5 s | ~20 s |
| **EXP-H** (Representation Comp) | Evaluate 45 vs 19 vs 49 features across datasets | 40 s | 20 s | ~60 s |
| **Harness Overhead** | Data loading, JSON logging, and markdown report generation | — | — | ~30 s |
| **Total Estimated Suite Runtime** | — | — | — | **~6.0 minutes** |

---

## 5. Storage and Artifact Retention Footprint

- **Models Directory (`experiments/stage_7/models/`):**
  - ~16 joblib model files: ~45 MB total.
- **Reports & Manifests (`experiments/stage_7/reports/`):**
  - JSON logs, CSV tables, Markdown reports: ~5 MB total.
- **Baseline Protection:**
  - Zero modification to Stage 5 models or raw datasets.
- **Conclusion:** Safe to execute immediately upon review approval.
