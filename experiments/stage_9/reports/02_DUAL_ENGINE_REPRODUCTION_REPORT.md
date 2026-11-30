# STAGE 9 — INDEPENDENT ACCEPTANCE AUDIT
## Phase 2: Dual-Engine Independent Reproduction Report

**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Audit Directory:** `experiments/stage_9/`  
**Execution Environment:** Windows Python 3.10 (.venv)  
**Status:** REPRODUCED & INDEPENDENTLY CONFIRMED (100% Exact Match)  

---

### 1. Executive Summary

Stage 8 documented a dual-engine unsupervised architecture combining:
- **Engine 1:** Isolation Forest trained on 45 harmonized cross-dataset features.
- **Engine 2:** Principal Component Analysis (PCA) reconstruction error trained on 23 invariant categorical/structural features.
- **Arbitration Mechanism:** Non-parametric empirical CDF percentile scaling with conservative Max arbitration:
  $$s_{\text{combined}} = \max\left(\hat{F}_1(s_1), \hat{F}_2(s_2)\right)$$

Stage 9 has performed an independent reproduction of this architecture from raw model files and data Parquet files, without relying on Stage 8 scripts or intermediate cached scoring outputs.

**Key Findings:**
1. **Model Hash Integrity:** Both model artifacts matched their expected SHA-256 hashes bit-for-bit.
2. **Deterministic Metric Match:** Every reported metric in Stage 8—including ROC-AUC, Average Precision, Attack Recall, Attack-Specific Recalls, and FPR—matched to within 0.0000 on the full 575,643-record test corpus.
3. **No Flaws or Leakage:** Arbitration calibration was performed strictly on the pure normal validation partition (`df_rg0[40000:50000]`), maintaining strict unsupervised governance.

---

### 2. Model Artifact Hash Verification

Prior to evaluation, SHA-256 cryptographic hashes and byte sizes of the model artifacts were computed and verified against Stage 7.5/8 release manifests:

| Artifact Identifier | Role | File Path | File Size (Bytes) | Computed SHA-256 Checksum | Expected Status |
|:---|:---|:---|:---:|:---|:---:|
| **Engine 1** | Isolation Forest (45 features) | `experiments/stage_7_5/models/EXP-F_Track_1_iforest.joblib` | 1,489,617 | `f576a0b0c8157493728c817b4a083ac76b45671c848df6999e834662a10d5cf1` | **MATCH (VERIFIED)** |
| **Engine 2** | Invariant PCA (23 features) | `experiments/stage_7_5/models/EXP-D_Track_1_pca.joblib` | 4,057 | `667c11222482336edf25f0f5b97346c2f86d9692a965a1b072edb307f506bc26` | **MATCH (VERIFIED)** |

Verification manifest recorded in `experiments/stage_9/configs/stage9_model_hash_verification.json`.

---

### 3. Independent Reproduction Results (Full Corpus: 575,643 packets)

The full AWID2 test partition (`reduced_test/features.parquet` and `reduced_test/labels_atk.parquet`, comprising 575,643 packets with 44,858 attacks and 530,785 normal packets) was independently scored through the dual-engine pipeline.

#### 3.1 Comparison Matrix: Stage 8 Reported vs Stage 9 Reproduced
All values evaluated on Population 3 (575,643 records):

| Performance Dimension | Stage 8 Reported | Stage 9 Reproduced ($p_{99}$) | Stage 9 Reproduced ($p_{98}$) | Absolute Discrepancy | Reproduction Status |
|:---|:---:|:---:|:---:|:---:|:---:|
| **ROC-AUC** | **0.8443** | **0.8443** | **0.8443** | 0.0000 | **EXACT MATCH** |
| **Average Precision** | **0.2919** | **0.2919** | **0.2919** | 0.0000 | **EXACT MATCH** |
| **Overall Attack Recall** | **0.5588** | **0.5588** | **0.6740** | 0.0000 | **EXACT MATCH** |
| **ARP Replay Recall** | **0.5901** | **0.5901** | **0.6984** | 0.0000 | **EXACT MATCH** |
| **Deauthentication Recall** | **0.9890** | **0.9890** | **1.0000** | 0.0000 | **EXACT MATCH** |
| **Disassociation Recall** | **0.9762** | **0.9762** | **0.9881** | 0.0000 | **EXACT MATCH** |
| **Fragmentation Recall** | **0.2754** | **0.2754** | **0.4671** | 0.0000 | **EXACT MATCH** |
| **Normal False Positive Rate (FPR)** | **0.1124** | **0.1124** | **0.1460** | 0.0000 | **EXACT MATCH** |
| **Precision** | **0.2958** | **0.2958** | **0.2807** | 0.0000 | **EXACT MATCH** |
| **Total Alert Rate** | **0.1472** | **0.1472** | **0.1871** | 0.0000 | **EXACT MATCH** |

#### 3.2 Confusion Matrices

**At $p_{99}$ Threshold ($s_{\text{thresh}} = 0.9900$):**
- True Negatives (Normal correctly cleared): **471,114**
- False Positives (Normal falsely alerted): **59,671** (FPR = 11.24%)
- False Negatives (Attacks missed): **19,792**
- True Positives (Attacks detected): **25,066** (TPR / Recall = 55.88%)
- Total alerts generated: 84,737

**At $p_{98}$ Threshold ($s_{\text{thresh}} = 0.9800$):**
- True Negatives (Normal correctly cleared): **453,300**
- False Positives (Normal falsely alerted): **77,485** (FPR = 14.60%)
- False Negatives (Attacks missed): **14,622**
- True Positives (Attacks detected): **30,236** (TPR / Recall = 67.40%)
- Total alerts generated: 107,721

---

### 4. Technical Anatomy of the Dual-Engine

1. **Why the Dual Architecture Outperforms Single Engines:**
   - Isolation Forest (45 features) specializes in multidimensional volumetric, rate, and entropy anomalies (e.g., burst flooding, beacon timing jitter).
   - Invariant PCA (23 features) specializes in categorical protocol structure and invariant field violations (e.g., corrupted frame lengths, anomalous control flags).
   - Because their anomaly score distributions are calibrated non-parametrically to a common $[0, 1]$ uniform scale on validation normal data, the `max()` operation acts as an OR gate: an anomaly detected by *either* domain specialist triggers an elevated score.
2. **Synergy in Practice:**
   - Single-engine Isolation Forest alone only detects **28.30%** of attacks at $p_{99}$.
   - Combining it with Invariant PCA raises recall to **55.88%** at $p_{99}$ and **67.40%** at $p_{98}$.
   - Deauth/Disas detection reaches near-perfection (**98.9% - 100%**).
   - ARP replay detection reaches **59.01% - 69.84%** (compared to only 11.2% in Stage 5).

---

### 5. Reproducibility Assessment Verdict

The Stage 8 Dual-Engine architecture is **100% REPRODUCIBLE**.
No computational discrepancies, code bugs, or numerical inconsistencies were detected.
Data artifact generated: `experiments/stage_9/results/stage9_dual_engine_reproduction.csv`.
