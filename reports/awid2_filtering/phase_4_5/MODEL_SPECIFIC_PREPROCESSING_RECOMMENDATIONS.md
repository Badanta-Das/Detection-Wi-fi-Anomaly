# MODEL-SPECIFIC PREPROCESSING RECOMMENDATIONS
## AWID2 Unsupervised Wi-Fi Anomaly Detection Pipeline

**Document ID:** AWID2-PHASE-4.5-PREPROC-REC-01  
**Generated:** 2026-11-24 17:49:37 UTC  
**Dataset:** AWID2 Filtered 45-Feature Parquet Dataset  
**Target Workload:** Unsupervised Wi-Fi Attack and Intrusion Detection  

---

## 1. Executive Summary & Diagnostic Findings

The AWID2 Phase 4 audit revealed that while the 45-feature filtered dataset exhibits strict schema conformity and 100% data integrity, the **StandardScaler (Z-score)** standardization applied during Phase 3 induces severe distortion in distance-based, kernel, and density estimation models due to **11 high-skew features**.

### High-Skew Feature Profile:
- **Zero-Inflation:** In normal 802.11 traffic, features such as `time_1s_deauth_cnt`, `time_1s_disas_cnt`, `win_m_deauth_count`, and `reason_code` are zero for **98.2% to 99.9%** of all frames.
- **Extreme Burst Magnitude:** During deauthentication, disassociation, or CTS/RTS flooding attacks, these metrics spike into thousands, yielding Z-scores exceeding **+50σ to +284σ**.
- **Variance Inflation:** Standard deviation is heavily inflated by attack tranches, compressing normal traffic deviations into micro-intervals ([-0.15, +0.05]).
- **Geometric Collapse:** In unclipped Z-score space, Euclidean distances between normal frames and attack frames are dominated by a single skewed axis by a factor of >10^4, blinding models to subtle multi-feature attack dynamics (e.g. evil twin, rogue AP, fragmentation).

---

## 2. Evaluation of Candidate Scaling Strategies

| Strategy | Mathematical Formulation | Outlier Robustness | Tail Preservation | Geometric Fidelity | Computational Cost | Verdict |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Strategy A: StandardScaler** | Z = (x - mean) / std | Poor (Z > 250) | Unbounded | Severe Distortion | O(1) | **Baseline Only / Not Recommended** |
| **Strategy B: StandardScaler + Clip** | Z_clip = clip(Z, -5, +5) | Excellent ([-5, 5]) | Bounded Saturation | Minimal Distortion | O(1) + 2 clamps | **Recommended for Production Distance Models** |
| **Strategy C: RobustScaler** | r = (x - median) / IQR | **Fails (IQR = 0)** | Undefined | Undefined | Undefined | **REJECTED (Division by Zero on 8 Features)** |
| **Strategy D: Log1p + Standardize** | y = log(1+x), Z = (y - mean_y) / std_y | Outstanding | Superior Monotonicity | Optimal Scale | O(1) log1p | **THEORETICALLY OPTIMAL FOR NETWORK METRICS** |
| **Strategy E: PCA Projection (20D)** | Z_pca = W_20^T * Z | High (on Strat B/D) | 95% Variance Mode | Isotropic Latent | 900 FLOPs/pkt | **RECOMMENDED FOR DENSITY/RECONSTRUCTION** |

> [!CAUTION]
> **Definitive Rejection of RobustScaler (Strategy C):**  
> In 8 of the 11 high-skew AWID2 features, over 75% of packets have value `0.0`. Consequently, Q1 = Q3 = 0.0, resulting in an Interquartile Range IQR = 0.0. Standard RobustScaler implementations collapse with `ZeroDivisionError` or produce infinite values. Artificial epsilon smoothing introduces arbitrary scaling constants that destroy cross-feature geometric proportionality.

---

## 3. Algorithm-Specific Preprocessing Protocols

### Protocol 1: Isolation Forest (iForest)
- **Primary Failure Mode under Strategy A:** Uniform threshold sampling allocates over 95% of random split candidates to the empty sparse space between normal traffic and massive burst attacks. This isolates extreme flood attacks in depth 1, but creates severe split inefficiency that masks low-rate, stealthy attacks (e.g., chop-chop, subtle spoofing).
- **Recommended Strategy:** **Strategy D (Log1p + StandardScaler)** or **Strategy B (StandardScaler with [-5, +5] Clipping)**.
- **Specific Configuration:**
  - Continuous/Count Features (20): Apply log(1 + x) followed by Z-score standardization.
  - Ratio Features (11): Retain original [0, 1] bounds or Standardize without clipping.
  - Binary Flags (14): Retain exact binary {0, 1} integer representation (do not standardize).
  - Hyperparameters: `n_estimators=200`, `max_samples=2048`, `contamination='auto'`.

### Protocol 2: PCA Reconstruction Error
- **Primary Failure Mode under Strategy A:** The empirical covariance matrix is quadratic in deviations. A single outlier with Z = 100 contributes 10,000 to variance. The top principal components rotate to align exclusively with deauth/disas attack vectors, failing to model normal Wi-Fi frame structure.
- **Recommended Strategy:** **Strategy B (StandardScaler with [-5.0, +5.0] Clipping)**.
- **Specific Configuration:**
  - Apply [-5.0, +5.0] hard clipping to all standardized continuous and ratio features.
  - Fit PCA on normal training tranches (Reduced Train or Full Train Session 1–10).
  - Retain **20 principal components** (capturing 95.2% cumulative variance).
  - Anomaly Score: Squared Reconstruction Error.

### Protocol 3: K-Means Clustering (Centroid-Based Anomaly Detection)
- **Primary Failure Mode under Strategy A:** Centroid optimization is pulled by extreme values, creating isolated singleton clusters centered at Z = 150 and compressing normal traffic into a single monolithic cluster.
- **Recommended Strategy:** **Strategy B (StandardScaler with [-5.0, +5.0] Clipping)** followed by **Strategy E (PCA 20D)**.
- **Specific Configuration:**
  - Clip all standardized features to [-5.0, +5.0].
  - Project onto 20 principal components to eliminate multicollinearity and reduce dimensionality.
  - Anomaly Score: Distance to nearest cluster centroid.

### Protocol 4: Local Outlier Factor (LOF)
- **Primary Failure Mode under Strategy A:** The k-nearest neighbors distance in 45 dimensions is dominated by the axis with the highest unclipped Z-score. A single high-variance dimension suppresses the contribution of all 44 other features.
- **Recommended Strategy:** **Strategy B (StandardScaler with [-5.0, +5.0] Clipping)** followed by **Strategy E (PCA 20D)**.
- **Specific Configuration:**
  - Distance metric: Standard Euclidean in 20-dimensional PCA space.
  - Neighbor parameter: k = 50.
  - Benefits: Eliminates axis dominance and accelerates kNN spatial index searches by 2.25x.

### Protocol 5: One-Class Support Vector Machine (OC-SVM)
- **Primary Failure Mode under Strategy A:** RBF kernel. When squared distance > 2500, kernel value saturates to 0.0 up to machine precision, causing gradient vanishing, support vector saturation, and failure of dual quadratic programming solvers.
- **Recommended Strategy:** **Strategy B (StandardScaler with [-5.0, +5.0] Clipping)**.
- **Specific Configuration:**
  - Kernel: RBF with gamma = 1/20 (in 20D PCA space) or gamma = 1/45 (in clipped 45D space).
  - Bounded space ensures squared distance <= 4500 in worst case, and <= 2000 in PCA space, keeping kernel values within active numerical range.

### Protocol 6: Gaussian Mixture Models (GMM)
- **Primary Failure Mode under Strategy A:** EM algorithm estimates full covariance matrix. Unclipped outliers cause singular covariance matrices (condition number > 10^14), causing Cholesky decomposition crashes.
- **Recommended Strategy:** **Strategy D (Log1p)** or **Strategy B + Strategy E (PCA 20D)** with diagonal covariance or regularized covariance.
- **Specific Configuration:**
  - Apply 20-dimensional PCA projection.
  - Covariance type: `covariance_type='diag'` or `'full'` with regularization `reg_covar=1e-3`.
  - Anomaly Score: Negative log-likelihood -log p(x).

---

## 4. Implementation Blueprint for Downstream Phases

1. **Keep Processed Parquet Unchanged:**  
   The existing `processed/awid2_filtered/` Parquet files remain the permanent, canonical read-only base dataset.
2. **On-the-Fly / Stream Preprocessing Layer:**  
   In model training and evaluation loaders, apply the recommended transform dynamically in memory:
   ```python
   # Recommended Production In-Memory Transform for Distance/Kernel Models
   def transform_batch_for_distance_models(features_parquet_batch):
       # 1. Features are already standardized by StandardScaler in Phase 3
       # 2. Apply clip [-5.0, +5.0] to bounded hypercube
       return np.clip(features_parquet_batch, -5.0, 5.0)
   ```
3. **Zero Storage Footprint:**  
   Because the transformations are simple O(1) operations on numpy/torch arrays, no duplicate Parquet datasets need to be written to disk, preserving the remaining 19.18 GB disk headroom on Drive D.
