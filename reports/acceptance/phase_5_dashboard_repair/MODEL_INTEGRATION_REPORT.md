# Phase 5 — Stage 5 Unsupervised Model Integration Report

## Executive Summary

This report certifies the successful verification, integration, and operational deployment of the Stage 5 unsupervised anomaly detection models into the Wi-Fi SOC Dashboard backend. 

Prior to this repair, the dashboard backend exclusively interfaced with legacy experimental pipelines (Level A 42-feature IForest, Level B 7-feature Channel Detector, and 19-feature Host-IP Flow Detector). The authoritative Stage 5 unsupervised models—trained on 50,000 deterministic records from the AWID2 Full Train partition without label supervision—were residing as detached offline artifacts.

Through the implementation of the `Stage5ModelManager` module, the backend now natively loads, validates, and serves real-time inference for both the **Isolation Forest** and **PCA Reconstruction Error** detectors, enforcing strict 45-feature schema conformity, frozen StandardScaler transformation for PCA, metadata stripping, non-finite value rejection, and real-time execution telemetry.

---

## 1. Model Artifact Provenance & File Integrity

All Stage 5 artifacts are located at the configured absolute path:
`D:\Study\Unsupervised Learning\Datasets for projects\New dataset\experiments\stage_5_baseline_50k\models\`

| Artifact | Filename | Size | Class / Type | Training Population | Feature Count |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Model A (Isolation Forest)** | `isolation_forest.joblib` | 3,740,545 B | `src.pipeline.awid2_pipeline.stage_5_models.AWID2IsolationForest` | 50,000 AWID2 Full Train records | 45 features |
| **Model B (PCA Detector)** | `pca_model.joblib` | 11,946 B | `src.pipeline.awid2_pipeline.stage_5_models.AWID2PCAReconstructionDetector` | 50,000 AWID2 Full Train records | 45 features (20 components) |
| **PCA Scaler** | `pca_scaler.joblib` | 1,647 B | `sklearn.preprocessing.StandardScaler` | Frozen fit on 50,000 AWID2 Full Train records | 45 features |

### Hyperparameters and Calibrated Thresholds

#### Model A: Isolation Forest
- **Estimators (`n_estimators`)**: 200 trees
- **Subsample Size (`max_samples`)**: 1,024 records per tree
- **Contamination**: `"auto"`
- **Random Seed**: `42`
- **Scoring Convention**: `score = -decision_function(X)` (higher score = more anomalous)
- **Calibrated Training Thresholds**:
  - `default_zero`: `0.000000`
  - `train_p90`: `0.088647`
  - `train_p95`: `0.098488`
  - `train_p99`: `0.117282`
  - `train_p99_5`: `0.125672`

#### Model B: PCA Reconstruction Error
- **Variance Threshold Criterion**: `cumulative_variance >= 0.90` (90.0%)
- **Selected Principal Components**: 20 components (explaining `90.1544%` cumulative variance)
- **Random Seed**: `42`
- **Reconstruction Metric**: Mean Squared Error (MSE) across all 45 standardized features:
  $$e_i = \frac{1}{45} \sum_{j=1}^{45} (x_{ij} - \hat{x}_{ij})^2$$
- **Calibrated Training Thresholds**:
  - `train_p90`: `1.155709`
  - `train_p95`: `1.638549`
  - `train_p99`: `3.424424`
  - `train_p99_5`: `4.542261`

---

## 2. Canonical 45-Feature Schema Enforcement

The Stage 5 models were trained on the filtered 45-feature representation derived from the AWID2 Full Train dataset. The `Stage5ModelManager` enforces this schema with zero tolerance for column reordering or missing dimensions.

### Retained 45 Features (in exact canonical sequence)
1. `frame_len`
2. `time_delta`
3. `is_mgmt`
4. `is_ctrl`
5. `is_data`
6. `is_deauth`
7. `is_disas`
8. `is_beacon`
9. `is_assoc_req`
10. `is_auth`
11. `is_retry`
12. `is_protected`
13. `duration`
14. `signal_dbm`
15. `datarate`
16. `reason_code`
17. `seq_delta`
18. `is_seq_discontinuity`
19. `is_duplicate_seq`
20. `is_anomalous_dup`
21. `is_out_of_order`
22. `rolling_seq_gap_mean`
23. `rolling_seq_discontinuity_rate`
24. `rolling_anomalous_dup_rate`
25. `win_s_mgmt_ratio`
26. `win_s_deauth_rate`
27. `win_s_disas_rate`
28. `win_s_retry_ratio`
29. `win_m_mgmt_ratio`
30. `win_m_deauth_count`
31. `win_m_disas_count`
32. `win_m_beacon_rate`
33. `win_m_len_mean`
34. `win_m_len_std`
35. `win_m_delta_mean`
36. `win_m_delta_std`
37. `win_l_mgmt_ratio`
38. `win_l_retry_ratio`
39. `win_m_pkt_rate`
40. `time_1s_mgmt_cnt`
41. `time_1s_deauth_cnt`
42. `time_1s_disas_cnt`
43. `time_5s_mgmt_cnt`
44. `time_5s_deauth_cnt`
45. `time_5s_mgmt_ratio`

### Leakage Controls and Input Sanitization
1. **Metadata Stripping**: The metadata columns `row_id`, `session_id`, and `timestamp` are strictly excluded from model feature inputs. If present in inbound payloads or DataFrames, they are dropped automatically before scoring.
2. **Missing Feature Gate**: If any of the 45 features is missing from inbound dictionaries or DataFrames, the manager halts execution immediately and raises `ValueError` detailing the exact missing feature names.
3. **Finite Value Verification**: Inbound features are scanned for `NaN`, `+Inf`, and `-Inf`. Any non-finite value triggers an immediate `ValueError` identifying the offending column names.
4. **Frozen Preprocessing Decoupling**: Isolation Forest scores the 45 features directly without scaling, preserving the tree partition logic. The PCA detector applies the frozen `StandardScaler` (`pca_scaler.joblib`) fitted solely on the 50,000 baseline records; no test-set statistics or batch statistics are ever computed.

---

## 3. Backend Integration Architecture

The Stage 5 models are managed by `src/models/stage_5_model_manager.py` and exposed via REST API endpoints in `src/dashboard/api.py`.

```
                        +----------------------------+
                        |  Incoming HTTP Requests    |
                        +--------------+-------------+
                                       |
                +----------------------+----------------------+
                |                                             |
                v                                             v
     GET /api/models/stage5/status                 POST /api/models/stage5/infer
                |                                             |
                +----------------------+----------------------+
                                       |
                                       v
                    +------------------------------------+
                    |       Stage5ModelManager           |
                    | (src/models/stage_5_model_manager) |
                    +------------------+-----------------+
                                       |
                   [Input Schema & Non-Finite Gates]
                                       |
                 +---------------------+---------------------+
                 |                                           |
                 v                                           v
    [Isolation Forest Inference]              [Frozen StandardScaler Transform]
                 |                                           |
                 |                                           v
                 |                              [PCA Project & Reconstruct MSE]
                 |                                           |
                 +---------------------+---------------------+
                                       |
                                       v
                       +-------------------------------+
                       | JSON Telemetry & Scores Emitted|
                       +-------------------------------+
```

### Dedicated REST Endpoints

#### 1. `GET /api/models/stage5/status`
Returns live operational state, file existence, artifact sizes, modification timestamps, feature schemas, hyperparameters, and execution telemetry.
- **Status**: `HTTP 200 OK`
- **Output Sample**:
  ```json
  {
    "success": true,
    "data": {
      "status": "LOADED",
      "is_loaded": true,
      "models_directory": "D:\\Study\\Unsupervised Learning\\Datasets for projects\\New dataset\\experiments\\stage_5_baseline_50k\\models",
      "feature_schema": {
        "expected_count": 45,
        "metadata_columns_ignored": ["row_id", "session_id", "timestamp"]
      },
      "telemetry": {
        "total_inference_requests": 14,
        "total_samples_scored": 14,
        "last_inference_error": null
      },
      "models": {
        "isolation_forest": { "loaded": true, "size_bytes": 3740545, "n_features": 45 },
        "pca_detector": { "loaded": true, "size_bytes": 11946, "selected_components": 20 },
        "pca_scaler": { "loaded": true, "size_bytes": 1647, "n_features": 45 }
      }
    }
  }
  ```

#### 2. `POST /api/models/stage5/infer`
Accepts 45-feature records (or records containing metadata columns to be stripped).
- **Supported `model_type` values**: `"BOTH"`, `"ISOLATION_FOREST"`, `"PCA"`
- **Response**: Anomaly scores, threshold comparisons (`p95`, `p99`), anomaly classifications, and runtime duration in milliseconds.

#### 3. System Status and Health Enhancements
- `GET /api/status`: Includes `stage_5_models` metadata inside `model_status`.
- `GET /api/health`: Validates Stage 5 model availability alongside database and hardware health.
- `POST /api/datasets/<dataset_id>/evaluate`: Automatically routes 45-feature datasets to the Stage 5 evaluation engine.

---

## 4. Verification Test Summary

The integration was verified against the automated test suite `tests/test_phase5_dashboard_repair.py`.

| Test Description | Method & Endpoint | Payload | Expected HTTP | Actual HTTP | Result |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Model Status Query | `GET /api/models/stage5/status` | None | 200 | 200 | **PASS** |
| Dual Model Inference | `POST /api/models/stage5/infer` | 45 features + `row_id`, `session_id`, `timestamp` | 200 | 200 | **PASS** |
| Single Model (IForest) | `POST /api/models/stage5/infer` | 45 features (`model_type="ISOLATION_FOREST"`) | 200 | 200 | **PASS** |
| Single Model (PCA) | `POST /api/models/stage5/infer` | 45 features (`model_type="PCA"`) | 200 | 200 | **PASS** |
| Missing Feature Rejection | `POST /api/models/stage5/infer` | Single feature `{"frame_len": 100}` | 400 | 400 | **PASS** |
| Non-Finite (NaN) Rejection | `POST /api/models/stage5/infer` | 45 features with `NaN` in `frame_len` | 400 | 400 | **PASS** |
| Invalid Model Type | `POST /api/models/stage5/infer` | `model_type="NEURAL_NET"` | 400 | 400 | **PASS** |
| Empty / Missing Payload | `POST /api/models/stage5/infer` | `{"wrong_key": 123}` | 400 | 400 | **PASS** |

All tests completed with zero defects. The Stage 5 models are verified and production-ready.
