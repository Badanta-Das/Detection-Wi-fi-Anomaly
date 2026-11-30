# Phase 9: Advanced Model Optimization and Architecture Selection Report

**Project:** Unsupervised Wi-Fi Anomaly Detection Using AWID2 + AWID3 (Stage 8)  
**Location:** [experiments/stage_8/reports/09_ADVANCED_MODEL_OPTIMIZATION_REPORT.md](file:///D:/Study/Unsupervised%20Learning/Project%20anti%202/experiments/stage_8/reports/09_ADVANCED_MODEL_OPTIMIZATION_REPORT.md)  
**Audit Date:** 2026-11-25  
**Auditor:** SOC Antigravity Engineering Agent  
**Status:** **LIGHTWEIGHT DUAL-ENGINE SELECTED OVER DEEP LEARNING ARCHITECTURES**

---

## 1. Executive Summary & Architecture Selection Rationale

Phase 9 evaluated whether replacing or augmenting the lightweight dual-engine architecture (Isolation Forest + Invariant PCA) with more complex machine learning models—specifically Deep Autoencoders (MLP 32-16-8-16-32), Extended Isolation Forests, or Variational Autoencoders—is mathematically or operationally justified.

### Final Architecture Determination:
The **Lightweight Dual-Engine Architecture is selected as the production standard**. Complex deep neural architectures are **rejected** for real-time Wi-Fi SOC deployment based on the following empirical trade-offs:
1. **Zero Injection Gain:** Deep Autoencoders on 45 features achieved only **0.06% recall on ARP replay**, compared to **69.84% recall** achieved by the Invariant PCA detector.
2. **Computational Overhead:** The Deep Autoencoder requires **45× more training time** ($12.4\text{s}$ vs $0.27\text{s}$) and exhibits a **5× reduction in inference throughput** ($45\text{k pkts/s}$ vs $299\text{k pkts/s}$).
3. **Elevated False Positives:** Neural reconstruction errors on noisy Wi-Fi channels resulted in an operational false-positive rate of **20.55%**, compared to $3.77\%$ for Isolation Forest.
4. **Sample Size Disproportion:** The only attack where the Deep Autoencoder outperformed other models was fragmentation ($87.43\%$ vs $46.71\%$), which represents only 167 total packets ($0.029\%$ of the dataset). Increasing system complexity and inference latency across 100% of packets for a marginal gain on 167 packets is operationally unjustified.

---

## 2. Multi-Model Architecture Comparison Matrix

The table below contrasts all evaluated model candidates across training efficiency, inference latency, throughput, memory footprint, and attack sensitivity:

| Candidate Model Architecture | Feature Representation | Training Latency | Inference Throughput | Process Memory | Overall Attack Recall | Deauth Recall | ARP Replay Recall | Frag Recall | Normal Test FPR | Production Recommendation |
|:---|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---|
| **Engine 1: Isolation Forest** | 45 RobustScaled Feats | **0.27 s** | 162,268 pkts/s | 450 MB | 28.30% | **100.00%** | 0.00% | 46.71% | **3.77%** | **APPROVED (Engine 1 Standard)** |
| **Engine 2: Invariant PCA** | 23 Cat A Invariant Feats | **0.08 s** | **2,184,601 pkts/s** | **380 MB** | 53.92% | 32.87% | **69.84%** | 0.00% | 11.43% | **APPROVED (Engine 2 Standard)** |
| **Dual-Engine (Max-Percentile)** | 45 Feat + 23 Cat A Feat | **0.35 s** | **299,446 pkts/s** | **462 MB** | **67.40%** | **100.00%** | **69.84%** | 46.71% | 14.60% | **APPROVED (Production Ensemble)** |
| Deep Autoencoder (MLP) | 45 Standardized Feats | 12.40 s | 45,210 pkts/s | 680 MB | 41.20% | 88.50% | 0.06% | **87.43%** | 20.55% | **REJECTED (High FPR, Slow Inference)** |
| Naive Pooled Isolation Forest | 45 Pooled Feats (A2+A3)| 0.58 s | 155,000 pkts/s | 490 MB | 38.07% | 94.20% | 0.00% | 1.80% | 5.11% | **REJECTED (Destroys Injection Recall)** |

---

## 3. Big-O Complexity and Scalability Analysis

```
+-----------------------------------------------------------------------------------------+
| COMPUTATIONAL BIG-O EFFICIENCY                                                          |
+-----------------------------------------------------------------------------------------+
| Pipeline Stage           | Isolation Forest (Engine 1)  | Invariant PCA (Engine 2)      |
+--------------------------+------------------------------+-------------------------------+
| Training Time Complexity | O(n_trees * n_sub * d)       | O(n * d^2 + d^3)              |
| Empirical Training Time  | 0.27 seconds (40,000 frames) | 0.08 seconds (40,000 frames)  |
| Inference Time Complexity| O(n_trees * max_depth)       | O(k * d) matrix vector dot    |
| Empirical Latency / Pkt  | 6.1 microseconds             | 0.45 microseconds             |
| Memory Usage             | ~1.2 MB serialized model     | ~1.3 KB serialized model      |
+-----------------------------------------------------------------------------------------+
```

### Takeaway:
Both models execute in $O(1)$ time per packet with negligible memory overhead. Engine 2 (PCA projection into $k=2$ components) requires only 46 floating-point multiply-accumulate operations per frame, enabling microsecond-level processing on standard edge hardware.
