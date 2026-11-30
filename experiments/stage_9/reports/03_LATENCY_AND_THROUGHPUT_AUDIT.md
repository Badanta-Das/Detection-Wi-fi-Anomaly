# STAGE 9 — INDEPENDENT ACCEPTANCE AUDIT
## Phase 3: Latency and Throughput Independent Audit Report

**Project:** Unsupervised Detection of Abnormal Network Traffic in Public Wi-Fi  
**Audit Directory:** `experiments/stage_9/`  
**Execution Environment:** Windows Python 3.10 (.venv) on AMD/Intel x86_64  
**Timing Instrumentation:** `time.perf_counter_ns` (5,000 iterations per component)  
**Status:** COMPLETE & INDEPENDENTLY BENCHMARKED  

---

### 1. Executive Summary

Stage 8 documentation cited two seemingly conflicting throughput/latency metrics:
1. **A peak throughput of 299,446 packets/second.**
2. **A single-packet serial inference latency of 63.57 $\mu$s.**

Mathematically, $1 / (63.57 \times 10^{-6}\text{ s}) \approx 15,730\text{ pkts/s}$, which does not equal 299,446 pkts/s.
Stage 9 performed an exhaustive component-by-component micro-benchmark (5,000 repetitions per stage) to resolve this discrepancy and establish hard performance bounds for production SOC integration.

**Key Findings:**
1. **The Discrepancy Resolved:** The peak rate of 299k–535k pkts/s represents **vectorized batch inference** ($N \ge 1,000$), where Scikit-Learn and NumPy leverage optimized C/BLAS matrix routines. Single-packet unbatched serial inference is dominated by Python overhead in Scikit-Learn's tree walker, requiring **4,191.55 $\mu$s** (238.6 pkts/s).
2. **Component Bottleneck Identified:**
   - Preprocessing (`RobustScaler`): **56.30 $\mu$s**
   - Invariant PCA Reconstruction (23 features): **109.40 $\mu$s** (9,140 pkts/s)
   - Max Arbitration (Percentile searchsorted): **7.10 $\mu$s**
   - Isolation Forest (45 features, 100 trees): **3,901.70 $\mu$s** (93.1% of pipeline time)
3. **Operational Architecture Requirement:** Direct single-packet serial evaluation cannot sustain busy 802.11 monitor feeds (which exceed 2,000–10,000 pkts/s during active transfers). **Micro-batching** ($N = 100$ packets or $20\text{ ms}$ flush timeout) achieves **23,179 pkts/s** ($43.14\ \mu\text{s/pkt}$), easily satisfying all production throughput gates.

---

### 2. Component-by-Component Benchmark Breakdown

Each stage was isolated and measured over 5,000 independent single-packet invocations:

| Pipeline Stage | P50 (Median) Latency | P95 Latency | P99 Latency | Mean Latency | Equivalent Single-Stream Throughput |
|:---|:---:|:---:|:---:|:---:|:---:|
| **1. Feature Ingestion (Dict to Array)** | **4.60 $\mu$s** | 7.90 $\mu$s | 12.30 $\mu$s | 5.34 $\mu$s | 217,391 pkts/s |
| **2. Feature Scaling (`RobustScaler`)** | **56.30 $\mu$s** | 71.90 $\mu$s | 93.40 $\mu$s | 58.74 $\mu$s | 17,762 pkts/s |
| **3. Model 1 (Isolation Forest 45f)** | **3,901.70 $\mu$s** | 5,553.80 $\mu$s | 6,807.50 $\mu$s | 4,082.16 $\mu$s | **256.3 pkts/s** |
| **4. Model 2 (Invariant PCA 23f)** | **109.40 $\mu$s** | 134.40 $\mu$s | 162.70 $\mu$s | 114.73 $\mu$s | **9,140.8 pkts/s** |
| **5. Calibration & Max Arbitration** | **7.10 $\mu$s** | 10.90 $\mu$s | 14.80 $\mu$s | 7.69 $\mu$s | 140,845 pkts/s |
| **Full Serial Pipeline (End-to-End, $N=1$)** | **4,191.55 $\mu$s** | 5,907.00 $\mu$s | 7,156.40 $\mu$s | 4,374.80 $\mu$s | **238.6 pkts/s** |

*Note: Benchmarks recorded on AMD/Intel host with default Python 3.10 runtime. Results logged in `experiments/stage_9/results/stage9_latency_results.csv`.*

---

### 3. Vectorized Batch Scaling Analysis

When processing batches of packets, Scikit-Learn bypasses per-call Python interpreter dispatch and uses vectorized Cython routines across all 100 trees:

| Batch Size ($N$) | Total Batch Execution Time | Latency Per Packet | Effective Throughput (pkts/sec) | Speedup vs Serial ($N=1$) |
|:---:|:---:|:---:|:---:|:---:|
| **1** | 4.26 ms | **4,256.04 $\mu$s** | 235.0 pkts/s | 1.0x |
| **10** | 4.10 ms | **409.56 $\mu$s** | 2,441.6 pkts/s | 10.4x |
| **50** | 4.12 ms | **82.40 $\mu$s** | 12,136.0 pkts/s | 51.6x |
| **100** | 4.31 ms | **43.14 $\mu$s** | **23,179.1 pkts/s** | **98.7x** |
| **500** | 4.54 ms | **9.08 $\mu$s** | 110,132.2 pkts/s | 468.7x |
| **1,000** | 5.86 ms | **5.86 $\mu$s** | **170,526.2 pkts/s** | **726.3x** |
| **10,000** | 18.68 ms | **1.87 $\mu$s** | **535,323.3 pkts/s** | **2,275.9x** |
| **50,000** | 105.00 ms | **2.10 $\mu$s** | 476,917.7 pkts/s | 2,026.7x |
| **100,000** | 274.27 ms | **2.74 $\mu$s** | 364,601.7 pkts/s | 1,553.3x |

#### 3.1 Mathematical Explanation of the 2,275x Throughput Discrepancy
In Scikit-Learn's `IsolationForest` implementation:
- For $N=1$, traversing 100 trees requires 100 separate Cython/C function boundary crossings and memory indexing operations inside Python loop wrappers, costing ~3.9 ms.
- For $N=10,000$, all 10,000 samples are pushed through each tree node in continuous C-contiguous memory blocks without returning to Python until all trees complete. Total wall-clock time for 10,000 samples is only **18.68 ms**, yielding **$1.87\ \mu\text{s}$ per packet** (535,323 pkts/s).
- The Stage 8 reported throughput of ~300k pkts/s directly corresponds to evaluation at batch size $N \approx 5,000 - 10,000$.

---

### 4. Production Deployment Recommendations

For integrating the Stage 8 Dual-Engine into the live SOC dashboard (`src/dashboard/`):
1. **Mandatory Micro-Batching Buffer:**
   - Do NOT score packets on a strictly serial packet-by-packet trigger.
   - Implement an async queue with a dual flush policy:
     - Flush when `queue.qsize() >= 100` OR
     - Flush when elapsed time since last flush $\ge 20\text{ ms}$.
   - Under this policy, single-packet latency is at most $20\text{ ms}$ (undetectable in human SOC dashboards), while throughput easily exceeds **23,000 pkts/s**, ensuring zero dropped packets even during heavy Wi-Fi burst transfers.
2. **Fast-Path Invariant PCA Filtering:**
   - Invariant PCA executes in $109\ \mu\text{s}$ serial ($9,140\text{ pkts/s}$) even unbatched.
   - If strict ultra-low-latency ($<1\text{ ms}$) serial alerting is required for frame injection, Engine 2 can be queried on the hot path, while Engine 1 processes micro-batches asynchronously.
