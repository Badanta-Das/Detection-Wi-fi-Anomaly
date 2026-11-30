"""
scripts/benchmark_alert_pipeline.py

Comprehensive Integration, Reliability & Performance Benchmark Suite
for Phase 5.9.1 Stage D (Advanced Alert Management Subsystem).

Evaluates:
  1. Queue operations across dataset scale tiers: 100, 1,000, and 10,000 alerts.
  2. Latency percentiles (P50, P95, P99) for pagination, sorting, search, and filtering.
  3. Single-event ingestion and batch backfill throughput.
  4. Concurrent multi-threaded read/write load and SQLite lock contention.
  5. Memory footprint (RSS growth) and disk storage scaling.
  6. Persistence and restart recovery verification.
"""

import os
import sys
import time
import json
import psutil
import sqlite3
import tempfile
import threading
import platform
from typing import Dict, List, Any, Tuple

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.dashboard.database import DatabaseManager
from src.alerts.alert_manager import AlertManager


def get_system_metadata() -> Dict[str, Any]:
    """Records underlying hardware and software execution environment."""
    return {
        "os": platform.platform(),
        "processor": platform.processor(),
        "cpu_count_logical": psutil.cpu_count(logical=True),
        "cpu_count_physical": psutil.cpu_count(logical=False),
        "total_ram_gb": round(psutil.virtual_memory().total / (1024 ** 3), 2),
        "python_version": platform.python_version(),
        "sqlite_version": sqlite3.sqlite_version,
        "timestamp": time.time()
    }


def generate_synthetic_events(count: int, start_idx: int = 0) -> List[Dict[str, Any]]:
    """Generates synthetic eligible ATTACK_ALERT events with varied severity evidence."""
    events = []
    base_time = time.time()
    for i in range(count):
        idx = start_idx + i
        is_even = (idx % 2 == 0)
        is_mod5 = (idx % 5 == 0)

        # Varied evidence for multi-tier severity evaluation
        if is_mod5:
            sev = "CRITICAL"
            ev = {
                "channel_disrupted": True,
                "framing_vector": True,
                "score_a": -0.045,
                "level_b_score": 0.0,
                "threshold_a": -0.089914,
                "threshold_b": -0.112306,
                "is_deauth": 1,
                "channel_state": "DEAUTH_FLOOD"
            }
            proto = "802.11 Deauth"
        elif is_even:
            sev = "HIGH"
            ev = {
                "channel_disrupted": True,
                "framing_vector": True,
                "score_a": -0.062,
                "level_b_score": 0.0,
                "threshold_a": -0.089914,
                "threshold_b": -0.112306,
                "is_deauth": 1,
                "channel_state": "ACTIVE"
            }
            proto = "802.11 Disassoc"
        else:
            sev = "MEDIUM"
            ev = {
                "channel_disrupted": False,
                "framing_vector": False,
                "score_a": -0.075,
                "threshold_a": -0.089914
            }
            proto = "802.11 Beacon"

        events.append({
            "event_id": f"EVT-BENCH-{idx:06d}",
            "session_id": "SESS-BENCHMARK-STAGE-D",
            "timestamp": base_time - (count - i),
            "capture_source": "WIFI_80211",
            "detector_name": "Level_A_IsolationForest",
            "anomaly_score": ev.get("score_a", -0.075),
            "decision": "ATTACK_ALERT",
            "severity": sev,
            "confidence": 0.0,
            "forensic_reason": f"Synthetic benchmark pattern {idx}",
            "transmitter": f"00:14:6c:{(idx // 256) % 256:02x}:{idx % 256:02x}:80",
            "src_ip": f"192.168.1.{(idx % 200) + 10}",
            "dst_ip": "192.168.1.1",
            "dst_port": 0,
            "protocol": proto,
            "is_suppressed": 0,
            "evidence": ev,
            "capture_metadata": {"synthetic_benchmark": True, "index": idx}
        })
    return events


def percentile(data: List[float], p: float) -> float:
    """Calculates percentile from list of floats."""
    if not data:
        return 0.0
    sorted_data = sorted(data)
    k = (len(sorted_data) - 1) * (p / 100.0)
    f = int(k)
    c = f + 1
    if c < len(sorted_data):
        d0 = sorted_data[f] * (c - k)
        d1 = sorted_data[c] * (k - f)
        return d0 + d1
    return sorted_data[-1]


def run_benchmark():
    print("=" * 80)
    print("STAGE D: ALERT MANAGEMENT SUBSYSTEM PERFORMANCE & RELIABILITY BENCHMARK")
    print("=" * 80)

    process = psutil.Process(os.getpid())
    sys_meta = get_system_metadata()
    print(f"OS: {sys_meta['os']}")
    print(f"CPU: {sys_meta['processor']} ({sys_meta['cpu_count_logical']} logical cores)")
    print(f"RAM: {sys_meta['total_ram_gb']} GB")
    print(f"SQLite Version: {sys_meta['sqlite_version']}")
    print("-" * 80)

    temp_dir = tempfile.mkdtemp(prefix="bench_stage_d_")
    db_path = os.path.join(temp_dir, "bench_alerts.db")
    db = DatabaseManager(db_path)
    alert_mgr = AlertManager(db)

    results = {
        "system": sys_meta,
        "scale_benchmarks": {},
        "concurrency_benchmark": {},
        "resource_footprint": {}
    }

    scale_tiers = [100, 1000, 10000]
    current_total = 0

    initial_rss = process.memory_info().rss / (1024 * 1024)

    for target_count in scale_tiers:
        print(f"\n[+] Executing Scale Tier: {target_count:,} Alerts")
        needed = target_count - current_total
        events = generate_synthetic_events(needed, start_idx=current_total)

        # 1. Measure Batch Ingestion Throughput
        t0 = time.perf_counter()
        db.bulk_insert_events(events)
        t_insert = time.perf_counter() - t0
        insert_rate = needed / t_insert if t_insert > 0 else 0.0

        # 2. Measure Backfill Throughput
        t0 = time.perf_counter()
        backfilled = 0
        while backfilled < needed:
            chunk = alert_mgr.backfill(limit=500)
            if chunk == 0:
                break
            backfilled += chunk
        t_backfill = time.perf_counter() - t0
        backfill_rate = backfilled / t_backfill if t_backfill > 0 else 0.0
        current_total = target_count

        print(f"    - Event Ingestion: {needed:,} events in {t_insert:.3f}s ({insert_rate:,.1f} events/sec)")
        print(f"    - Alert Backfill:  {backfilled:,} alerts in {t_backfill:.3f}s ({backfill_rate:,.1f} alerts/sec)")

        # Verify DB alert count
        _, total_in_db = alert_mgr.list_alerts(limit=1)
        assert total_in_db == target_count, f"Expected {target_count}, got {total_in_db}"

        # 3. Measure Queue Query Latencies (100 sample runs per operation)
        n_samples = 100

        # Operation A: Default Page 1 (limit 25)
        p1_latencies = []
        for _ in range(n_samples):
            t0 = time.perf_counter()
            alert_mgr.list_alerts(limit=25, offset=0)
            p1_latencies.append((time.perf_counter() - t0) * 1000.0)

        # Operation B: Filter by Status (NEW)
        status_latencies = []
        for _ in range(n_samples):
            t0 = time.perf_counter()
            alert_mgr.list_alerts(status="NEW", limit=25, offset=0)
            status_latencies.append((time.perf_counter() - t0) * 1000.0)

        # Operation C: Filter by Severity (HIGH)
        sev_latencies = []
        for _ in range(n_samples):
            t0 = time.perf_counter()
            alert_mgr.list_alerts(severity="HIGH", limit=25, offset=0)
            sev_latencies.append((time.perf_counter() - t0) * 1000.0)

        # Operation D: Full-Text Search (MAC substring)
        search_latencies = []
        for _ in range(n_samples):
            t0 = time.perf_counter()
            alert_mgr.list_alerts(search="00:14:6c", limit=25, offset=0)
            search_latencies.append((time.perf_counter() - t0) * 1000.0)

        # Operation E: Deep Pagination (Offset 50%)
        deep_offset = target_count // 2
        deep_latencies = []
        for _ in range(n_samples):
            t0 = time.perf_counter()
            alert_mgr.list_alerts(limit=25, offset=deep_offset)
            deep_latencies.append((time.perf_counter() - t0) * 1000.0)

        # Operation F: Detail Query (Single Alert)
        sample_alerts, _ = alert_mgr.list_alerts(limit=1)
        sample_aid = sample_alerts[0]["alert_id"]
        detail_latencies = []
        for _ in range(n_samples):
            t0 = time.perf_counter()
            alert_mgr.get_alert(sample_aid)
            detail_latencies.append((time.perf_counter() - t0) * 1000.0)

        tier_results = {
            "total_alerts": target_count,
            "db_size_mb": round(os.path.getsize(db_path) / (1024 * 1024), 2),
            "ingestion_rate_eps": round(insert_rate, 1),
            "backfill_rate_aps": round(backfill_rate, 1),
            "latencies_ms": {
                "page_1_default": {
                    "p50": round(percentile(p1_latencies, 50), 3),
                    "p95": round(percentile(p1_latencies, 95), 3),
                    "p99": round(percentile(p1_latencies, 99), 3),
                },
                "filter_status": {
                    "p50": round(percentile(status_latencies, 50), 3),
                    "p95": round(percentile(status_latencies, 95), 3),
                    "p99": round(percentile(status_latencies, 99), 3),
                },
                "filter_severity": {
                    "p50": round(percentile(sev_latencies, 50), 3),
                    "p95": round(percentile(sev_latencies, 95), 3),
                    "p99": round(percentile(sev_latencies, 99), 3),
                },
                "search_mac": {
                    "p50": round(percentile(search_latencies, 50), 3),
                    "p95": round(percentile(search_latencies, 95), 3),
                    "p99": round(percentile(search_latencies, 99), 3),
                },
                "deep_pagination": {
                    "offset": deep_offset,
                    "p50": round(percentile(deep_latencies, 50), 3),
                    "p95": round(percentile(deep_latencies, 95), 3),
                    "p99": round(percentile(deep_latencies, 99), 3),
                },
                "single_alert_detail": {
                    "p50": round(percentile(detail_latencies, 50), 3),
                    "p95": round(percentile(detail_latencies, 95), 3),
                    "p99": round(percentile(detail_latencies, 99), 3),
                }
            }
        }
        results["scale_benchmarks"][str(target_count)] = tier_results

        print(f"    - Latency (P50/P95/P99 ms):")
        print(f"        * Page 1 Default:   {tier_results['latencies_ms']['page_1_default']['p50']} / {tier_results['latencies_ms']['page_1_default']['p95']} / {tier_results['latencies_ms']['page_1_default']['p99']} ms")
        print(f"        * Status Filter:    {tier_results['latencies_ms']['filter_status']['p50']} / {tier_results['latencies_ms']['filter_status']['p95']} / {tier_results['latencies_ms']['filter_status']['p99']} ms")
        print(f"        * Severity Filter:  {tier_results['latencies_ms']['filter_severity']['p50']} / {tier_results['latencies_ms']['filter_severity']['p95']} / {tier_results['latencies_ms']['filter_severity']['p99']} ms")
        print(f"        * MAC Search:       {tier_results['latencies_ms']['search_mac']['p50']} / {tier_results['latencies_ms']['search_mac']['p95']} / {tier_results['latencies_ms']['search_mac']['p99']} ms")
        print(f"        * Deep Pagination:  {tier_results['latencies_ms']['deep_pagination']['p50']} / {tier_results['latencies_ms']['deep_pagination']['p95']} / {tier_results['latencies_ms']['deep_pagination']['p99']} ms")
        print(f"        * Single Detail:    {tier_results['latencies_ms']['single_alert_detail']['p50']} / {tier_results['latencies_ms']['single_alert_detail']['p95']} / {tier_results['latencies_ms']['single_alert_detail']['p99']} ms")

    # 4. Multi-Threaded Concurrency & Lock Contention Test
    print("\n[+] Multi-Threaded Concurrency & Lock Contention Benchmark (4 Readers, 2 Writers, 5 seconds)...")
    stop_event = threading.Event()
    read_counts = [0] * 4
    write_counts = [0] * 2
    lock_errors = []

    sample_alerts, _ = alert_mgr.list_alerts(limit=50)
    target_aids = [a["alert_id"] for a in sample_alerts]

    def reader_worker(worker_id: int):
        while not stop_event.is_set():
            try:
                alert_mgr.list_alerts(limit=25, offset=(worker_id * 10))
                read_counts[worker_id] += 1
            except Exception as e:
                lock_errors.append(f"Reader {worker_id}: {type(e).__name__} - {e}")

    def writer_worker(worker_id: int):
        analysts = ["Analyst Alice", "Analyst Bob", "Tier 2 Lead"]
        i = 0
        while not stop_event.is_set():
            aid = target_aids[i % len(target_aids)]
            try:
                # Add a note
                alert_mgr.add_note(aid, author=analysts[i % len(analysts)], content=f"Concurrent bench note {i}")
                write_counts[worker_id] += 1
            except Exception as e:
                lock_errors.append(f"Writer {worker_id}: {type(e).__name__} - {e}")
            i += 1
            time.sleep(0.005)  # 5ms yield

    threads = []
    for r in range(4):
        t = threading.Thread(target=reader_worker, args=(r,), daemon=True)
        threads.append(t)
        t.start()

    for w in range(2):
        t = threading.Thread(target=writer_worker, args=(w,), daemon=True)
        threads.append(t)
        t.start()

    time.sleep(5.0)
    stop_event.set()
    for t in threads:
        t.join(timeout=2.0)

    total_reads = sum(read_counts)
    total_writes = sum(write_counts)
    results["concurrency_benchmark"] = {
        "duration_sec": 5.0,
        "concurrent_readers": 4,
        "concurrent_writers": 2,
        "total_reads_completed": total_reads,
        "total_writes_completed": total_writes,
        "read_throughput_qps": round(total_reads / 5.0, 1),
        "write_throughput_tps": round(total_writes / 5.0, 1),
        "lock_contention_errors": len(lock_errors),
        "error_sample": lock_errors[:5]
    }
    print(f"    - Total Reads:  {total_reads:,} ({total_reads / 5.0:,.1f} QPS)")
    print(f"    - Total Writes: {total_writes:,} ({total_writes / 5.0:,.1f} TPS)")
    print(f"    - Lock Contention Errors: {len(lock_errors)}")

    # 5. Resource Footprint & Recovery
    final_rss = process.memory_info().rss / (1024 * 1024)
    final_db_size = os.path.getsize(db_path) / (1024 * 1024)

    # Persistence verification after close
    del db
    del alert_mgr
    restart_db = DatabaseManager(db_path)
    restart_mgr = AlertManager(restart_db)
    _, recovered_count = restart_mgr.list_alerts(limit=1)
    persistence_verified = (recovered_count >= 10000)

    results["resource_footprint"] = {
        "initial_rss_mb": round(initial_rss, 2),
        "final_rss_mb": round(final_rss, 2),
        "rss_delta_mb": round(final_rss - initial_rss, 2),
        "final_db_size_mb": round(final_db_size, 2),
        "persistence_verified": persistence_verified,
        "recovered_alert_count": recovered_count
    }

    print("\n[+] Resource Footprint & Persistence:")
    print(f"    - Initial Process RSS: {initial_rss:.2f} MB")
    print(f"    - Final Process RSS:   {final_rss:.2f} MB (Delta: +{final_rss - initial_rss:.2f} MB)")
    print(f"    - Final DB File Size:  {final_db_size:.2f} MB")
    print(f"    - Persistence Check:   {'PASS' if persistence_verified else 'FAIL'} ({recovered_count:,} alerts recovered)")

    # Save benchmark artifact
    output_path = os.path.join(PROJECT_ROOT, "reports", "phase5", "benchmark_alert_pipeline_results.json")
    with open(output_path, "w") as fp:
        json.dump(results, fp, indent=2)
    print(f"\n[+] Benchmark results saved to: {output_path}")

    # Cleanup temp directory
    try:
        del restart_db
        del restart_mgr
        import gc
        gc.collect()
        time.sleep(0.5)
        for f in os.listdir(temp_dir):
            os.remove(os.path.join(temp_dir, f))
        os.rmdir(temp_dir)
    except Exception as e:
        print(f"[*] Note: Temp directory cleanup deferred: {e}")

    print("=" * 80)
    print("STAGE D BENCHMARK COMPLETE")
    print("=" * 80)
    return results


if __name__ == "__main__":
    run_benchmark()
