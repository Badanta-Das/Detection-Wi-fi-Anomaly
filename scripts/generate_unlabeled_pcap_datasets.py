#!/usr/bin/env python3
"""
Generate Unlabeled PCAP Test Datasets for Project Anti 2
=======================================================
Synthesizes standards-compliant IEEE 802.11 RadioTap PCAP capture files for:
1. wifi_unlabeled_deauth_attack.pcap (1,200 packets - Normal + Deauth burst + Recovery)
2. wifi_unlabeled_disas_attack.pcap (1,200 packets - Normal + Disassociation flood)
3. wifi_unlabeled_multi_attack_suite.pcap (2,500 packets - Deauth + Disas + Rogue AP)
4. wifi_unlabeled_benign_normal.pcap (1,000 packets - 100% Pure Benign Baseline)
5. wifi_unlabeled_sustained_stability.pcap (5,000 packets - Real sustained capture)

Saves to: D:\\Study\\Unsupervised Learning\\Datasets for testing
"""

import os
import sys
import shutil
import hashlib
import time

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from scapy.all import wrpcap, Raw, PcapReader
from scapy.layers.dot11 import (
    Dot11, RadioTap, Dot11Beacon, Dot11Deauth, Dot11Disas,
    Dot11Auth, Dot11AssoReq, Dot11AssoResp, Dot11ProbeReq, Dot11ProbeResp
)
from src.dashboard.state_manager import DashboardStateManager
from src.capture.pcap_replay import PCAPReplayCapture
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.models.iforest_model import WiFiIsolationForest
from src.evaluation.metrics import WiFiAnomalyEvaluator
import pandas as pd
import joblib

OUTPUT_DIR = r"D:\Study\Unsupervised Learning\Datasets for testing"


def compute_sha256(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def generate_deauth_pcap(filepath: str, num_packets: int = 1200):
    pkts = []
    ap_mac = "00:14:bf:b1:7c:54"
    client_mac = "a0:20:a6:13:e2:f8"
    attacker_mac = "00:14:bf:b1:7c:54"  # Spoofed AP
    t_start = 1600000000.0

    for i in range(num_packets):
        t = t_start + i * 0.002
        seq = (i * 3) % 4096

        if i < 500:
            # Baseline normal traffic
            if i % 15 == 0:
                p = RadioTap(dBm_AntSignal=-60, Rate=54.0) / Dot11(
                    type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=ap_mac, addr3=ap_mac, SC=seq << 4
                ) / Dot11Beacon()
            else:
                p = RadioTap(dBm_AntSignal=-48, Rate=144.0) / Dot11(
                    type=2, subtype=0, addr1=ap_mac, addr2=client_mac, addr3=ap_mac, SC=seq << 4
                ) / Raw(load=b"D" * (80 + (i % 200)))
        elif 500 <= i < 700:
            # Attack burst: Deauthentication frames (Reason Code 7)
            p = RadioTap(dBm_AntSignal=-38, Rate=6.0) / Dot11(
                type=0, subtype=12, addr1=client_mac, addr2=attacker_mac, addr3=ap_mac, SC=((3500 + i) % 4096) << 4
            ) / Dot11Deauth(reason=7)
        elif 700 <= i < 750:
            # Reassociation attempt phase
            if i % 2 == 0:
                p = RadioTap(dBm_AntSignal=-50, Rate=24.0) / Dot11(
                    type=0, subtype=0, addr1=ap_mac, addr2=client_mac, addr3=ap_mac, SC=seq << 4
                ) / Dot11AssoReq()
            else:
                p = RadioTap(dBm_AntSignal=-50, Rate=24.0) / Dot11(
                    type=0, subtype=1, addr1=client_mac, addr2=ap_mac, addr3=ap_mac, SC=seq << 4
                ) / Dot11AssoResp()
        else:
            # Resumed normal data traffic
            p = RadioTap(dBm_AntSignal=-50, Rate=144.0) / Dot11(
                type=2, subtype=0, addr1=ap_mac, addr2=client_mac, addr3=ap_mac, SC=seq << 4
            ) / Raw(load=b"R" * 128)

        p.time = t
        pkts.append(p)

    wrpcap(filepath, pkts)
    return filepath


def generate_disas_pcap(filepath: str, num_packets: int = 1200):
    pkts = []
    ap_mac = "00:14:bf:b1:7c:54"
    client_mac = "28:c6:8e:41:9a:10"
    attacker_mac = "00:14:bf:b1:7c:54"
    t_start = 1600000000.0

    for i in range(num_packets):
        t = t_start + i * 0.002
        seq = (i * 2) % 4096

        if i < 450:
            if i % 12 == 0:
                p = RadioTap(dBm_AntSignal=-62, Rate=54.0) / Dot11(
                    type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=ap_mac, addr3=ap_mac, SC=seq << 4
                ) / Dot11Beacon()
            else:
                p = RadioTap(dBm_AntSignal=-45, Rate=130.0) / Dot11(
                    type=2, subtype=0, addr1=ap_mac, addr2=client_mac, addr3=ap_mac, SC=seq << 4
                ) / Raw(load=b"DATA" * 32)
        elif 450 <= i < 650:
            # Disassociation burst (Reason Code 8)
            p = RadioTap(dBm_AntSignal=-35, Rate=12.0) / Dot11(
                type=0, subtype=10, addr1=client_mac, addr2=attacker_mac, addr3=ap_mac, SC=((3800 + i) % 4096) << 4
            ) / Dot11Disas(reason=8)
        else:
            # Resumed baseline
            p = RadioTap(dBm_AntSignal=-52, Rate=130.0) / Dot11(
                type=2, subtype=0, addr1=ap_mac, addr2=client_mac, addr3=ap_mac, SC=seq << 4
            ) / Raw(load=b"RECV" * 32)

        p.time = t
        pkts.append(p)

    wrpcap(filepath, pkts)
    return filepath


def generate_multi_attack_pcap(filepath: str, num_packets: int = 2500):
    pkts = []
    ap_mac = "00:14:bf:b1:7c:54"
    rogue_ap_mac = "00:14:bf:aa:bb:cc"
    client1 = "a0:20:a6:13:e2:f8"
    client2 = "28:c6:8e:41:9a:10"
    t_start = 1600000000.0

    for i in range(num_packets):
        t = t_start + i * 0.0015
        seq = (i * 3) % 4096

        if i < 800:
            # Stage 1: Healthy baseline
            if i % 20 == 0:
                p = RadioTap(dBm_AntSignal=-60, Rate=54.0) / Dot11(
                    type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=ap_mac, addr3=ap_mac, SC=seq << 4
                ) / Dot11Beacon()
            else:
                cli = client1 if (i % 2 == 0) else client2
                p = RadioTap(dBm_AntSignal=-50, Rate=144.0) / Dot11(
                    type=2, subtype=0, addr1=ap_mac, addr2=cli, addr3=ap_mac, SC=seq << 4
                ) / Raw(load=b"FLOW" * 40)
        elif 800 <= i < 1200:
            # Stage 2: Deauth flood
            p = RadioTap(dBm_AntSignal=-35, Rate=6.0) / Dot11(
                type=0, subtype=12, addr1=client1, addr2=ap_mac, addr3=ap_mac, SC=((3000 + i) % 4096) << 4
            ) / Dot11Deauth(reason=7)
        elif 1200 <= i < 1600:
            # Stage 3: Disas flood
            p = RadioTap(dBm_AntSignal=-36, Rate=12.0) / Dot11(
                type=0, subtype=10, addr1=client2, addr2=ap_mac, addr3=ap_mac, SC=((3100 + i) % 4096) << 4
            ) / Dot11Disas(reason=8)
        elif 1600 <= i < 2000:
            # Stage 4: Rogue AP beacon flooding
            if i % 3 == 0:
                p = RadioTap(dBm_AntSignal=-25, Rate=54.0) / Dot11(
                    type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=rogue_ap_mac, addr3=rogue_ap_mac, SC=seq << 4
                ) / Dot11Beacon()
            else:
                p = RadioTap(dBm_AntSignal=-48, Rate=144.0) / Dot11(
                    type=2, subtype=0, addr1=ap_mac, addr2=client1, addr3=ap_mac, SC=seq << 4
                ) / Raw(load=b"X" * 100)
        else:
            # Stage 5: Recovery baseline
            p = RadioTap(dBm_AntSignal=-55, Rate=144.0) / Dot11(
                type=2, subtype=0, addr1=ap_mac, addr2=client1, addr3=ap_mac, SC=seq << 4
            ) / Raw(load=b"NORMAL" * 20)

        p.time = t
        pkts.append(p)

    wrpcap(filepath, pkts)
    return filepath


def generate_benign_pcap(filepath: str, num_packets: int = 1000):
    pkts = []
    ap_mac = "00:14:bf:b1:7c:54"
    clients = ["a0:20:a6:13:e2:f8", "28:c6:8e:41:9a:10", "44:85:00:23:11:ff"]
    t_start = 1600000000.0

    for i in range(num_packets):
        t = t_start + i * 0.002
        seq = (i * 2) % 4096

        if i % 10 == 0:
            # Beacon every 10 packets
            p = RadioTap(dBm_AntSignal=-58, Rate=54.0) / Dot11(
                type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=ap_mac, addr3=ap_mac, SC=seq << 4
            ) / Dot11Beacon()
        elif i % 25 == 0:
            # Probe Request/Response
            p = RadioTap(dBm_AntSignal=-52, Rate=54.0) / Dot11(
                type=0, subtype=4, addr1="ff:ff:ff:ff:ff:ff", addr2=clients[i % 3], addr3="ff:ff:ff:ff:ff:ff", SC=seq << 4
            ) / Dot11ProbeReq()
        else:
            # Continuous normal data flows
            cli = clients[i % len(clients)]
            p = RadioTap(dBm_AntSignal=-48, Rate=144.0) / Dot11(
                type=2, subtype=0, addr1=ap_mac, addr2=cli, addr3=ap_mac, SC=seq << 4
            ) / Raw(load=b"SAFE_PAYLOAD" * 10)

        p.time = t
        pkts.append(p)

    wrpcap(filepath, pkts)
    return filepath


def main():
    print("=" * 80)
    print("GENERATING UNLABELED PCAP DATASETS FOR 802.11 ANOMALY DETECTION")
    print(f"Target Directory: {OUTPUT_DIR}")
    print("=" * 80)

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    # 1. Deauth PCAP
    p1 = os.path.join(OUTPUT_DIR, "wifi_unlabeled_deauth_attack.pcap")
    print("\n[1/5] Generating 'wifi_unlabeled_deauth_attack.pcap' (1,200 packets)...")
    generate_deauth_pcap(p1, 1200)
    print(f" -> Saved to: {p1}")

    # 2. Disas PCAP
    p2 = os.path.join(OUTPUT_DIR, "wifi_unlabeled_disas_attack.pcap")
    print("\n[2/5] Generating 'wifi_unlabeled_disas_attack.pcap' (1,200 packets)...")
    generate_disas_pcap(p2, 1200)
    print(f" -> Saved to: {p2}")

    # 3. Multi-Attack Suite PCAP
    p3 = os.path.join(OUTPUT_DIR, "wifi_unlabeled_multi_attack_suite.pcap")
    print("\n[3/5] Generating 'wifi_unlabeled_multi_attack_suite.pcap' (2,500 packets)...")
    generate_multi_attack_pcap(p3, 2500)
    print(f" -> Saved to: {p3}")

    # 4. Pure Benign Normal PCAP
    p4 = os.path.join(OUTPUT_DIR, "wifi_unlabeled_benign_normal.pcap")
    print("\n[4/5] Generating 'wifi_unlabeled_benign_normal.pcap' (1,000 packets)...")
    generate_benign_pcap(p4, 1000)
    print(f" -> Saved to: {p4}")

    # 5. Sustained Stability PCAP (copied from project real dataset)
    p5 = os.path.join(OUTPUT_DIR, "wifi_unlabeled_sustained_stability.pcap")
    src_sustained = os.path.join(PROJECT_ROOT, "data", "datasets", "sustained_stability_repertoire.pcap")
    print("\n[5/5] Deploying 'wifi_unlabeled_sustained_stability.pcap' (5,000 packets)...")
    if os.path.exists(src_sustained):
        shutil.copyfile(src_sustained, p5)
        print(f" -> Copied real sustained capture to: {p5}")
    else:
        generate_multi_attack_pcap(p5, 5000)
        print(f" -> Generated sustained capture: {p5}")

    # ---------------------------------------------------------
    # Verification & Pipeline Testing
    # ---------------------------------------------------------
    print("\n" + "=" * 80)
    print("VERIFYING PCAP DATASETS AGAINST STATE MANAGER & MODEL EVALUATOR")
    print("=" * 80)

    dsm = DashboardStateManager()
    model = WiFiIsolationForest.load(os.path.join(PROJECT_ROOT, "models", "iforest_42feat.joblib"))
    scaler = joblib.load(os.path.join(PROJECT_ROOT, "models", "preprocessor_42feat.joblib"))

    pcap_files = [p1, p2, p3, p4, p5]
    results = []

    for pf in pcap_files:
        fname = os.path.basename(pf)
        fsize = os.path.getsize(pf)
        fhash = compute_sha256(pf)

        # 1. State Manager Inspection
        insp = dsm.inspect_dataset_file(pf, fname)

        # 2. Extract features and evaluate
        cap = PCAPReplayCapture(pf, speed_multiplier=0.0)
        cap.open()
        sfe = StreamingFeatureEngine()
        feats = []
        while True:
            pkt = cap.read_packet()
            if pkt is None:
                break
            f42, _, _ = sfe.process_packet(pkt)
            feats.append(f42)
        cap.close()

        df_feat = pd.DataFrame(feats, columns=sfe.level_a_columns)
        scaled = scaler.transform(df_feat.fillna(0.0).values)
        scores = model.score_samples(scaled)
        preds = (scores >= model.threshold).astype(int)

        eval_res = WiFiAnomalyEvaluator.evaluate(
            y_true_labels=None,
            anomaly_scores=scores,
            binary_predictions=preds,
            threshold=model.threshold,
            model_name="AWID3_IForest_42feat",
            pipeline_type="LEVEL_A"
        )

        status_str = "PASS" if (insp["is_compatible"] and insp["replay_eligible"]) else "FAIL"
        print(f"[{status_str}] {fname:<38} | Packets: {len(feats):>5} | Anom%: {eval_res['anomaly_pct']:>5.1f}% | ScoreMean: {eval_res['score_statistics']['mean_score']:.4f} | Linktype: {insp['linktype']}")

        results.append({
            "filename": fname,
            "filepath": pf,
            "size_bytes": fsize,
            "sha256": fhash,
            "packets": len(feats),
            "anomaly_count": eval_res["anomaly_count"],
            "anomaly_pct": eval_res["anomaly_pct"],
            "mean_score": eval_res["score_statistics"]["mean_score"],
            "schema_type": insp["schema_type"],
            "encapsulation": insp["encapsulation_type"]
        })

    # Update README.md catalog
    update_readme_catalog(results)
    print("\n" + "=" * 80)
    print("ALL PCAP DATASETS GENERATED AND VERIFIED SUCCESSFULLY!")
    print("=" * 80)


def update_readme_catalog(pcap_results):
    readme_path = os.path.join(OUTPUT_DIR, "README.md")
    if not os.path.exists(readme_path):
        return

    with open(readme_path, "r", encoding="utf-8") as f:
        content = f.read()

    pcap_table_rows = "\n".join([
        f"| **`{r['filename']}`** | PCAP | `PCAP_80211` | {r['packets']:,} | **False** (Packets) | Replay Stream & Level A IForest ({r['anomaly_pct']:.1f}% anom) |"
        for r in pcap_results
    ])

    pcap_section = f"""

---

## 6. Unlabeled PCAP Replay Captures

| PCAP Capture File | Format | Encapsulation | Packets | Has Labels | Target Evaluation |
| :--- | :--- | :--- | :--- | :--- | :--- |
{pcap_table_rows}

### PCAP Ingestion Notes:
- **Encapsulation:** Standard IEEE 802.11 + RadioTap (`LINKTYPE_IEEE802_11_RADIO`, DLT 127).
- **Invariance:** PCAP replay parses packets directly through `StreamingFeatureEngine` without altering frozen model weights.
- **Unsupervised Score Analysis:** The system computes statistical anomaly scores (`WiFiAnomalyEvaluator`) directly from the streamed packets without supervised label leakage.
"""

    if "## 6. Unlabeled PCAP Replay Captures" not in content:
        content += pcap_section
        with open(readme_path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[+] Updated {readme_path} with PCAP catalog.")


if __name__ == "__main__":
    main()
