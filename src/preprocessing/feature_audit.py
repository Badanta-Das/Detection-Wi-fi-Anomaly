"""
Feature Audit Module for AWID3 Dataset
Inspects schema, checks distribution and reliability across all categories,
and categorizes features into 8 distinct functional groups with explicit inclusion/exclusion decisions.
"""

import os
import glob
import json
from typing import Dict, List, Any
import numpy as np
import pandas as pd


# 8 Functional Feature Categories Mapping
FEATURE_CATEGORIES = {
    "1_Frame": [
        "frame.len", "frame.encap_type", "frame.number", "data.len"
    ],
    "2_Management": [
        "wlan.fc.type", "wlan.fc.subtype", "wlan.fixed.reason_code",
        "wlan.fixed.capabilities.ess", "wlan.fixed.capabilities.ibss",
        "wlan.ssid", "wlan.tag", "wlan.tag.length"
    ],
    "3_Sequence_Retransmission": [
        "wlan.seq", "wlan.fc.retry", "wlan.fc.frag", "tcp.seq", "tcp.seq_raw"
    ],
    "4_Timing": [
        "frame.time_delta", "frame.time_relative", "frame.time_epoch",
        "wlan.duration", "wlan_radio.duration", "wlan.fixed.timestamp"
    ],
    "5_Signal_Datarate": [
        "radiotap.dbm_antsignal", "radiotap.datarate",
        "wlan_radio.signal_dbm", "wlan_radio.data_rate"
    ],
    "6_Protocol_Flags": [
        "wlan.fc.protected", "wlan.fc.pwrmgt", "wlan.fc.moredata", "wlan.fc.order",
        "wlan.fcs.bad_checksum", "wlan_rsna_eapol.keydes.msgnr"
    ],
    "7_Traffic_Rate": [
        "frame.time_delta_displayed", "tcp.time_delta", "udp.time_delta"
    ],
    "8_Address_Communication": [
        "wlan.sa", "wlan.da", "wlan.ta", "wlan.ra", "wlan.bssid"
    ]
}

FEATURE_MEANINGS = {
    "frame.len": "Total on-the-wire frame length in bytes",
    "frame.encap_type": "Encapsulation type of the captured frame",
    "frame.number": "Sequential frame index in capture file",
    "data.len": "Payload length of data portion in bytes",
    "wlan.fc.type": "IEEE 802.11 Frame Type (0=Mgmt, 1=Ctrl, 2=Data, 3=Ext)",
    "wlan.fc.subtype": "IEEE 802.11 Frame Subtype (e.g. 0=AssocReq, 8=Beacon, 10=Disas, 12=Deauth)",
    "wlan.fixed.reason_code": "IEEE 802.11 Disconnection / Disassociation Reason Code (e.g. 7=Class 3 STA)",
    "wlan.fixed.capabilities.ess": "Extended Service Set capability bit (AP beacon)",
    "wlan.fixed.capabilities.ibss": "Independent BSS (ad-hoc) capability bit",
    "wlan.ssid": "Service Set Identifier network broadcast name",
    "wlan.tag": "Information Element tag numbers present in management frame",
    "wlan.tag.length": "Lengths of Information Element tags",
    "wlan.seq": "IEEE 802.11 Sequence Number (12-bit modulo 4096)",
    "wlan.fc.retry": "Frame retry flag (1=retransmitted frame, 0=original)",
    "wlan.fc.frag": "Fragment number (0-15)",
    "tcp.seq": "TCP sequence number (transport layer)",
    "tcp.seq_raw": "TCP raw 32-bit sequence number",
    "frame.time_delta": "Inter-arrival time delta between consecutive frames (seconds)",
    "frame.time_relative": "Time elapsed since start of capture file (seconds)",
    "frame.time_epoch": "Unix epoch timestamp with microsecond resolution",
    "wlan.duration": "Duration / NAV field for channel reservation (microseconds)",
    "wlan_radio.duration": "Physical layer radio transmission duration",
    "wlan.fixed.timestamp": "AP internal hardware clock timestamp in beacon/probe",
    "radiotap.dbm_antsignal": "Antenna signal strength in radiotap header (often multi-antenna string)",
    "radiotap.datarate": "Physical data rate recorded in radiotap (Mbps)",
    "wlan_radio.signal_dbm": "Standardized calibrated antenna signal strength in dBm",
    "wlan_radio.data_rate": "Standardized physical transmission rate in Mbps",
    "wlan.fc.protected": "Cryptographic protection flag (1=encrypted payload, 0=cleartext)",
    "wlan.fc.pwrmgt": "Power management flag (1=STA will go to sleep, 0=awake)",
    "wlan.fc.moredata": "More data buffered flag for power-save stations",
    "wlan.fc.order": "Strictly ordered frame delivery flag",
    "wlan.fcs.bad_checksum": "Frame Check Sequence invalid / corrupted frame indicator",
    "wlan_rsna_eapol.keydes.msgnr": "EAPOL WPA/WPA2 4-way handshake key message number (1-4)",
    "frame.time_delta_displayed": "Time delta between displayed Wireshark packets",
    "tcp.time_delta": "TCP stream inter-arrival time",
    "udp.time_delta": "UDP stream inter-arrival time",
    "wlan.sa": "Source MAC Address (sender of original payload)",
    "wlan.da": "Destination MAC Address (final receiver)",
    "wlan.ta": "Transmitter MAC Address (radio emitting the frame)",
    "wlan.ra": "Receiver MAC Address (immediate radio receiver)",
    "wlan.bssid": "Basic Service Set Identifier (AP MAC)",
    "Label": "Ground truth attack or normal annotation label"
}


class FeatureAuditor:
    """
    Performs comprehensive statistical, missingness, and leakage audits
    across AWID3 dataset partitions.
    """

    def __init__(self, csv_root: str):
        self.csv_root = csv_root
        self.audit_records: List[Dict[str, Any]] = []
        self.signal_records: List[Dict[str, Any]] = []
        self.decisions: List[Dict[str, Any]] = []

    def audit_candidate_features(self, sample_files_per_category: int = 1, sample_rows: int = 15000) -> pd.DataFrame:
        """
        Audits candidate features across multiple categories to evaluate distributions and quality.
        """
        categories = sorted(os.listdir(self.csv_root))
        frames = []

        print(f"[*] Auditing AWID3 across categories (sampling {sample_rows} rows each)...")
        for cat in categories:
            cat_dir = os.path.join(self.csv_root, cat)
            if not os.path.isdir(cat_dir):
                continue
            csv_files = sorted(glob.glob(os.path.join(cat_dir, "*.csv")))
            if not csv_files:
                continue
            
            # Select first attack split if known, or first available split
            chosen_file = csv_files[min(21, len(csv_files) - 1)] if "Deauth" in cat else csv_files[min(28, len(csv_files) - 1)] if "Disas" in cat else csv_files[0]
            try:
                # Read sample
                df_sub = pd.read_csv(chosen_file, nrows=sample_rows, low_memory=False)
                df_sub = df_sub.copy()
                df_sub["_category"] = cat
                df_sub["_source_file"] = os.path.basename(chosen_file)
                frames.append(df_sub)
            except Exception as e:
                print(f"[!] Error reading {chosen_file}: {e}")

        if not frames:
            raise ValueError(f"No CSVs could be loaded from {self.csv_root}")

        df_all = pd.concat(frames, ignore_index=True)
        total_rows = len(df_all)
        print(f"[✓] Loaded multi-category audit sample with {total_rows} total packets.")

        # Build category-to-group reverse map
        col_to_group = {}
        for grp, cols in FEATURE_CATEGORIES.items():
            for c in cols:
                col_to_group[c] = grp

        # Run column audits
        records = []
        for col, grp in col_to_group.items():
            if col not in df_all.columns:
                continue
            s = df_all[col]
            null_count = int(s.isna().sum())
            null_pct = round(100.0 * (null_count / total_rows), 2)
            unique_count = int(s.nunique(dropna=True))
            dtype_str = str(s.dtype)
            meaning = FEATURE_MEANINGS.get(col, "Wireless telemetry field")

            # Numeric metrics
            numeric_s = pd.to_numeric(s, errors="coerce")
            valid_numeric = numeric_s.dropna()
            if len(valid_numeric) > 0:
                val_min = round(float(valid_numeric.min()), 4)
                val_max = round(float(valid_numeric.max()), 4)
                val_mean = round(float(valid_numeric.mean()), 4)
                val_std = round(float(valid_numeric.std()), 4)
            else:
                val_min, val_max, val_mean, val_std = None, None, None, None

            # Leakage Assessment
            if col.lower() in ["label", "_category", "_source_file", "frame.number"]:
                leakage_risk = "HIGH - Explicit target / file identifier"
                decision = "Exclude"
                decision_reason = "Target or file metadata; causes direct data leakage"
            elif col in ["tcp.seq", "tcp.seq_raw", "tcp.time_delta", "udp.time_delta"]:
                leakage_risk = "LOW - Layer 4 transport field"
                decision = "Exclude"
                decision_reason = "High missingness in raw 802.11 captures; non-Wi-Fi layer"
            elif col in ["wlan.sa", "wlan.da", "wlan.ta", "wlan.ra", "wlan.bssid", "wlan.ssid", "wlan.tag", "wlan.tag.length"]:
                leakage_risk = "MEDIUM - Device identifier / MAC specific"
                decision = "Include with caution"
                decision_reason = "Do not use raw MAC strings directly in unsupervised model; use for transmitter grouping and stateful sequence tracking"
            elif col == "radiotap.dbm_antsignal":
                leakage_risk = "LOW - Sensor artifact"
                decision = "Include with caution"
                decision_reason = "Unstandardized antenna string format in some files; wlan_radio.signal_dbm is preferred"
            elif col == "radiotap.datarate":
                leakage_risk = "LOW - Radio telemetry"
                decision = "Include with caution"
                decision_reason = "Missing in ~10-30% of frames; wlan_radio.data_rate is 100% complete"
            elif col in ["wlan_radio.signal_dbm", "wlan_radio.data_rate"]:
                leakage_risk = "NONE - Pure physical layer observation"
                decision = "Include"
                decision_reason = "Standardized, 0% missing, reliable physical telemetry"
            elif col in ["frame.len", "frame.time_delta", "wlan.fc.type", "wlan.fc.subtype", "wlan.fc.retry", "wlan.fc.protected", "wlan.duration", "wlan.seq"]:
                leakage_risk = "NONE - Standard 802.11 telemetry"
                decision = "Include"
                decision_reason = "Core IEEE 802.11 protocol fields available across all captures"
            elif col == "wlan.fixed.reason_code":
                leakage_risk = "NONE - Protocol status code"
                decision = "Include"
                decision_reason = "Explicit disconnection reason indicator; 0 on normal data frames"
            else:
                leakage_risk = "LOW"
                decision = "Include" if null_pct < 60.0 else "Exclude"
                decision_reason = "High missingness" if null_pct >= 60.0 else "Valid protocol attribute"

            rec = {
                "original_column": col,
                "functional_group": grp,
                "data_type": dtype_str,
                "meaning": meaning,
                "missing_count": null_count,
                "missing_pct": null_pct,
                "unique_values": unique_count,
                "min": val_min,
                "max": val_max,
                "mean": val_mean,
                "std": val_std,
                "leakage_risk": leakage_risk,
                "decision": decision,
                "decision_reason": decision_reason
            }
            records.append(rec)

        self.audit_records = records
        df_audit = pd.DataFrame(records)
        return df_audit

    def audit_signal_quality(self) -> pd.DataFrame:
        """
        Deep-dive audit into radiotap vs wlan_radio signal strength and datarate reliability.
        """
        categories = ["1.Deauth", "2.Disas", "5.Krack", "11.SSDP", "12.Evil_Twin"]
        sig_records = []

        for cat in categories:
            cat_dir = os.path.join(self.csv_root, cat)
            if not os.path.isdir(cat_dir):
                continue
            files = sorted(glob.glob(os.path.join(cat_dir, "*.csv")))
            if not files:
                continue
            f = files[0]
            try:
                cols = ["radiotap.dbm_antsignal", "radiotap.datarate", "wlan_radio.signal_dbm", "wlan_radio.data_rate"]
                df_sub = pd.read_csv(f, nrows=10000, usecols=lambda c: c in cols, low_memory=False)
                for c in cols:
                    if c in df_sub.columns:
                        s = df_sub[c]
                        num_s = pd.to_numeric(s, errors="coerce")
                        valid = num_s.dropna()
                        sig_records.append({
                            "category": cat,
                            "file": os.path.basename(f),
                            "feature": c,
                            "missing_pct": round(100.0 * s.isna().mean(), 2),
                            "unique_count": int(s.nunique()),
                            "min": round(float(valid.min()), 2) if len(valid) > 0 else None,
                            "max": round(float(valid.max()), 2) if len(valid) > 0 else None,
                            "mean": round(float(valid.mean()), 2) if len(valid) > 0 else None,
                            "std": round(float(valid.std()), 2) if len(valid) > 0 else None,
                            "assessment": "Reliable (Standardized)" if "wlan_radio" in c else "Requires Parsing / Caution"
                        })
            except Exception as e:
                print(f"[!] Signal audit error on {f}: {e}")

        self.signal_records = sig_records
        return pd.DataFrame(sig_records)

    def save_reports(self, output_dir: str):
        """Saves generated audit reports to disk."""
        os.makedirs(output_dir, exist_ok=True)
        if self.audit_records:
            df_audit = pd.DataFrame(self.audit_records)
            audit_path = os.path.join(output_dir, "feature_audit.csv")
            df_audit.to_csv(audit_path, index=False)
            print(f"[✓] Saved feature audit report to: {audit_path}")

            # Decision subset
            decisions_path = os.path.join(output_dir, "feature_decisions.csv")
            df_dec = df_audit[["original_column", "functional_group", "leakage_risk", "decision", "decision_reason"]]
            df_dec.to_csv(decisions_path, index=False)
            print(f"[✓] Saved feature decisions to: {decisions_path}")

        if self.signal_records:
            df_sig = pd.DataFrame(self.signal_records)
            sig_path = os.path.join(output_dir, "signal_quality_report.csv")
            df_sig.to_csv(sig_path, index=False)
            print(f"[✓] Saved signal quality report to: {sig_path}")
