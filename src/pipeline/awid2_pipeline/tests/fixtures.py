"""
Synthetic Data Fixtures for AWID2 Pipeline Testing
Generates in-memory synthetic 155-column comma-separated lines and structured records
for deterministic verification of all 49 features, temporal logic, and validation gates.
"""

from typing import List, Dict, Any, Tuple
import numpy as np
import pandas as pd


def create_raw_awid2_line(
    frame_time_epoch: str = "1425000000.0",
    frame_time_delta: str = "0.001",
    frame_len: str = "128",
    radiotap_datarate: str = "24.0",
    radiotap_signal_dbm: str = "-65",
    wlan_fc_type: str = "0",
    wlan_fc_subtype: str = "8",
    wlan_fc_retry: str = "0",
    wlan_fc_protected: str = "0",
    wlan_duration: str = "0",
    wlan_ta: str = "00:11:22:33:44:55",
    wlan_sa: str = "00:11:22:33:44:55",
    wlan_seq: str = "1",
    wlan_reason_code: str = "?",
    label: str = "normal"
) -> List[str]:
    """
    Creates a 155-column synthetic AWID2 raw record matching original CSV column positions.
    Columns:
    - Col 3: frame.time_epoch
    - Col 4: frame.time_delta
    - Col 7: frame.len
    - Col 46: radiotap.datarate
    - Col 60: radiotap.dbm_antsignal
    - Col 65: wlan.fc.type
    - Col 66: wlan.fc.subtype
    - Col 69: wlan.fc.retry
    - Col 72: wlan.fc.protected
    - Col 74: wlan.duration
    - Col 77: wlan.ta
    - Col 78: wlan.sa
    - Col 81: wlan.seq
    - Col 109: wlan.fixed.reason_code
    - Col 154: ground-truth label
    All other positions default to missing value token '?'.
    """
    row = ["?"] * 155
    row[3] = str(frame_time_epoch)
    row[4] = str(frame_time_delta)
    row[7] = str(frame_len)
    row[46] = str(radiotap_datarate)
    row[60] = str(radiotap_signal_dbm)
    row[65] = str(wlan_fc_type)
    row[66] = str(wlan_fc_subtype)
    row[69] = str(wlan_fc_retry)
    row[72] = str(wlan_fc_protected)
    row[74] = str(wlan_duration)
    row[77] = str(wlan_ta)
    row[78] = str(wlan_sa)
    row[81] = str(wlan_seq)
    row[109] = str(wlan_reason_code)
    row[154] = str(label)
    return row


def generate_synthetic_stream(
    num_packets: int = 1000,
    tx_mac: str = "00:11:22:33:44:55",
    start_seq: int = 0,
    start_time: float = 1425000000.0,
    time_delta: float = 0.001,
    fc_type: int = 2,
    fc_subtype: int = 0,
    label: str = "normal"
) -> List[List[str]]:
    """Generates a sequential stream of synthetic packets."""
    stream = []
    current_time = start_time
    for i in range(num_packets):
        seq = (start_seq + i) % 4096
        current_time += time_delta
        line = create_raw_awid2_line(
            frame_time_epoch=f"{current_time:.6f}",
            frame_time_delta=f"{time_delta:.6f}",
            frame_len="256",
            radiotap_datarate="54.0",
            radiotap_signal_dbm="-55",
            wlan_fc_type=str(fc_type),
            wlan_fc_subtype=str(fc_subtype),
            wlan_fc_retry="0",
            wlan_fc_protected="1",
            wlan_duration="120",
            wlan_ta=tx_mac,
            wlan_sa=tx_mac,
            wlan_seq=str(seq),
            wlan_reason_code="?",
            label=label
        )
        stream.append(line)
    return stream
