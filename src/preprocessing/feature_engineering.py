"""
AWID3 Feature Engineering Engine
Integrates frame-level parsing, transmitter-grouped sequence analysis with signed circular
displacement, packet-count behavioral windows, and genuine time-based sliding windows.
"""

from typing import Dict, List, Tuple, Optional
import numpy as np
import pandas as pd

from .data_cleaner import DataCleaner
from .sequence_analysis import WirelessSequenceAnalyzer
from .traffic_statistics import MultiWindowTrafficStatistics


class AWID3FeatureEngineer:
    """
    Unified Feature Engineering Engine for AWID3 802.11 Telemetry.
    Produces scientifically defensible, leak-free feature vectors.
    """

    def __init__(self, rolling_window: int = 50):
        self.rolling_window = rolling_window
        self.cleaner = DataCleaner()
        self.seq_analyzer = WirelessSequenceAnalyzer(rolling_window=rolling_window)
        self.traffic_stats = MultiWindowTrafficStatistics(short_win=30, med_win=100, long_win=300, max_time_window_sec=10.0)
        self.feature_names: List[str] = []

    def reset(self):
        """Resets stateful analyzers (called at file or capture boundaries)."""
        self.seq_analyzer.reset()
        self.traffic_stats.reset()

    def transform_chunk(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, Optional[pd.Series]]:
        """
        Processes a dataframe chunk:
        1. Strips and saves the ground-truth label separately (ZERO LEAKAGE).
        2. Cleans and standardizes frame-level features.
        3. Analyzes sequence streams per transmitter with signed circular displacement.
        4. Calculates both packet-count and genuine time-based behavioral traffic statistics.
        5. Merges into a coherent, leak-free feature dataframe.
        """
        # 1. Isolate ground-truth label
        df_unlabeled, labels = self.cleaner.separate_label(df)

        # 2. Extract frame-level features
        frame_feats = self.cleaner.clean_frame_level(df_unlabeled)

        # 3. Extract sequence features (using original df_unlabeled for addresses & sequence)
        seq_feats = self.seq_analyzer.process_chunk(df_unlabeled)

        # 4. Extract packet-count and time-based traffic features
        traffic_feats = self.traffic_stats.process_chunk(df_unlabeled)

        # 5. Concatenate all engineered features
        engineered_df = pd.concat([frame_feats, seq_feats, traffic_feats], axis=1)

        if not self.feature_names:
            self.feature_names = list(engineered_df.columns)

        return engineered_df, labels

    def get_feature_metadata(self) -> Dict[str, Dict[str, str]]:
        """Returns documented definitions of all 49 engineered features."""
        meta = {
            # Frame-level (18 features)
            "frame_len": {"group": "Frame", "desc": "Length of the captured frame in bytes", "unit": "bytes"},
            "time_delta": {"group": "Timing", "desc": "Inter-arrival time delta between consecutive frames", "unit": "seconds"},
            "is_mgmt": {"group": "Management", "desc": "IEEE 802.11 Management frame (type 0)", "unit": "binary"},
            "is_ctrl": {"group": "Control", "desc": "IEEE 802.11 Control frame (type 1)", "unit": "binary"},
            "is_data": {"group": "Data", "desc": "IEEE 802.11 Data frame (type 2)", "unit": "binary"},
            "is_deauth": {"group": "Management", "desc": "Frame subtype 12 (Deauthentication)", "unit": "binary"},
            "is_disas": {"group": "Management", "desc": "Frame subtype 10 (Disassociation)", "unit": "binary"},
            "is_beacon": {"group": "Management", "desc": "Frame subtype 8 (Beacon announcement)", "unit": "binary"},
            "is_assoc_req": {"group": "Management", "desc": "Frame subtype 0 (Association Request)", "unit": "binary"},
            "is_auth": {"group": "Management", "desc": "Frame subtype 11 (Authentication)", "unit": "binary"},
            "is_retry": {"group": "Protocol_Flags", "desc": "Retransmission flag (1=retry, 0=original)", "unit": "binary"},
            "is_protected": {"group": "Protocol_Flags", "desc": "Cryptographic protection flag (1=encrypted, 0=cleartext)", "unit": "binary"},
            "duration": {"group": "Timing", "desc": "NAV channel duration reservation", "unit": "microseconds"},
            "signal_dbm": {"group": "Signal", "desc": "Calibrated radio antenna signal strength", "unit": "dBm"},
            "datarate": {"group": "Signal", "desc": "Physical transmission data rate", "unit": "Mbps"},
            "reason_code": {"group": "Management", "desc": "Disconnect reason code (e.g. 7 for Class 3 STA)", "unit": "integer code"},
            "has_disconnect_reason": {"group": "Management", "desc": "Presence of disconnection reason (>0)", "unit": "binary"},
            "is_reason_code_7": {"group": "Management", "desc": "Reason Code 7 (Class 3 frame from nonassociated STA)", "unit": "binary"},

            # Sequence-level (9 features)
            "has_valid_seq": {"group": "Sequence", "desc": "Frame carries a valid 802.11 sequence number", "unit": "binary"},
            "seq_delta": {"group": "Sequence", "desc": "Signed circular sequence displacement modulo 4096 [-2048, 2047]", "unit": "sequence step"},
            "is_seq_discontinuity": {"group": "Sequence", "desc": "Unexpected sequence jump (>1, late arrival, or anomalous dup)", "unit": "binary"},
            "is_duplicate_seq": {"group": "Sequence", "desc": "Identical sequence number (seq_delta == 0)", "unit": "binary"},
            "is_anomalous_dup": {"group": "Sequence", "desc": "Duplicate sequence WITHOUT retry flag set (replay/injection)", "unit": "binary"},
            "is_out_of_order": {"group": "Sequence", "desc": "Negative signed displacement (packet arriving late relative to transmitter stream)", "unit": "binary"},
            "rolling_seq_gap_mean": {"group": "Sequence", "desc": "Rolling mean of absolute sequence displacement abs(seq_delta)", "unit": "steps"},
            "rolling_seq_discontinuity_rate": {"group": "Sequence", "desc": "Proportion of sequence discontinuities in rolling window", "unit": "ratio"},
            "rolling_anomalous_dup_rate": {"group": "Sequence", "desc": "Proportion of anomalous duplicate sequences in rolling window", "unit": "ratio"},

            # Packet-count behavioral windows (15 features)
            "win_s_mgmt_ratio": {"group": "Traffic_Count_Window", "desc": "Management frame ratio in short count window (W=30)", "unit": "ratio"},
            "win_s_deauth_rate": {"group": "Traffic_Count_Window", "desc": "Deauth frame frequency in short count window (W=30)", "unit": "ratio"},
            "win_s_disas_rate": {"group": "Traffic_Count_Window", "desc": "Disas frame frequency in short count window (W=30)", "unit": "ratio"},
            "win_s_retry_ratio": {"group": "Traffic_Count_Window", "desc": "Packet retry proportion in short count window (W=30)", "unit": "ratio"},
            "win_m_mgmt_ratio": {"group": "Traffic_Count_Window", "desc": "Management frame ratio in medium count window (W=100)", "unit": "ratio"},
            "win_m_deauth_count": {"group": "Traffic_Count_Window", "desc": "Count of deauth frames in medium count window (W=100)", "unit": "count"},
            "win_m_disas_count": {"group": "Traffic_Count_Window", "desc": "Count of disas frames in medium count window (W=100)", "unit": "count"},
            "win_m_beacon_rate": {"group": "Traffic_Count_Window", "desc": "Beacon frame proportion in medium count window (W=100)", "unit": "ratio"},
            "win_m_len_mean": {"group": "Traffic_Count_Window", "desc": "Average frame length in medium count window (W=100)", "unit": "bytes"},
            "win_m_len_std": {"group": "Traffic_Count_Window", "desc": "Standard deviation of frame length in medium count window (W=100)", "unit": "bytes"},
            "win_m_delta_mean": {"group": "Traffic_Count_Window", "desc": "Average inter-arrival time in medium count window (W=100)", "unit": "seconds"},
            "win_m_delta_std": {"group": "Traffic_Count_Window", "desc": "Standard deviation of inter-arrival time in medium count window (W=100)", "unit": "seconds"},
            "win_l_mgmt_ratio": {"group": "Traffic_Count_Window", "desc": "Management frame ratio in macro count window (W=300)", "unit": "ratio"},
            "win_l_retry_ratio": {"group": "Traffic_Count_Window", "desc": "Retry proportion in macro count window (W=300)", "unit": "ratio"},
            "win_m_pkt_rate": {"group": "Traffic_Count_Window", "desc": "Estimated rolling packet arrival rate", "unit": "packets/second"},

            # Genuine time-based sliding windows (7 features)
            "time_1s_mgmt_cnt": {"group": "Traffic_Time_Window", "desc": "Count of management frames in preceding 1.0-second time window", "unit": "frames/sec"},
            "time_1s_deauth_cnt": {"group": "Traffic_Time_Window", "desc": "Count of deauth frames in preceding 1.0-second time window", "unit": "frames/sec"},
            "time_1s_disas_cnt": {"group": "Traffic_Time_Window", "desc": "Count of disas frames in preceding 1.0-second time window", "unit": "frames/sec"},
            "time_5s_mgmt_cnt": {"group": "Traffic_Time_Window", "desc": "Count of management frames in preceding 5.0-second time window", "unit": "count"},
            "time_5s_deauth_cnt": {"group": "Traffic_Time_Window", "desc": "Count of deauth frames in preceding 5.0-second time window", "unit": "count"},
            "time_5s_mgmt_ratio": {"group": "Traffic_Time_Window", "desc": "Ratio of management frames to total frames in preceding 5.0-second time window", "unit": "ratio"},
            "time_10s_deauth_cnt": {"group": "Traffic_Time_Window", "desc": "Count of deauth frames in preceding 10.0-second time window", "unit": "count"}
        }
        return meta
