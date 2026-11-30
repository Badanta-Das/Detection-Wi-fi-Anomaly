"""
AWID2 Column Extraction & Intermediate Normalization Module
Transforms raw headerless comma-split AWID2 lines into standardized intermediate
DataFrame representation suitable for AWID3FeatureEngineer consumption.
"""

from typing import List, Dict, Any, Tuple
import numpy as np
import pandas as pd


class AWID2RawMapper:
    """
    Extracts raw positional columns from AWID2 frames and standardizes them
    into the intermediate schema expected by the production feature engineering engine.
    """

    @staticmethod
    def parse_hex_reason_code(val: Any) -> float:
        """Parses hexadecimal (e.g. '0x0002') or integer reason codes."""
        if not val or val == "?" or val == "None":
            return 0.0
        val_s = str(val).strip()
        if val_s.startswith("0x") or val_s.startswith("0X"):
            try:
                return float(int(val_s, 16))
            except (ValueError, TypeError):
                return 0.0
        try:
            return float(val_s)
        except (ValueError, TypeError):
            return 0.0

    def map_raw_chunk(self, raw_lines: List[List[str]]) -> pd.DataFrame:
        """
        Maps a list of raw comma-split lines into the intermediate normalized DataFrame.
        Handles missing value tokens ('?') with domain-appropriate imputation defaults.
        """
        n_rows = len(raw_lines)
        if n_rows == 0:
            return pd.DataFrame()

        # Pre-allocate numpy arrays for maximum performance and minimum memory churn
        frame_len = np.zeros(n_rows, dtype=np.float32)
        time_delta = np.zeros(n_rows, dtype=np.float32)
        time_epoch = np.zeros(n_rows, dtype=np.float64)
        fc_type = np.full(n_rows, -1, dtype=np.int32)
        fc_subtype = np.full(n_rows, -1, dtype=np.int32)
        fc_retry = np.zeros(n_rows, dtype=np.int32)
        fc_protected = np.zeros(n_rows, dtype=np.int32)
        duration = np.zeros(n_rows, dtype=np.float32)
        signal_dbm = np.full(n_rows, -65.0, dtype=np.float32)
        datarate = np.full(n_rows, 24.0, dtype=np.float32)
        reason_code = np.zeros(n_rows, dtype=np.float32)
        seq_num = np.full(n_rows, np.nan, dtype=np.float32)

        transmitters_ta: List[Any] = [None] * n_rows
        transmitters_sa: List[Any] = [None] * n_rows

        for i, row in enumerate(raw_lines):
            row_len = len(row)

            # Col 3: frame.time_epoch
            if row_len > 3 and row[3] != "?":
                try:
                    time_epoch[i] = float(row[3])
                except ValueError:
                    time_epoch[i] = 0.0

            # Col 4: frame.time_delta
            if row_len > 4 and row[4] != "?":
                try:
                    time_delta[i] = float(row[4])
                except ValueError:
                    time_delta[i] = 0.0001
            else:
                time_delta[i] = 0.0001

            # Col 7: frame.len
            if row_len > 7 and row[7] != "?":
                try:
                    frame_len[i] = float(row[7])
                except ValueError:
                    frame_len[i] = 0.0

            # Col 46: radiotap.datarate
            if row_len > 46 and row[46] != "?":
                try:
                    datarate[i] = float(row[46])
                except ValueError:
                    datarate[i] = 24.0

            # Col 60: radiotap.dbm_antsignal
            if row_len > 60 and row[60] != "?":
                try:
                    signal_dbm[i] = float(row[60])
                except ValueError:
                    signal_dbm[i] = -65.0

            # Col 65: wlan.fc.type
            if row_len > 65 and row[65] != "?":
                try:
                    fc_type[i] = int(row[65])
                except ValueError:
                    fc_type[i] = -1

            # Col 66: wlan.fc.subtype
            if row_len > 66 and row[66] != "?":
                try:
                    fc_subtype[i] = int(row[66])
                except ValueError:
                    fc_subtype[i] = -1

            # Col 69: wlan.fc.retry
            if row_len > 69 and row[69] != "?":
                try:
                    fc_retry[i] = int(row[69])
                except ValueError:
                    fc_retry[i] = 0

            # Col 72: wlan.fc.protected
            if row_len > 72 and row[72] != "?":
                try:
                    fc_protected[i] = int(row[72])
                except ValueError:
                    fc_protected[i] = 0

            # Col 74: wlan.duration
            if row_len > 74 and row[74] != "?":
                try:
                    duration[i] = float(row[74])
                except ValueError:
                    duration[i] = 0.0

            # Col 77: wlan.ta (Transmitter Address)
            if row_len > 77 and row[77] != "?" and row[77] != "":
                transmitters_ta[i] = row[77]

            # Col 78: wlan.sa (Source Address)
            if row_len > 78 and row[78] != "?" and row[78] != "":
                transmitters_sa[i] = row[78]

            # Col 81: wlan.seq (Sequence Number)
            if row_len > 81 and row[81] != "?":
                try:
                    seq_num[i] = float(row[81])
                except ValueError:
                    seq_num[i] = np.nan

            # Col 109: wlan.fixed.reason_code
            if row_len > 109 and row[109] != "?":
                reason_code[i] = self.parse_hex_reason_code(row[109])

        # Build intermediate DataFrame
        mapped_df = pd.DataFrame({
            "frame.len": frame_len,
            "frame.time_delta": time_delta,
            "frame.time_epoch": time_epoch,
            "wlan.fc.type": fc_type,
            "wlan.fc.subtype": fc_subtype,
            "wlan.fc.retry": fc_retry,
            "wlan.fc.protected": fc_protected,
            "wlan.duration": duration,
            "radiotap.dbm_antsignal": signal_dbm,
            "radiotap.datarate": datarate,
            "wlan_radio.signal_dbm": signal_dbm,
            "wlan_radio.data_rate": datarate,
            "wlan.ta": transmitters_ta,
            "wlan.sa": transmitters_sa,
            "wlan.seq": seq_num,
            "wlan.fixed.reason_code": reason_code
        })

        return mapped_df
