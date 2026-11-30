"""
Data Cleaner Module for AWID3 Telemetry
Sanitizes raw packet captures, handles missing values with domain-appropriate defaults,
validates value bounds, and strictly isolates ground-truth labels.
"""

from typing import Dict, Any, Tuple, Optional
import numpy as np
import pandas as pd


class DataCleaner:
    """
    Cleans, verifies boundaries, and imputes missing IEEE 802.11 features
    without data leakage.
    """

    def __init__(self):
        self.imputation_values = {
            "signal_dbm_default": -65.0,
            "data_rate_default": 24.0,
            "duration_default": 0.0,
            "time_delta_default": 0.0001
        }

    def separate_label(self, df: pd.DataFrame) -> Tuple[pd.DataFrame, Optional[pd.Series]]:
        """
        Extracts ground-truth label series into a separate variable, completely removing
        it from the candidate feature set to guarantee ZERO data leakage.
        """
        label_col = None
        for col in df.columns:
            if col.strip().lower() in ["label", "class", "target"]:
                label_col = col
                break

        if label_col is not None:
            labels = df[label_col].copy()
            clean_df = df.drop(columns=[label_col])
        else:
            labels = None
            clean_df = df.copy()

        # Also strip any synthetic or file metadata columns
        meta_cols = [c for c in clean_df.columns if c.startswith("_") or "filename" in c.lower() or "file_path" in c.lower()]
        if meta_cols:
            clean_df = clean_df.drop(columns=meta_cols)

        return clean_df, labels

    def clean_frame_level(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Cleans and standardizes frame-level attributes.
        """
        cleaned = pd.DataFrame(index=df.index)

        # 1. Frame length: non-negative integer/float
        f_len = pd.to_numeric(df.get('frame.len', 0), errors='coerce').fillna(0)
        cleaned['frame_len'] = f_len.clip(lower=0, upper=65535).astype(np.float32)

        # 2. Time delta: non-negative float (seconds)
        if 'frame.time_delta' in df.columns:
            t_delta = pd.to_numeric(df['frame.time_delta'], errors='coerce').fillna(self.imputation_values['time_delta_default'])
        elif 'frame.time_relative' in df.columns:
            t_delta = pd.to_numeric(df['frame.time_relative'], errors='coerce').diff().fillna(self.imputation_values['time_delta_default'])
        else:
            t_delta = pd.Series(self.imputation_values['time_delta_default'], index=df.index)
        cleaned['time_delta'] = t_delta.clip(lower=0.0, upper=3600.0).astype(np.float32)

        # 3. IEEE 802.11 Frame Type and Subtype
        fc_type = pd.to_numeric(df.get('wlan.fc.type', -1), errors='coerce').fillna(-1).astype(int)
        fc_subtype = pd.to_numeric(df.get('wlan.fc.subtype', -1), errors='coerce').fillna(-1).astype(int)

        cleaned['is_mgmt'] = (fc_type == 0).astype(np.float32)
        cleaned['is_ctrl'] = (fc_type == 1).astype(np.float32)
        cleaned['is_data'] = (fc_type == 2).astype(np.float32)

        cleaned['is_deauth'] = ((fc_type == 0) & (fc_subtype == 12)).astype(np.float32)
        cleaned['is_disas'] = ((fc_type == 0) & (fc_subtype == 10)).astype(np.float32)
        cleaned['is_beacon'] = ((fc_type == 0) & (fc_subtype == 8)).astype(np.float32)
        cleaned['is_assoc_req'] = ((fc_type == 0) & (fc_subtype == 0)).astype(np.float32)
        cleaned['is_auth'] = ((fc_type == 0) & (fc_subtype == 11)).astype(np.float32)

        # 4. Retry and Protected Flags
        cleaned['is_retry'] = pd.to_numeric(df.get('wlan.fc.retry', 0), errors='coerce').fillna(0).clip(0, 1).astype(np.float32)
        cleaned['is_protected'] = pd.to_numeric(df.get('wlan.fc.protected', 0), errors='coerce').fillna(0).clip(0, 1).astype(np.float32)

        # 5. Duration (NAV field)
        dur = pd.to_numeric(df.get('wlan.duration', 0), errors='coerce').fillna(self.imputation_values['duration_default'])
        cleaned['duration'] = dur.clip(lower=0, upper=32767).astype(np.float32)

        # 6. Radio Signal & Datarate (Reliability checked in 1.C: prefer wlan_radio over unparsed radiotap)
        if 'wlan_radio.signal_dbm' in df.columns:
            sig = pd.to_numeric(df['wlan_radio.signal_dbm'], errors='coerce')
        elif 'radiotap.dbm_antsignal' in df.columns:
            # Fallback parser for radiotap
            sig = pd.to_numeric(df['radiotap.dbm_antsignal'].astype(str).str.split('-').str[1].apply(lambda x: f"-{x}" if pd.notna(x) else np.nan), errors='coerce')
        else:
            sig = pd.Series(np.nan, index=df.index)
        cleaned['signal_dbm'] = sig.fillna(self.imputation_values['signal_dbm_default']).clip(lower=-120.0, upper=0.0).astype(np.float32)

        if 'wlan_radio.data_rate' in df.columns:
            rate = pd.to_numeric(df['wlan_radio.data_rate'], errors='coerce')
        elif 'radiotap.datarate' in df.columns:
            rate = pd.to_numeric(df['radiotap.datarate'], errors='coerce')
        else:
            rate = pd.Series(np.nan, index=df.index)
        cleaned['datarate'] = rate.fillna(self.imputation_values['data_rate_default']).clip(lower=0.0, upper=1000.0).astype(np.float32)

        # 7. Reason Code
        reason = pd.to_numeric(df.get('wlan.fixed.reason_code', 0), errors='coerce').fillna(0)
        cleaned['reason_code'] = reason.clip(lower=0, upper=65535).astype(np.float32)
        cleaned['has_disconnect_reason'] = (reason > 0).astype(np.float32)
        cleaned['is_reason_code_7'] = (reason == 7).astype(np.float32)

        return cleaned
