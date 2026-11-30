"""
Multi-Window Traffic Statistics Module
Computes both packet-count behavioral windows (W=30, 100, 300) AND genuine
time-based sliding windows (1s, 5s, 10s) for management traffic analysis.
Maintains state across chunk boundaries using rolling tail buffers.
"""

from typing import Dict, Any, List, Optional
import numpy as np
import pandas as pd


class MultiWindowTrafficStatistics:
    """
    Computes multi-scale behavioral metrics over Wi-Fi frame sequences.
    Preserves continuous rolling windows across chunk boundaries.
    """

    def __init__(self, short_win: int = 30, med_win: int = 100, long_win: int = 300, max_time_window_sec: float = 10.0):
        self.short_win = short_win
        self.med_win = med_win
        self.long_win = long_win
        self.max_time_window_sec = max_time_window_sec
        # Tail buffer dictionary storing prior records for both packet-count and time-based continuity
        self.tail_buffer: Optional[pd.DataFrame] = None

    def reset(self):
        """Clears rolling buffers across capture file boundaries."""
        self.tail_buffer = None

    def extract_base_indicators(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Extracts foundational binary, numerical, and timestamp indicators needed for windowing.
        """
        base = pd.DataFrame(index=df.index)

        # 1. IEEE 802.11 Frame Type and Subtypes
        fc_type = pd.to_numeric(df.get('wlan.fc.type', -1), errors='coerce').fillna(-1)
        fc_subtype = pd.to_numeric(df.get('wlan.fc.subtype', -1), errors='coerce').fillna(-1)

        base['is_mgmt'] = (fc_type == 0).astype(np.float32)
        base['is_ctrl'] = (fc_type == 1).astype(np.float32)
        base['is_data'] = (fc_type == 2).astype(np.float32)

        base['is_deauth'] = ((fc_type == 0) & (fc_subtype == 12)).astype(np.float32)
        base['is_disas'] = ((fc_type == 0) & (fc_subtype == 10)).astype(np.float32)
        base['is_auth'] = ((fc_type == 0) & (fc_subtype == 11)).astype(np.float32)
        base['is_assoc_req'] = ((fc_type == 0) & (fc_subtype == 0)).astype(np.float32)
        base['is_beacon'] = ((fc_type == 0) & (fc_subtype == 8)).astype(np.float32)

        base['is_retry'] = pd.to_numeric(df.get('wlan.fc.retry', 0), errors='coerce').fillna(0).astype(np.float32)
        base['is_protected'] = pd.to_numeric(df.get('wlan.fc.protected', 0), errors='coerce').fillna(0).astype(np.float32)
        base['frame_len'] = pd.to_numeric(df.get('frame.len', 0), errors='coerce').fillna(0).astype(np.float32)

        # 2. Time delta
        if 'frame.time_delta' in df.columns:
            base['time_delta'] = pd.to_numeric(df['frame.time_delta'], errors='coerce').fillna(0.0001).clip(lower=0.0).astype(np.float32)
        elif 'frame.time_relative' in df.columns:
            base['time_delta'] = pd.to_numeric(df['frame.time_relative'], errors='coerce').diff().fillna(0.0001).clip(lower=0.0).astype(np.float32)
        else:
            base['time_delta'] = 0.0001

        # 3. Timestamp extraction for true time-based windows
        if 'frame.time_epoch' in df.columns and not df['frame.time_epoch'].isna().all():
            base['timestamp'] = pd.to_numeric(df['frame.time_epoch'], errors='coerce').fillna(0.0)
        elif 'frame.time_relative' in df.columns and not df['frame.time_relative'].isna().all():
            base['timestamp'] = pd.to_numeric(df['frame.time_relative'], errors='coerce').fillna(0.0)
        else:
            base['timestamp'] = base['time_delta'].cumsum()

        reason = pd.to_numeric(df.get('wlan.fixed.reason_code', 0), errors='coerce').fillna(0)
        base['has_disconnect_reason'] = (reason > 0).astype(np.float32)
        base['is_reason_7'] = (reason == 7).astype(np.float32)

        return base

    def process_chunk(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Computes rolling statistics over the chunk, concatenating with the tail
        buffer from the previous chunk to ensure seamless boundary continuity.
        Computes BOTH packet-count windows and genuine time-based sliding windows.
        """
        base_df = self.extract_base_indicators(df)
        n_chunk_rows = len(base_df)

        # Prepend prior tail buffer if present
        if self.tail_buffer is not None and len(self.tail_buffer) > 0:
            combined = pd.concat([self.tail_buffer, base_df], ignore_index=True)
            offset = len(self.tail_buffer)
        else:
            combined = base_df
            offset = 0

        # =====================================================================
        # 1. PACKET-COUNT ROLLING WINDOWS (Preserving all original 15 features)
        # =====================================================================
        w_s = self.short_win
        combined['win_s_mgmt_ratio'] = combined['is_mgmt'].rolling(w_s, min_periods=1).mean()
        combined['win_s_deauth_rate'] = combined['is_deauth'].rolling(w_s, min_periods=1).mean()
        combined['win_s_disas_rate'] = combined['is_disas'].rolling(w_s, min_periods=1).mean()
        combined['win_s_retry_ratio'] = combined['is_retry'].rolling(w_s, min_periods=1).mean()

        w_m = self.med_win
        combined['win_m_mgmt_ratio'] = combined['is_mgmt'].rolling(w_m, min_periods=1).mean()
        combined['win_m_deauth_count'] = combined['is_deauth'].rolling(w_m, min_periods=1).sum()
        combined['win_m_disas_count'] = combined['is_disas'].rolling(w_m, min_periods=1).sum()
        combined['win_m_beacon_rate'] = combined['is_beacon'].rolling(w_m, min_periods=1).mean()
        combined['win_m_len_mean'] = combined['frame_len'].rolling(w_m, min_periods=1).mean()
        combined['win_m_len_std'] = combined['frame_len'].rolling(w_m, min_periods=1).std().fillna(0)
        combined['win_m_delta_mean'] = combined['time_delta'].rolling(w_m, min_periods=1).mean()
        combined['win_m_delta_std'] = combined['time_delta'].rolling(w_m, min_periods=1).std().fillna(0)

        w_l = self.long_win
        combined['win_l_mgmt_ratio'] = combined['is_mgmt'].rolling(w_l, min_periods=1).mean()
        combined['win_l_retry_ratio'] = combined['is_retry'].rolling(w_l, min_periods=1).mean()

        safe_delta = combined['time_delta'].clip(lower=1e-6)
        combined['pkt_rate_est'] = (1.0 / safe_delta).clip(upper=100000.0)
        combined['win_m_pkt_rate'] = combined['pkt_rate_est'].rolling(w_m, min_periods=1).mean()

        # =====================================================================
        # 2. GENUINE TIME-BASED SLIDING WINDOWS (1.0s, 5.0s, 10.0s)
        # =====================================================================
        times = combined['timestamp'].values
        mgmt_arr = combined['is_mgmt'].values
        deauth_arr = combined['is_deauth'].values
        disas_arr = combined['is_disas'].values

        # Cumulative prefix sums for O(1) interval aggregation
        cum_mgmt = np.concatenate([[0], np.cumsum(mgmt_arr)])
        cum_deauth = np.concatenate([[0], np.cumsum(deauth_arr)])
        cum_disas = np.concatenate([[0], np.cumsum(disas_arr)])
        cum_total = np.arange(len(times) + 1)

        # Vectorized binary search for window start indices
        idx_1s = np.searchsorted(times, times - 1.0, side='left')
        idx_5s = np.searchsorted(times, times - 5.0, side='left')
        idx_10s = np.searchsorted(times, times - 10.0, side='left')

        # Compute interval counts
        combined['time_1s_mgmt_cnt'] = (cum_mgmt[1:] - cum_mgmt[idx_1s]).astype(np.float32)
        combined['time_1s_deauth_cnt'] = (cum_deauth[1:] - cum_deauth[idx_1s]).astype(np.float32)
        combined['time_1s_disas_cnt'] = (cum_disas[1:] - cum_disas[idx_1s]).astype(np.float32)

        cnt_5s_mgmt = cum_mgmt[1:] - cum_mgmt[idx_5s]
        cnt_5s_total = np.maximum(1, cum_total[1:] - cum_total[idx_5s])

        combined['time_5s_mgmt_cnt'] = cnt_5s_mgmt.astype(np.float32)
        combined['time_5s_deauth_cnt'] = (cum_deauth[1:] - cum_deauth[idx_5s]).astype(np.float32)
        combined['time_5s_mgmt_ratio'] = (cnt_5s_mgmt / cnt_5s_total).astype(np.float32)

        combined['time_10s_deauth_cnt'] = (cum_deauth[1:] - cum_deauth[idx_10s]).astype(np.float32)

        # =====================================================================
        # 3. TAIL BUFFER RETENTION (For continuous packet-count & time boundary)
        # =====================================================================
        # The tail buffer must retain both:
        # a) at least (long_win - 1) rows for count windows, AND
        # b) all rows spanning the last max_time_window_sec (10.0s) for time windows
        last_time = times[-1]
        time_mask = times >= (last_time - self.max_time_window_sec)
        time_tail_count = int(np.sum(time_mask))
        tail_rows = min(len(combined), max(self.long_win - 1, time_tail_count))

        self.tail_buffer = combined[['is_mgmt', 'is_ctrl', 'is_data', 'is_deauth', 'is_disas',
                                     'is_auth', 'is_assoc_req', 'is_beacon', 'is_retry',
                                     'is_protected', 'frame_len', 'time_delta', 'timestamp']].tail(tail_rows).copy()

        # Slice out current chunk rows
        result = combined.iloc[offset:offset + n_chunk_rows].copy()
        result.index = df.index

        feature_cols = [
            # Original 15 packet-count rolling features
            'win_s_mgmt_ratio', 'win_s_deauth_rate', 'win_s_disas_rate', 'win_s_retry_ratio',
            'win_m_mgmt_ratio', 'win_m_deauth_count', 'win_m_disas_count', 'win_m_beacon_rate',
            'win_m_len_mean', 'win_m_len_std', 'win_m_delta_mean', 'win_m_delta_std',
            'win_l_mgmt_ratio', 'win_l_retry_ratio', 'win_m_pkt_rate',
            # 7 New genuine time-based sliding window features
            'time_1s_mgmt_cnt', 'time_1s_deauth_cnt', 'time_1s_disas_cnt',
            'time_5s_mgmt_cnt', 'time_5s_deauth_cnt', 'time_5s_mgmt_ratio',
            'time_10s_deauth_cnt'
        ]
        return result[feature_cols]
