"""
Real-Time Incremental Wi-Fi Streaming Feature Engine
Computes exact 42-feature Level A and 7-feature Level B feature vectors per packet
incrementally with O(1) time complexity, matching the offline Phase 2 implementation.
"""

from collections import deque
from typing import Dict, Any, List, Optional, Tuple
import numpy as np
import pandas as pd

from src.capture.packet_capture import PacketRecord

LEVEL_A_42_COLUMNS: List[str] = [
    # Tier 1: Frame & PHY Layer (18)
    'frame_len', 'time_delta', 'is_mgmt', 'is_ctrl', 'is_data', 'is_deauth',
    'is_disas', 'is_beacon', 'is_assoc_req', 'is_auth', 'is_retry',
    'is_protected', 'duration', 'signal_dbm', 'datarate', 'reason_code',
    'has_disconnect_reason', 'is_reason_code_7',
    # Tier 2: Sequence Number & Continuity (9)
    'has_valid_seq', 'seq_delta', 'is_seq_discontinuity', 'is_duplicate_seq',
    'is_anomalous_dup', 'is_out_of_order', 'rolling_seq_gap_mean',
    'rolling_seq_discontinuity_rate', 'rolling_anomalous_dup_rate',
    # Tier 3: Packet-Count Behavioral Windows (15)
    'win_s_mgmt_ratio', 'win_s_deauth_rate', 'win_s_disas_rate', 'win_s_retry_ratio',
    'win_m_mgmt_ratio', 'win_m_deauth_count', 'win_m_disas_count', 'win_m_beacon_rate',
    'win_m_len_mean', 'win_m_len_std', 'win_m_delta_mean', 'win_m_delta_std',
    'win_l_mgmt_ratio', 'win_l_retry_ratio', 'win_m_pkt_rate'
]

LEVEL_B_7_COLUMNS: List[str] = [
    'time_1s_mgmt_cnt', 'time_1s_deauth_cnt', 'time_1s_disas_cnt',
    'time_5s_mgmt_cnt', 'time_5s_deauth_cnt', 'time_5s_mgmt_ratio',
    'time_10s_deauth_cnt'
]


class StreamingFeatureEngine:
    """
    Incremental Streaming Feature Engineering Engine for Wi-Fi 802.11 packets.
    Maintains ring buffers and sequence states to produce identical features to offline batching.
    """

    def __init__(
        self,
        seq_window: int = 50,
        short_win: int = 30,
        med_win: int = 100,
        long_win: int = 300,
        max_time_sec: float = 10.0
    ):
        self.seq_window = seq_window
        self.short_win = short_win
        self.med_win = med_win
        self.long_win = long_win
        self.max_time_sec = max_time_sec

        self.level_a_columns = LEVEL_A_42_COLUMNS
        self.level_b_columns = LEVEL_B_7_COLUMNS

        # Timing tracking
        self._last_timestamp: Optional[float] = None

        # Sequence state per transmitter MAC: mac -> {"last_seq": float, "last_epoch": float, "last_retry": int}
        self._transmitter_states: Dict[str, Dict[str, Any]] = {}

        # Rolling sequence metrics buffers (size 50)
        self._seq_abs_deltas = deque(maxlen=self.seq_window)
        self._seq_discontinuities = deque(maxlen=self.seq_window)
        self._seq_anom_dups = deque(maxlen=self.seq_window)

        # Count-based window buffers
        # Short window (W=30)
        self._w_s_mgmt = deque(maxlen=self.short_win)
        self._w_s_deauth = deque(maxlen=self.short_win)
        self._w_s_disas = deque(maxlen=self.short_win)
        self._w_s_retry = deque(maxlen=self.short_win)

        # Medium window (W=100)
        self._w_m_mgmt = deque(maxlen=self.med_win)
        self._w_m_deauth = deque(maxlen=self.med_win)
        self._w_m_disas = deque(maxlen=self.med_win)
        self._w_m_beacon = deque(maxlen=self.med_win)
        self._w_m_len = deque(maxlen=self.med_win)
        self._w_m_delta = deque(maxlen=self.med_win)
        self._w_m_rate = deque(maxlen=self.med_win)

        # Long window (W=300)
        self._w_l_mgmt = deque(maxlen=self.long_win)
        self._w_l_retry = deque(maxlen=self.long_win)

        # O(1) Time-based sliding windows using 3 dedicated deques with running sums
        self._deque_1s = deque()
        self._sum_1s_mgmt = 0.0
        self._sum_1s_deauth = 0.0
        self._sum_1s_disas = 0.0

        self._deque_5s = deque()
        self._sum_5s_mgmt = 0.0
        self._sum_5s_deauth = 0.0
        self._sum_5s_total = 0.0

        self._deque_10s = deque()
        self._sum_10s_deauth = 0.0

        self.total_processed = 0

    def reset(self) -> None:
        """Clears all streaming buffers and transmitter states across session boundaries."""
        self._last_timestamp = None
        self._transmitter_states.clear()

        self._seq_abs_deltas.clear()
        self._seq_discontinuities.clear()
        self._seq_anom_dups.clear()

        self._w_s_mgmt.clear()
        self._w_s_deauth.clear()
        self._w_s_disas.clear()
        self._w_s_retry.clear()

        self._w_m_mgmt.clear()
        self._w_m_deauth.clear()
        self._w_m_disas.clear()
        self._w_m_beacon.clear()
        self._w_m_len.clear()
        self._w_m_delta.clear()
        self._w_m_rate.clear()

        self._w_l_mgmt.clear()
        self._w_l_retry.clear()

        self._deque_1s.clear()
        self._sum_1s_mgmt = 0.0
        self._sum_1s_deauth = 0.0
        self._sum_1s_disas = 0.0

        self._deque_5s.clear()
        self._sum_5s_mgmt = 0.0
        self._sum_5s_deauth = 0.0
        self._sum_5s_total = 0.0

        self._deque_10s.clear()
        self._sum_10s_deauth = 0.0

        self.total_processed = 0

    @staticmethod
    def calculate_signed_displacement(curr_seq: float, prev_seq: float) -> Tuple[float, bool, bool]:
        """
        Calculates signed circular sequence displacement for 12-bit IEEE 802.11 sequence numbers (0-4095).
        Formula: signed_delta = ((current - previous + 2048) % 4096) - 2048
        """
        curr_int = int(curr_seq) % 4096
        prev_int = int(prev_seq) % 4096
        signed_delta = float(((curr_int - prev_int + 2048) % 4096) - 2048)
        is_wrap = (prev_int >= 3800 and curr_int < 300 and signed_delta > 0)
        is_late = (signed_delta < 0 and not (prev_int < 300 and curr_int >= 3800))
        return signed_delta, is_wrap, is_late

    def process_packet(self, pkt: PacketRecord) -> Tuple[np.ndarray, np.ndarray, Dict[str, float]]:
        """
        Processes a single PacketRecord incrementally.
        Returns:
            - feat_42_arr: 1D np.ndarray of shape (42,) with Level A features in exact canonical order
            - feat_7_arr: 1D np.ndarray of shape (7,) with Level B features in exact canonical order
            - feat_dict: dictionary of all 49 feature values for logging/debugging
        """
        self.total_processed += 1
        t_curr = pkt.timestamp

        # 1. Inter-arrival time delta
        if pkt.time_delta is not None:
            time_delta = float(pkt.time_delta)
        elif self._last_timestamp is None:
            time_delta = 0.0
        else:
            time_delta = max(0.0, t_curr - self._last_timestamp)
        self._last_timestamp = t_curr

        # 2. Base frame indicators
        is_mgmt = 1.0 if pkt.fc_type == 0 else 0.0
        is_ctrl = 1.0 if pkt.fc_type == 1 else 0.0
        is_data = 1.0 if pkt.fc_type == 2 else 0.0

        is_deauth = 1.0 if (pkt.fc_type == 0 and pkt.fc_subtype == 12) else 0.0
        is_disas = 1.0 if (pkt.fc_type == 0 and pkt.fc_subtype == 10) else 0.0
        is_beacon = 1.0 if (pkt.fc_type == 0 and pkt.fc_subtype == 8) else 0.0
        is_assoc_req = 1.0 if (pkt.fc_type == 0 and pkt.fc_subtype == 0) else 0.0
        is_auth = 1.0 if (pkt.fc_type == 0 and pkt.fc_subtype == 11) else 0.0

        is_retry = float(pkt.fc_retry)
        is_protected = float(pkt.fc_protected)
        frame_len = float(pkt.frame_len)
        duration = float(pkt.duration)
        signal_dbm = float(pkt.signal_dbm)
        datarate = float(pkt.datarate)
        reason_code = float(pkt.reason_code)
        has_disconnect_reason = 1.0 if reason_code > 0 else 0.0
        is_reason_code_7 = 1.0 if reason_code == 7 else 0.0

        # Estimated instantaneous packet rate
        safe_delta = max(1e-6, time_delta)
        pkt_rate_est = min(100000.0, 1.0 / safe_delta)

        # 3. Sequence tracking per transmitter
        tx = pkt.transmitter
        seq_num = pkt.seq

        has_valid_seq = 0.0
        seq_delta = 0.0
        is_seq_discontinuity = 0.0
        is_duplicate_seq = 0.0
        is_anomalous_dup = 0.0
        is_out_of_order = 0.0
        abs_delta = 0.0

        if tx is not None and seq_num is not None:
            has_valid_seq = 1.0
            if tx in self._transmitter_states:
                prev_state = self._transmitter_states[tx]
                prev_seq = prev_state["last_seq"]
                s_delta, is_wrap, is_late = self.calculate_signed_displacement(seq_num, prev_seq)
                seq_delta = s_delta
                abs_delta = abs(s_delta)

                if is_late:
                    is_out_of_order = 1.0
                    is_seq_discontinuity = 1.0

                if s_delta == 0:
                    is_duplicate_seq = 1.0
                    if is_retry == 0.0:
                        is_anomalous_dup = 1.0
                        is_seq_discontinuity = 1.0
                elif s_delta > 1:
                    is_seq_discontinuity = 1.0

            # Update transmitter state
            self._transmitter_states[tx] = {
                "last_seq": float(seq_num),
                "last_epoch": float(t_curr),
                "last_retry": int(is_retry)
            }

        # Update sequence rolling deques
        self._seq_abs_deltas.append(abs_delta)
        self._seq_discontinuities.append(is_seq_discontinuity)
        self._seq_anom_dups.append(is_anomalous_dup)

        rolling_seq_gap_mean = float(np.mean(self._seq_abs_deltas))
        rolling_seq_discontinuity_rate = float(np.mean(self._seq_discontinuities))
        rolling_anomalous_dup_rate = float(np.mean(self._seq_anom_dups))

        # 4. Count-based rolling windows
        # Short window (W=30)
        self._w_s_mgmt.append(is_mgmt)
        self._w_s_deauth.append(is_deauth)
        self._w_s_disas.append(is_disas)
        self._w_s_retry.append(is_retry)

        win_s_mgmt_ratio = float(np.mean(self._w_s_mgmt))
        win_s_deauth_rate = float(np.mean(self._w_s_deauth))
        win_s_disas_rate = float(np.mean(self._w_s_disas))
        win_s_retry_ratio = float(np.mean(self._w_s_retry))

        # Medium window (W=100)
        self._w_m_mgmt.append(is_mgmt)
        self._w_m_deauth.append(is_deauth)
        self._w_m_disas.append(is_disas)
        self._w_m_beacon.append(is_beacon)
        self._w_m_len.append(frame_len)
        self._w_m_delta.append(time_delta)
        self._w_m_rate.append(pkt_rate_est)

        win_m_mgmt_ratio = float(np.mean(self._w_m_mgmt))
        win_m_deauth_count = float(np.sum(self._w_m_deauth))
        win_m_disas_count = float(np.sum(self._w_m_disas))
        win_m_beacon_rate = float(np.mean(self._w_m_beacon))
        win_m_len_mean = float(np.mean(self._w_m_len))
        win_m_len_std = float(np.std(self._w_m_len, ddof=1)) if len(self._w_m_len) > 1 else 0.0
        win_m_delta_mean = float(np.mean(self._w_m_delta))
        win_m_delta_std = float(np.std(self._w_m_delta, ddof=1)) if len(self._w_m_delta) > 1 else 0.0
        win_m_pkt_rate = float(np.mean(self._w_m_rate))

        # Long window (W=300)
        self._w_l_mgmt.append(is_mgmt)
        self._w_l_retry.append(is_retry)

        win_l_mgmt_ratio = float(np.mean(self._w_l_mgmt))
        win_l_retry_ratio = float(np.mean(self._w_l_retry))

        # 5. Time-based sliding windows (Level B: 1s, 5s, 10s) with O(1) running sums
        # 1s window:
        self._deque_1s.append((t_curr, is_mgmt, is_deauth, is_disas))
        self._sum_1s_mgmt += is_mgmt
        self._sum_1s_deauth += is_deauth
        self._sum_1s_disas += is_disas
        cutoff_1s = t_curr - 1.0
        while self._deque_1s and self._deque_1s[0][0] < cutoff_1s:
            old = self._deque_1s.popleft()
            self._sum_1s_mgmt -= old[1]
            self._sum_1s_deauth -= old[2]
            self._sum_1s_disas -= old[3]

        # 5s window:
        self._deque_5s.append((t_curr, is_mgmt, is_deauth))
        self._sum_5s_mgmt += is_mgmt
        self._sum_5s_deauth += is_deauth
        self._sum_5s_total += 1.0
        cutoff_5s = t_curr - 5.0
        while self._deque_5s and self._deque_5s[0][0] < cutoff_5s:
            old = self._deque_5s.popleft()
            self._sum_5s_mgmt -= old[1]
            self._sum_5s_deauth -= old[2]
            self._sum_5s_total -= 1.0

        # 10s window:
        self._deque_10s.append((t_curr, is_deauth))
        self._sum_10s_deauth += is_deauth
        cutoff_10s = t_curr - 10.0
        while self._deque_10s and self._deque_10s[0][0] < cutoff_10s:
            old = self._deque_10s.popleft()
            self._sum_10s_deauth -= old[1]

        time_1s_mgmt_cnt = float(max(0.0, self._sum_1s_mgmt))
        time_1s_deauth_cnt = float(max(0.0, self._sum_1s_deauth))
        time_1s_disas_cnt = float(max(0.0, self._sum_1s_disas))

        time_5s_mgmt_cnt = float(max(0.0, self._sum_5s_mgmt))
        time_5s_deauth_cnt = float(max(0.0, self._sum_5s_deauth))
        time_5s_mgmt_ratio = float(max(0.0, self._sum_5s_mgmt / max(1.0, self._sum_5s_total)))

        time_10s_deauth_cnt = float(max(0.0, self._sum_10s_deauth))

        # Assemble output dictionaries and arrays in exact canonical order
        feat_dict: Dict[str, float] = {
            'frame_len': frame_len,
            'time_delta': time_delta,
            'is_mgmt': is_mgmt,
            'is_ctrl': is_ctrl,
            'is_data': is_data,
            'is_deauth': is_deauth,
            'is_disas': is_disas,
            'is_beacon': is_beacon,
            'is_assoc_req': is_assoc_req,
            'is_auth': is_auth,
            'is_retry': is_retry,
            'is_protected': is_protected,
            'duration': duration,
            'signal_dbm': signal_dbm,
            'datarate': datarate,
            'reason_code': reason_code,
            'has_disconnect_reason': has_disconnect_reason,
            'is_reason_code_7': is_reason_code_7,
            'has_valid_seq': has_valid_seq,
            'seq_delta': seq_delta,
            'is_seq_discontinuity': is_seq_discontinuity,
            'is_duplicate_seq': is_duplicate_seq,
            'is_anomalous_dup': is_anomalous_dup,
            'is_out_of_order': is_out_of_order,
            'rolling_seq_gap_mean': rolling_seq_gap_mean,
            'rolling_seq_discontinuity_rate': rolling_seq_discontinuity_rate,
            'rolling_anomalous_dup_rate': rolling_anomalous_dup_rate,
            'win_s_mgmt_ratio': win_s_mgmt_ratio,
            'win_s_deauth_rate': win_s_deauth_rate,
            'win_s_disas_rate': win_s_disas_rate,
            'win_s_retry_ratio': win_s_retry_ratio,
            'win_m_mgmt_ratio': win_m_mgmt_ratio,
            'win_m_deauth_count': win_m_deauth_count,
            'win_m_disas_count': win_m_disas_count,
            'win_m_beacon_rate': win_m_beacon_rate,
            'win_m_len_mean': win_m_len_mean,
            'win_m_len_std': win_m_len_std,
            'win_m_delta_mean': win_m_delta_mean,
            'win_m_delta_std': win_m_delta_std,
            'win_l_mgmt_ratio': win_l_mgmt_ratio,
            'win_l_retry_ratio': win_l_retry_ratio,
            'win_m_pkt_rate': win_m_pkt_rate,
            # Level B
            'time_1s_mgmt_cnt': time_1s_mgmt_cnt,
            'time_1s_deauth_cnt': time_1s_deauth_cnt,
            'time_1s_disas_cnt': time_1s_disas_cnt,
            'time_5s_mgmt_cnt': time_5s_mgmt_cnt,
            'time_5s_deauth_cnt': time_5s_deauth_cnt,
            'time_5s_mgmt_ratio': time_5s_mgmt_ratio,
            'time_10s_deauth_cnt': time_10s_deauth_cnt
        }

        feat_42_arr = np.array([feat_dict[col] for col in self.level_a_columns], dtype=np.float32)
        feat_7_arr = np.array([feat_dict[col] for col in self.level_b_columns], dtype=np.float32)

        return feat_42_arr, feat_7_arr, feat_dict
