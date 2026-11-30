"""
Wireless Sequence Number Analysis Module
Scientifically tracks IEEE 802.11 sequence numbers using signed circular
displacement modulo 4096 per transmitter stream, accounting for wraparound,
out-of-order late frames, legitimate retransmissions, and chunk-boundary continuity.
"""

from typing import Dict, Any, Tuple
import numpy as np
import pandas as pd


class WirelessSequenceAnalyzer:
    """
    Stateful analyzer for IEEE 802.11 sequence control streams.
    Tracks sequence number progression independently per transmitter MAC address.
    """

    def __init__(self, rolling_window: int = 50):
        self.rolling_window = rolling_window
        # State dictionary: transmitter_mac -> {"last_seq": float, "last_epoch": float, "last_retry": int}
        self.transmitter_states: Dict[str, Dict[str, Any]] = {}
        self.total_packets_processed = 0
        self.total_sequence_gaps = 0
        self.total_wraparounds = 0
        self.total_duplicates = 0
        self.total_anomalous_duplicates = 0
        self.total_out_of_order = 0

    def reset(self):
        """Resets all transmitter states across file/capture session boundaries."""
        self.transmitter_states.clear()
        self.total_packets_processed = 0
        self.total_sequence_gaps = 0
        self.total_wraparounds = 0
        self.total_duplicates = 0
        self.total_anomalous_duplicates = 0
        self.total_out_of_order = 0

    @staticmethod
    def calculate_signed_displacement(curr_seq: float, prev_seq: float) -> Tuple[float, bool, bool]:
        """
        Calculates signed circular sequence displacement for 12-bit IEEE 802.11 sequence numbers (0-4095).
        Formula: signed_delta = ((current - previous + 2048) % 4096) - 2048
        Returns: (signed_delta, is_wraparound, is_out_of_order)
        """
        if pd.isna(curr_seq) or pd.isna(prev_seq):
            return 0.0, False, False

        curr_int = int(curr_seq) % 4096
        prev_int = int(prev_seq) % 4096

        signed_delta = float(((curr_int - prev_int + 2048) % 4096) - 2048)

        # Wraparound: transition across 4095 -> 0 boundary (prev near 4095, curr near 0)
        is_wrap = (prev_int >= 3800 and curr_int < 300 and signed_delta > 0)

        # Out-of-order: negative signed displacement (packet arriving late relative to transmitter stream)
        is_late = (signed_delta < 0 and not (prev_int < 300 and curr_int >= 3800))

        return signed_delta, is_wrap, is_late

    def process_chunk(self, df: pd.DataFrame) -> pd.DataFrame:
        """
        Processes a dataframe chunk, computing signed sequence features
        while preserving transmitter stream states across chunk boundaries.
        """
        n_rows = len(df)
        seq_deltas = np.zeros(n_rows, dtype=np.float32)
        abs_deltas = np.zeros(n_rows, dtype=np.float32)
        is_discontinuity = np.zeros(n_rows, dtype=np.int8)
        is_duplicate = np.zeros(n_rows, dtype=np.int8)
        is_anomalous_dup = np.zeros(n_rows, dtype=np.int8)
        is_out_of_order = np.zeros(n_rows, dtype=np.int8)
        has_valid_seq = np.zeros(n_rows, dtype=np.int8)

        # Transmitter resolution: wlan.ta preferred, fallback to wlan.sa
        ta_col = df['wlan.ta'] if 'wlan.ta' in df.columns else pd.Series(index=df.index, dtype=object)
        sa_col = df['wlan.sa'] if 'wlan.sa' in df.columns else pd.Series(index=df.index, dtype=object)
        transmitters = ta_col.fillna(sa_col).astype(str).replace({'nan': None, 'None': None, '': None}).values

        seq_values = pd.to_numeric(df.get('wlan.seq', np.nan), errors='coerce').values
        retry_values = pd.to_numeric(df.get('wlan.fc.retry', 0), errors='coerce').fillna(0).astype(int).values
        time_values = pd.to_numeric(df.get('frame.time_epoch', 0.0), errors='coerce').fillna(0.0).values

        for i in range(n_rows):
            tx = transmitters[i]
            seq = seq_values[i]
            retry = retry_values[i]
            t_epoch = time_values[i]

            if tx is None or np.isnan(seq):
                continue

            has_valid_seq[i] = 1
            self.total_packets_processed += 1

            if tx in self.transmitter_states:
                prev_state = self.transmitter_states[tx]
                prev_seq = prev_state['last_seq']
                signed_delta, is_wrap, is_late = self.calculate_signed_displacement(seq, prev_seq)

                seq_deltas[i] = signed_delta
                abs_deltas[i] = abs(signed_delta)

                if is_wrap:
                    self.total_wraparounds += 1

                if is_late:
                    is_out_of_order[i] = 1
                    is_discontinuity[i] = 1
                    self.total_out_of_order += 1

                if signed_delta == 0:
                    is_duplicate[i] = 1
                    self.total_duplicates += 1
                    if retry == 0:
                        # Duplicate sequence number WITHOUT retry flag set (replay/injection signature)
                        is_anomalous_dup[i] = 1
                        is_discontinuity[i] = 1
                        self.total_anomalous_duplicates += 1
                elif signed_delta > 1:
                    # True forward sequence gap (lost, dropped, or skipped packets)
                    is_discontinuity[i] = 1
                    self.total_sequence_gaps += 1

            # Update transmitter state
            self.transmitter_states[tx] = {
                'last_seq': float(seq),
                'last_epoch': float(t_epoch),
                'last_retry': int(retry)
            }

        out_df = pd.DataFrame(index=df.index)
        out_df['has_valid_seq'] = has_valid_seq
        out_df['seq_delta'] = seq_deltas
        out_df['is_seq_discontinuity'] = is_discontinuity
        out_df['is_duplicate_seq'] = is_duplicate
        out_df['is_anomalous_dup'] = is_anomalous_dup
        out_df['is_out_of_order'] = is_out_of_order

        # Rolling window statistics (using absolute displacement so negative late arrivals do not produce 4090 spikes)
        w = self.rolling_window
        out_df['rolling_seq_gap_mean'] = pd.Series(abs_deltas, index=df.index).rolling(w, min_periods=1).mean().fillna(0).astype(np.float32)
        out_df['rolling_seq_discontinuity_rate'] = out_df['is_seq_discontinuity'].rolling(w, min_periods=1).mean().fillna(0).astype(np.float32)
        out_df['rolling_anomalous_dup_rate'] = out_df['is_anomalous_dup'].rolling(w, min_periods=1).mean().fillna(0).astype(np.float32)

        return out_df

    def get_summary_statistics(self) -> Dict[str, Any]:
        """Returns cumulative statistics on analyzed sequence streams."""
        return {
            "total_packets_with_sequence": self.total_packets_processed,
            "unique_transmitters_tracked": len(self.transmitter_states),
            "sequence_discontinuities_detected": self.total_sequence_gaps,
            "out_of_order_frames_detected": self.total_out_of_order,
            "legitimate_or_wrap_transitions": self.total_wraparounds,
            "duplicate_sequences_total": self.total_duplicates,
            "anomalous_duplicates_without_retry": self.total_anomalous_duplicates
        }
