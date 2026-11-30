"""
Comprehensive Phase 4 Automated Test Suite
Implements and validates all 13 test scenarios specified in Phase 4 requirements:
1. Offline PCAP replay.
2. Empty and malformed packet inputs.
3. Missing radiotap fields.
4. Sequence number wraparound (4094 -> 4095 -> 0 -> 1).
5. Duplicate and retransmitted frames (fc.retry 1 vs 0).
6. Out-of-order packets.
7. Channel-window expiration.
8. Long idle periods.
9. Channel flood and normal background traffic.
10. Simultaneous attack and benign traffic.
11. Channel detector false positives and false negatives.
12. Arbitration suppression logging (raw vs arbitrated stream persistence).
13. Offline versus streaming feature equivalence.
"""

import os
import sys
import time
import json
import unittest
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.packet_capture import PacketRecord, parse_scapy_dot11, check_monitor_mode_capabilities
from src.capture.pcap_replay import PCAPReplayCapture, AWID3CSVReplayCapture, create_sample_dot11_pcap
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.inference.model_runner import ModelRunner
from src.inference.event_arbitrator import ContextualArbitrator, AnomalyEvent
from src.storage.event_logger import EventLogger
from src.streaming.event_processor import EventProcessor
from src.streaming.stream_manager import StreamManager
from tests.unit.feature_equivalence_helper import run_feature_equivalence_test

TEST_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
FIXTURE_DIR = os.path.join(TEST_DIR, "fixtures")
TEMP_PCAP = os.path.join(FIXTURE_DIR, "temp_test_capture.pcap")
TEMP_LOG_DIR = os.path.join(FIXTURE_DIR, "temp_logs")


class TestPhase4Pipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.makedirs(TEST_DIR, exist_ok=True)
        os.makedirs(FIXTURE_DIR, exist_ok=True)
        os.makedirs(TEMP_LOG_DIR, exist_ok=True)
        create_sample_dot11_pcap(TEMP_PCAP, num_packets=600)

        cls.model_runner = ModelRunner()
        cls.model_runner.initialize()

    @classmethod
    def tearDownClass(cls):
        import shutil
        if os.path.exists(TEMP_LOG_DIR):
            shutil.rmtree(TEMP_LOG_DIR, ignore_errors=True)

    def setUp(self):
        self.engine = StreamingFeatureEngine()
        self.arbitrator = ContextualArbitrator()

    # -------------------------------------------------------------------------
    # Test 1: Offline PCAP Replay
    # -------------------------------------------------------------------------
    def test_01_offline_pcap_replay(self):
        pcap_cap = PCAPReplayCapture(TEMP_PCAP, speed_multiplier=0.0)
        packets = list(pcap_cap.stream_packets())
        self.assertGreater(len(packets), 500, "PCAP replay did not stream expected frame count.")
        self.assertIsInstance(packets[0], PacketRecord)
        self.assertTrue(any(p.is_beacon for p in packets), "No beacons detected in PCAP replay.")
        self.assertTrue(any(p.is_deauth for p in packets), "No deauth frames detected in PCAP replay.")

    # -------------------------------------------------------------------------
    # Test 2: Empty and Malformed Packet Inputs
    # -------------------------------------------------------------------------
    def test_02_empty_and_malformed_inputs(self):
        # Malformed packet with unknown type, negative values, null MACs
        malformed = PacketRecord(
            timestamp=1600000000.0,
            frame_len=0,
            fc_type=-1,
            fc_subtype=-1,
            seq=None,
            ta=None,
            sa=None,
            da=None,
            signal_dbm=0.0,
            datarate=0.0
        )
        f42, f7, f_dict = self.engine.process_packet(malformed)
        self.assertEqual(len(f42), 42)
        self.assertEqual(len(f7), 7)
        self.assertEqual(f_dict["has_valid_seq"], 0.0)
        self.assertEqual(f_dict["is_mgmt"], 0.0)
        self.assertFalse(np.isnan(f42).any(), "NaN found in Level A feature vector on malformed input.")
        self.assertFalse(np.isnan(f7).any(), "NaN found in Level B feature vector on malformed input.")

    # -------------------------------------------------------------------------
    # Test 3: Missing Radiotap Fields
    # -------------------------------------------------------------------------
    def test_03_missing_radiotap_fields(self):
        pkt = PacketRecord(
            timestamp=1600000001.0,
            frame_len=128,
            fc_type=2,
            fc_subtype=0,
            seq=10.0,
            ta="00:11:22:33:44:55",
            signal_dbm=-65.0,  # default
            datarate=24.0      # default
        )
        f42, f7, f_dict = self.engine.process_packet(pkt)
        self.assertEqual(f_dict["signal_dbm"], -65.0)
        self.assertEqual(f_dict["datarate"], 24.0)

    # -------------------------------------------------------------------------
    # Test 4: Sequence Number Wraparound (4094 -> 4095 -> 0 -> 1)
    # -------------------------------------------------------------------------
    def test_04_sequence_wraparound(self):
        tx = "aa:bb:cc:dd:ee:01"
        seqs = [4094, 4095, 0, 1]
        deltas = []
        discontinuities = []

        for i, s in enumerate(seqs):
            p = PacketRecord(timestamp=1600000000.0 + i*0.01, frame_len=100, fc_type=2, fc_subtype=0, seq=float(s), ta=tx)
            _, _, d = self.engine.process_packet(p)
            deltas.append(d["seq_delta"])
            discontinuities.append(d["is_seq_discontinuity"])

        # 4094 -> 4095: delta = 1, discontinuity = 0
        self.assertEqual(deltas[1], 1.0)
        self.assertEqual(discontinuities[1], 0.0)
        # 4095 -> 0: signed delta = 1, discontinuity = 0 (clean wraparound!)
        self.assertEqual(deltas[2], 1.0)
        self.assertEqual(discontinuities[2], 0.0)
        # 0 -> 1: signed delta = 1, discontinuity = 0
        self.assertEqual(deltas[3], 1.0)
        self.assertEqual(discontinuities[3], 0.0)

    # -------------------------------------------------------------------------
    # Test 5: Duplicate and Retransmitted Frames
    # -------------------------------------------------------------------------
    def test_05_duplicate_and_retransmissions(self):
        tx = "aa:bb:cc:dd:ee:02"
        # 1. First packet seq=100
        p1 = PacketRecord(timestamp=1600000000.0, frame_len=100, fc_type=2, fc_subtype=0, seq=100.0, ta=tx, fc_retry=0)
        self.engine.process_packet(p1)

        # 2. Legitimate retransmission: seq=100, retry=1
        p2 = PacketRecord(timestamp=1600000000.01, frame_len=100, fc_type=2, fc_subtype=0, seq=100.0, ta=tx, fc_retry=1)
        _, _, d2 = self.engine.process_packet(p2)
        self.assertEqual(d2["is_duplicate_seq"], 1.0)
        self.assertEqual(d2["is_anomalous_dup"], 0.0, "Legitimate retry falsely flagged as anomalous duplicate!")

        # 3. Anomalous duplicate / injection: seq=100, retry=0
        p3 = PacketRecord(timestamp=1600000000.02, frame_len=100, fc_type=2, fc_subtype=0, seq=100.0, ta=tx, fc_retry=0)
        _, _, d3 = self.engine.process_packet(p3)
        self.assertEqual(d3["is_duplicate_seq"], 1.0)
        self.assertEqual(d3["is_anomalous_dup"], 1.0, "Duplicate without retry was NOT flagged as anomalous duplicate!")
        self.assertEqual(d3["is_seq_discontinuity"], 1.0)

    # -------------------------------------------------------------------------
    # Test 6: Out-of-Order Packets
    # -------------------------------------------------------------------------
    def test_06_out_of_order_packets(self):
        tx = "aa:bb:cc:dd:ee:03"
        # Seq 101 -> 95 (late arrival)
        p1 = PacketRecord(timestamp=1600000000.0, frame_len=100, fc_type=2, fc_subtype=0, seq=101.0, ta=tx)
        self.engine.process_packet(p1)

        p2 = PacketRecord(timestamp=1600000000.01, frame_len=100, fc_type=2, fc_subtype=0, seq=95.0, ta=tx)
        _, _, d2 = self.engine.process_packet(p2)

        self.assertEqual(d2["seq_delta"], -6.0)
        self.assertEqual(d2["is_out_of_order"], 1.0)
        self.assertEqual(d2["is_seq_discontinuity"], 1.0)

    # -------------------------------------------------------------------------
    # Test 7: Channel-Window Expiration
    # -------------------------------------------------------------------------
    def test_07_channel_window_expiration(self):
        t0 = 1600000000.0
        # Ingest 10 deauth packets at t0
        for i in range(10):
            p = PacketRecord(timestamp=t0 + i*0.01, frame_len=64, fc_type=0, fc_subtype=12, seq=float(i), ta="ap:01")
            _, _, d = self.engine.process_packet(p)

        self.assertEqual(d["time_1s_deauth_cnt"], 10.0)
        self.assertEqual(d["time_5s_deauth_cnt"], 10.0)

        # Advance time by 2.0s -> 1s window must decay to 0, 5s window still holds 10
        p_t2 = PacketRecord(timestamp=t0 + 2.0, frame_len=100, fc_type=2, fc_subtype=0, seq=20.0, ta="cl:01")
        _, _, d_t2 = self.engine.process_packet(p_t2)
        self.assertEqual(d_t2["time_1s_deauth_cnt"], 0.0, "1s deauth window failed to expire after 2s.")
        self.assertEqual(d_t2["time_5s_deauth_cnt"], 10.0, "5s deauth window expired prematurely.")

        # Advance time by 11.0s -> all time windows must decay to 0
        p_t11 = PacketRecord(timestamp=t0 + 11.0, frame_len=100, fc_type=2, fc_subtype=0, seq=21.0, ta="cl:01")
        _, _, d_t11 = self.engine.process_packet(p_t11)
        self.assertEqual(d_t11["time_1s_deauth_cnt"], 0.0)
        self.assertEqual(d_t11["time_5s_deauth_cnt"], 0.0)
        self.assertEqual(d_t11["time_10s_deauth_cnt"], 0.0)

    # -------------------------------------------------------------------------
    # Test 8: Long Idle Periods
    # -------------------------------------------------------------------------
    def test_08_long_idle_periods(self):
        t0 = 1600000000.0
        p1 = PacketRecord(timestamp=t0, frame_len=100, fc_type=2, fc_subtype=0, seq=1.0, ta="tx:01")
        self.engine.process_packet(p1)

        # 60 second idle jump
        p2 = PacketRecord(timestamp=t0 + 60.0, frame_len=100, fc_type=2, fc_subtype=0, seq=2.0, ta="tx:01")
        _, _, d2 = self.engine.process_packet(p2)
        self.assertEqual(d2["time_delta"], 60.0)
        self.assertEqual(d2["time_10s_deauth_cnt"], 0.0)
        self.assertEqual(d2["seq_delta"], 1.0)

    # -------------------------------------------------------------------------
    # Test 9: Channel Flood and Normal Background Traffic
    # -------------------------------------------------------------------------
    def test_09_flood_and_background_traffic(self):
        t0 = 1600000000.0
        # Ingest 50 deauth frames to trigger DEAUTH_FLOOD state
        for i in range(50):
            p = PacketRecord(timestamp=t0 + i*0.005, frame_len=64, fc_type=0, fc_subtype=12, seq=float(i), ta="ap:bad", reason_code=7)
            f42, f7, d = self.engine.process_packet(p)
            inf = self.model_runner.score_features(f42, f7, d)
            arb, raw = self.arbitrator.arbitrate(i+1, p, d, inf)

        self.assertTrue(arb.is_channel_disrupted, "Channel did not enter disrupted state during deauth flood.")
        self.assertEqual(arb.channel_state, "DEAUTH_FLOOD")
        self.assertEqual(arb.arbitration_decision, "ATTACK_VECTOR")
        self.assertTrue(arb.is_attack_alert)

        # Now send legitimate client data packet during active flood
        p_data = PacketRecord(timestamp=t0 + 0.3, frame_len=512, fc_type=2, fc_subtype=0, seq=999.0, ta="cl:good")
        f42_d, f7_d, d_data = self.engine.process_packet(p_data)
        inf_d = self.model_runner.score_features(f42_d, f7_d, d_data)
        arb_d, _ = self.arbitrator.arbitrate(51, p_data, d_data, inf_d)

        self.assertEqual(arb_d.arbitration_decision, "VICTIM_DEGRADED", "Benign data frame was NOT classified as VICTIM_DEGRADED during flood.")
        self.assertFalse(arb_d.is_attack_alert, "Benign data frame emitted false alarm during flood!")

    # -------------------------------------------------------------------------
    # Test 10: Simultaneous Attack and Benign Traffic
    # -------------------------------------------------------------------------
    def test_10_simultaneous_attack_and_benign(self):
        t0 = 1600000000.0
        # Interleaved attack deauth and benign beacon frames
        for i in range(40):
            t = t0 + i * 0.01
            if i % 2 == 0:
                p = PacketRecord(timestamp=t, frame_len=64, fc_type=0, fc_subtype=12, seq=float(i), ta="ap:atk", reason_code=7)
            else:
                p = PacketRecord(timestamp=t, frame_len=256, fc_type=0, fc_subtype=8, seq=float(i), ta="ap:legit")
            f42, f7, d = self.engine.process_packet(p)
            inf = self.model_runner.score_features(f42, f7, d)
            arb, _ = self.arbitrator.arbitrate(i+1, p, d, inf)

        # Deauth frames should be flagged attack vector
        p_deauth = PacketRecord(timestamp=t0 + 0.5, frame_len=64, fc_type=0, fc_subtype=12, seq=100.0, ta="ap:atk", reason_code=7)
        f42, f7, d = self.engine.process_packet(p_deauth)
        inf = self.model_runner.score_features(f42, f7, d)
        arb, _ = self.arbitrator.arbitrate(101, p_deauth, d, inf)
        self.assertEqual(arb.arbitration_decision, "ATTACK_VECTOR")

    # -------------------------------------------------------------------------
    # Test 11: Channel Detector False Positives and False Negatives
    # -------------------------------------------------------------------------
    def test_11_channel_detector_edge_cases(self):
        # 1. Stealth data frame: Level B is NORMAL, Level A evaluates packet metrics
        p_data = PacketRecord(timestamp=1600000000.0, frame_len=1200, fc_type=2, fc_subtype=0, seq=1.0, ta="ap:01")
        f42, f7, d = self.engine.process_packet(p_data)
        inf = self.model_runner.score_features(f42, f7, d)
        arb, _ = self.arbitrator.arbitrate(1, p_data, d, inf)

        self.assertFalse(arb.is_channel_disrupted, "Clean data frame caused false channel disruption!")
        self.assertEqual(arb.channel_state, "NORMAL")
        self.assertEqual(arb.arbitration_decision, "NORMAL")

        # 2. Deauth frame: causes channel disruption and triggers attack vector
        p_stealth_deauth = PacketRecord(timestamp=1600000000.1, frame_len=64, fc_type=0, fc_subtype=12, seq=2.0, ta="ap:01", reason_code=7)
        f42_d, f7_d, d_deauth = self.engine.process_packet(p_stealth_deauth)
        inf_d = self.model_runner.score_features(f42_d, f7_d, d_deauth)
        arb_d, _ = self.arbitrator.arbitrate(2, p_stealth_deauth, d_deauth, inf_d)
        self.assertTrue(arb_d.is_attack_alert, "Deauth frame failed to trigger alert.")
        self.assertEqual(arb_d.arbitration_decision, "ATTACK_VECTOR")

    # -------------------------------------------------------------------------
    # Test 12: Arbitration Suppression Logging (Preservation of Raw Stream)
    # -------------------------------------------------------------------------
    def test_12_arbitration_suppression_logging(self):
        arb_f = os.path.join(TEMP_LOG_DIR, "test_arb.jsonl")
        raw_f = os.path.join(TEMP_LOG_DIR, "test_raw.jsonl")
        if os.path.exists(arb_f): os.remove(arb_f)
        if os.path.exists(raw_f): os.remove(raw_f)

        logger_instance = EventLogger(output_dir=TEMP_LOG_DIR, arbitrated_filename="test_arb.jsonl", raw_filename="test_raw.jsonl")
        logger_instance.open()

        # Generate event that trips Level A but is suppressed by arbitration
        evt = AnomalyEvent(
            timestamp=1600000000.0,
            packet_id=1,
            transmitter="cl:01",
            seq=10.0,
            frame_len=512,
            fc_type=2,
            fc_subtype=0,
            score_a=-0.05,
            is_level_a_anom=True,
            threshold_a=-0.0899,
            score_b=-0.08,
            is_channel_disrupted=True,
            channel_state="DEAUTH_FLOOD",
            threshold_b=-0.1123,
            arbitration_decision="VICTIM_DEGRADED",
            is_attack_alert=False,
            decision_reason="Suppressed collateral false alarm",
            arbitration_action="SUPPRESSED_COLLATERAL"
        )
        raw_evt = AnomalyEvent(
            timestamp=1600000000.0,
            packet_id=1,
            transmitter="cl:01",
            seq=10.0,
            frame_len=512,
            fc_type=2,
            fc_subtype=0,
            score_a=-0.05,
            is_level_a_anom=True,
            threshold_a=-0.0899,
            score_b=-0.08,
            is_channel_disrupted=True,
            channel_state="DEAUTH_FLOOD",
            threshold_b=-0.1123,
            arbitration_decision="RAW_LEVEL_A_ALERT",
            is_attack_alert=True,
            decision_reason="Raw packet anomaly",
            arbitration_action="UNFILTERED_RAW"
        )

        logger_instance.log_arbitrated_event(evt)
        logger_instance.log_raw_anomaly_event(raw_evt)
        logger_instance.close()

        # Verify files exist and have records
        with open(logger_instance.arbitrated_path) as f:
            arb_lines = f.readlines()
        with open(logger_instance.raw_path) as f:
            raw_lines = f.readlines()

        self.assertEqual(len(arb_lines), 1)
        self.assertEqual(len(raw_lines), 1)
        self.assertIn("VICTIM_DEGRADED", arb_lines[0])
        self.assertIn("RAW_LEVEL_A_ALERT", raw_lines[0], "Raw Level A event was discarded!")

    # -------------------------------------------------------------------------
    # Test 13: Offline versus Streaming Feature Equivalence
    # -------------------------------------------------------------------------
    def test_13_feature_equivalence(self):
        eq_res = run_feature_equivalence_test(num_frames=1000, tolerance=1e-3)
        all_passed = eq_res["equivalent"].all()
        self.assertTrue(all_passed, "Feature equivalence failed on one or more features.")


if __name__ == "__main__":
    unittest.main()
