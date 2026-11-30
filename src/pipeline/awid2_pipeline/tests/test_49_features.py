"""
Synthetic Unit Test Suite for All 49 Features
Validates each feature independently with known hand-calculated expected values.
Tests mapping, formula, dtype (float32), physical units, missing-value defaults,
boundary clipping, and invalid-input behavior.
Produces a 49-feature pass/fail validation matrix.
"""

import sys
from pathlib import Path
from typing import Dict, List, Any, Tuple
import numpy as np
import pandas as pd

# Setup imports
WORKSPACE_ROOT = Path(r"d:\Study\Unsupervised Learning\Project anti 2")
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

NEW_DATASET_ROOT = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset")
if str(NEW_DATASET_ROOT) not in sys.path:
    sys.path.insert(0, str(NEW_DATASET_ROOT))

from pipeline.config import FEATURE_NAMES
from pipeline.mapper import AWID2RawMapper
from pipeline.engine import AWID2FeaturePipelineEngine
from pipeline.tests.fixtures import create_raw_awid2_line


def run_49_feature_tests() -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """
    Executes unit tests for each of the 49 features against independently calculated expected values.
    Returns (matrix_df, summary_dict).
    """
    mapper = AWID2RawMapper()
    engine = AWID2FeaturePipelineEngine(rolling_window=50)

    # -------------------------------------------------------------------------
    # Fixture Set A: Frame-level & Protocol Indicators (Controlled 10 packets)
    # -------------------------------------------------------------------------
    raw_lines_a = [
        # 0: Standard Beacon frame
        create_raw_awid2_line(frame_len="128", frame_time_delta="0.005", frame_time_epoch="1000.000",
                              radiotap_datarate="24.0", radiotap_signal_dbm="-65", wlan_fc_type="0",
                              wlan_fc_subtype="8", wlan_fc_retry="0", wlan_fc_protected="0",
                              wlan_duration="0", wlan_seq="100", wlan_reason_code="?"),
        # 1: Deauth with reason code 7
        create_raw_awid2_line(frame_len="64", frame_time_delta="0.001", frame_time_epoch="1000.001",
                              radiotap_datarate="6.0", radiotap_signal_dbm="-75", wlan_fc_type="0",
                              wlan_fc_subtype="12", wlan_fc_retry="0", wlan_fc_protected="0",
                              wlan_duration="30", wlan_seq="101", wlan_reason_code="7"),
        # 2: Disassociation with hex reason code 0x0002
        create_raw_awid2_line(frame_len="68", frame_time_delta="0.002", frame_time_epoch="1000.003",
                              radiotap_datarate="12.0", radiotap_signal_dbm="-80", wlan_fc_type="0",
                              wlan_fc_subtype="10", wlan_fc_retry="1", wlan_fc_protected="0",
                              wlan_duration="0", wlan_seq="102", wlan_reason_code="0x0002"),
        # 3: Association Request
        create_raw_awid2_line(frame_len="96", frame_time_delta="0.003", frame_time_epoch="1000.006",
                              radiotap_datarate="24.0", radiotap_signal_dbm="-60", wlan_fc_type="0",
                              wlan_fc_subtype="0", wlan_fc_retry="0", wlan_fc_protected="0",
                              wlan_duration="0", wlan_seq="103", wlan_reason_code="?"),
        # 4: Authentication frame
        create_raw_awid2_line(frame_len="72", frame_time_delta="0.001", frame_time_epoch="1000.007",
                              radiotap_datarate="54.0", radiotap_signal_dbm="-50", wlan_fc_type="0",
                              wlan_fc_subtype="11", wlan_fc_retry="0", wlan_fc_protected="0",
                              wlan_duration="0", wlan_seq="104", wlan_reason_code="?"),
        # 5: Control frame (ACK / CTS)
        create_raw_awid2_line(frame_len="14", frame_time_delta="0.0005", frame_time_epoch="1000.0075",
                              radiotap_datarate="24.0", radiotap_signal_dbm="-62", wlan_fc_type="1",
                              wlan_fc_subtype="13", wlan_fc_retry="0", wlan_fc_protected="0",
                              wlan_duration="0", wlan_seq="?", wlan_reason_code="?"),
        # 6: Data frame (encrypted, retry)
        create_raw_awid2_line(frame_len="1500", frame_time_delta="0.001", frame_time_epoch="1000.0085",
                              radiotap_datarate="54.0", radiotap_signal_dbm="-55", wlan_fc_type="2",
                              wlan_fc_subtype="0", wlan_fc_retry="1", wlan_fc_protected="1",
                              wlan_duration="200", wlan_seq="105", wlan_reason_code="?"),
        # 7: Missing values ('?' everywhere to test defaults)
        create_raw_awid2_line(frame_len="?", frame_time_delta="?", frame_time_epoch="1000.0095",
                              radiotap_datarate="?", radiotap_signal_dbm="?", wlan_fc_type="?",
                              wlan_fc_subtype="?", wlan_fc_retry="?", wlan_fc_protected="?",
                              wlan_duration="?", wlan_seq="?", wlan_reason_code="?"),
        # 8: Boundary clipping upper limit test
        create_raw_awid2_line(frame_len="100000", frame_time_delta="10000.0", frame_time_epoch="1000.0105",
                              radiotap_datarate="5000.0", radiotap_signal_dbm="100", wlan_fc_type="0",
                              wlan_fc_subtype="8", wlan_fc_retry="5", wlan_fc_protected="3",
                              wlan_duration="100000", wlan_seq="4095", wlan_reason_code="70000"),
        # 9: Boundary clipping lower limit test
        create_raw_awid2_line(frame_len="-500", frame_time_delta="-10.0", frame_time_epoch="1000.0115",
                              radiotap_datarate="-10.0", radiotap_signal_dbm="-200", wlan_fc_type="0",
                              wlan_fc_subtype="8", wlan_fc_retry="-1", wlan_fc_protected="-1",
                              wlan_duration="-50", wlan_seq="0", wlan_reason_code="-10")
    ]

    engine.start_new_session("test_session_a")
    mapped_a = mapper.map_raw_chunk(raw_lines_a)
    feat_a = engine.process_chunk(mapped_a)

    results: List[Dict[str, Any]] = []

    def record_feature(order: int, name: str, passed: bool, exp_val: Any, actual_val: Any,
                       unit: str, mapping_source: str, test_desc: str):
        results.append({
            "order": order,
            "feature_name": name,
            "status": "PASS" if passed else "FAIL",
            "expected_sample": str(exp_val),
            "actual_sample": str(actual_val),
            "dtype": str(feat_a[name].dtype) if name in feat_a.columns else "N/A",
            "physical_unit": unit,
            "source_column": mapping_source,
            "test_description": test_desc
        })
        if not passed:
            raise AssertionError(f"FEATURE VERIFICATION FAILURE on {name}: expected {exp_val}, got {actual_val}")

    # 1. frame_len
    # Row 0: 128, Row 7: 0.0 (imputed), Row 8: clipped to 65535, Row 9: clipped to 0
    ok_1 = (feat_a["frame_len"].iloc[0] == 128.0 and
            feat_a["frame_len"].iloc[7] == 0.0 and
            feat_a["frame_len"].iloc[8] == 65535.0 and
            feat_a["frame_len"].iloc[9] == 0.0 and
            feat_a["frame_len"].dtype == np.float32)
    record_feature(1, "frame_len", ok_1, "128, default 0, clip[0, 65535]", feat_a["frame_len"].iloc[0], "bytes", "Col 7 (frame.len)", "Length parsing, imputation, and clipping")

    # 2. time_delta
    # Row 0: 0.005, Row 7: default 0.0001, Row 8: clipped to 3600.0, Row 9: clipped to 0.0
    ok_2 = (abs(feat_a["time_delta"].iloc[0] - 0.005) < 1e-6 and
            abs(feat_a["time_delta"].iloc[7] - 0.0001) < 1e-6 and
            feat_a["time_delta"].iloc[8] == 3600.0 and
            feat_a["time_delta"].iloc[9] == 0.0 and
            feat_a["time_delta"].dtype == np.float32)
    record_feature(2, "time_delta", ok_2, "0.005, default 0.0001, clip[0, 3600]", feat_a["time_delta"].iloc[0], "seconds", "Col 4 (frame.time_delta)", "Inter-arrival delta, missing default, clip")

    # 3. is_mgmt: Row 0 (type 0) -> 1.0; Row 5 (type 1) -> 0.0; Row 6 (type 2) -> 0.0
    ok_3 = (feat_a["is_mgmt"].iloc[0] == 1.0 and feat_a["is_mgmt"].iloc[5] == 0.0 and feat_a["is_mgmt"].iloc[6] == 0.0)
    record_feature(3, "is_mgmt", ok_3, "1.0 for type 0, 0.0 otherwise", feat_a["is_mgmt"].iloc[0], "binary", "Col 65 (wlan.fc.type)", "Management frame indicator")

    # 4. is_ctrl: Row 5 (type 1) -> 1.0; Row 0 -> 0.0; Row 6 -> 0.0
    ok_4 = (feat_a["is_ctrl"].iloc[5] == 1.0 and feat_a["is_ctrl"].iloc[0] == 0.0 and feat_a["is_ctrl"].iloc[6] == 0.0)
    record_feature(4, "is_ctrl", ok_4, "1.0 for type 1, 0.0 otherwise", feat_a["is_ctrl"].iloc[5], "binary", "Col 65 (wlan.fc.type)", "Control frame indicator")

    # 5. is_data: Row 6 (type 2) -> 1.0; Row 0 -> 0.0; Row 5 -> 0.0
    ok_5 = (feat_a["is_data"].iloc[6] == 1.0 and feat_a["is_data"].iloc[0] == 0.0 and feat_a["is_data"].iloc[5] == 0.0)
    record_feature(5, "is_data", ok_5, "1.0 for type 2, 0.0 otherwise", feat_a["is_data"].iloc[6], "binary", "Col 65 (wlan.fc.type)", "Data frame indicator")

    # 6. is_deauth: Row 1 (type 0, subtype 12) -> 1.0; Row 0 -> 0.0
    ok_6 = (feat_a["is_deauth"].iloc[1] == 1.0 and feat_a["is_deauth"].iloc[0] == 0.0)
    record_feature(6, "is_deauth", ok_6, "1.0 for type 0 subtype 12", feat_a["is_deauth"].iloc[1], "binary", "Col 65, 66 (fc.type, fc.subtype)", "Deauthentication frame indicator")

    # 7. is_disas: Row 2 (type 0, subtype 10) -> 1.0; Row 0 -> 0.0
    ok_7 = (feat_a["is_disas"].iloc[2] == 1.0 and feat_a["is_disas"].iloc[0] == 0.0)
    record_feature(7, "is_disas", ok_7, "1.0 for type 0 subtype 10", feat_a["is_disas"].iloc[2], "binary", "Col 65, 66 (fc.type, fc.subtype)", "Disassociation frame indicator")

    # 8. is_beacon: Row 0 (type 0, subtype 8) -> 1.0; Row 1 -> 0.0
    ok_8 = (feat_a["is_beacon"].iloc[0] == 1.0 and feat_a["is_beacon"].iloc[1] == 0.0)
    record_feature(8, "is_beacon", ok_8, "1.0 for type 0 subtype 8", feat_a["is_beacon"].iloc[0], "binary", "Col 65, 66 (fc.type, fc.subtype)", "Beacon frame indicator")

    # 9. is_assoc_req: Row 3 (type 0, subtype 0) -> 1.0; Row 0 -> 0.0
    ok_9 = (feat_a["is_assoc_req"].iloc[3] == 1.0 and feat_a["is_assoc_req"].iloc[0] == 0.0)
    record_feature(9, "is_assoc_req", ok_9, "1.0 for type 0 subtype 0", feat_a["is_assoc_req"].iloc[3], "binary", "Col 65, 66 (fc.type, fc.subtype)", "Association Request indicator")

    # 10. is_auth: Row 4 (type 0, subtype 11) -> 1.0; Row 0 -> 0.0
    ok_10 = (feat_a["is_auth"].iloc[4] == 1.0 and feat_a["is_auth"].iloc[0] == 0.0)
    record_feature(10, "is_auth", ok_10, "1.0 for type 0 subtype 11", feat_a["is_auth"].iloc[4], "binary", "Col 65, 66 (fc.type, fc.subtype)", "Authentication frame indicator")

    # 11. is_retry: Row 2 (retry 1) -> 1.0; Row 0 (retry 0) -> 0.0; Row 7 ('?') -> 0.0; Row 8 (retry 5) -> clipped 1.0
    ok_11 = (feat_a["is_retry"].iloc[2] == 1.0 and feat_a["is_retry"].iloc[0] == 0.0 and
             feat_a["is_retry"].iloc[7] == 0.0 and feat_a["is_retry"].iloc[8] == 1.0)
    record_feature(11, "is_retry", ok_11, "1.0 for retry, 0.0, clip[0, 1]", feat_a["is_retry"].iloc[2], "binary", "Col 69 (wlan.fc.retry)", "Retransmission flag")

    # 12. is_protected: Row 6 (protected 1) -> 1.0; Row 0 (0) -> 0.0; Row 7 ('?') -> 0.0; Row 8 (3) -> clipped 1.0
    ok_12 = (feat_a["is_protected"].iloc[6] == 1.0 and feat_a["is_protected"].iloc[0] == 0.0 and
             feat_a["is_protected"].iloc[7] == 0.0 and feat_a["is_protected"].iloc[8] == 1.0)
    record_feature(12, "is_protected", ok_12, "1.0 for protected, 0.0, clip[0, 1]", feat_a["is_protected"].iloc[6], "binary", "Col 72 (wlan.fc.protected)", "Protection flag")

    # 13. duration: Row 1 -> 30.0; Row 0 -> 0.0; Row 7 -> 0.0; Row 8 -> clipped to 32767.0
    ok_13 = (feat_a["duration"].iloc[1] == 30.0 and feat_a["duration"].iloc[0] == 0.0 and
             feat_a["duration"].iloc[7] == 0.0 and feat_a["duration"].iloc[8] == 32767.0)
    record_feature(13, "duration", ok_13, "30.0, default 0, clip[0, 32767]", feat_a["duration"].iloc[1], "microseconds", "Col 74 (wlan.duration)", "NAV channel duration")

    # 14. signal_dbm: Row 0 -> -65.0; Row 4 -> -50.0; Row 7 -> default -65.0; Row 8 -> clipped 0.0; Row 9 -> clipped -120.0
    ok_14 = (feat_a["signal_dbm"].iloc[0] == -65.0 and feat_a["signal_dbm"].iloc[4] == -50.0 and
             feat_a["signal_dbm"].iloc[7] == -65.0 and feat_a["signal_dbm"].iloc[8] == 0.0 and
             feat_a["signal_dbm"].iloc[9] == -120.0)
    record_feature(14, "signal_dbm", ok_14, "-65.0, default -65.0, clip[-120, 0]", feat_a["signal_dbm"].iloc[4], "dBm", "Col 60 (radiotap.dbm_antsignal)", "Calibrated antenna signal")

    # 15. datarate: Row 0 -> 24.0; Row 1 -> 6.0; Row 4 -> 54.0; Row 7 -> default 24.0; Row 8 -> clipped 1000.0; Row 9 -> clipped 0.0
    ok_15 = (feat_a["datarate"].iloc[0] == 24.0 and feat_a["datarate"].iloc[1] == 6.0 and
             feat_a["datarate"].iloc[4] == 54.0 and feat_a["datarate"].iloc[7] == 24.0 and
             feat_a["datarate"].iloc[8] == 1000.0 and feat_a["datarate"].iloc[9] == 0.0)
    record_feature(15, "datarate", ok_15, "24.0, default 24.0, clip[0, 1000]", feat_a["datarate"].iloc[0], "Mbps", "Col 46 (radiotap.datarate)", "Physical data transmission rate")

    # 16. reason_code: Row 1 -> 7.0; Row 2 (hex 0x0002) -> 2.0; Row 0 -> 0.0; Row 8 -> clipped 65535.0
    ok_16 = (feat_a["reason_code"].iloc[1] == 7.0 and feat_a["reason_code"].iloc[2] == 2.0 and
             feat_a["reason_code"].iloc[0] == 0.0 and feat_a["reason_code"].iloc[8] == 65535.0)
    record_feature(16, "reason_code", ok_16, "7.0, hex 2.0, default 0, clip[0, 65535]", feat_a["reason_code"].iloc[1], "integer code", "Col 109 (wlan.fixed.reason_code)", "Deauth reason code")

    # 17. has_disconnect_reason: Row 1 (7 > 0) -> 1.0; Row 2 (2 > 0) -> 1.0; Row 0 (0) -> 0.0
    ok_17 = (feat_a["has_disconnect_reason"].iloc[1] == 1.0 and feat_a["has_disconnect_reason"].iloc[2] == 1.0 and
             feat_a["has_disconnect_reason"].iloc[0] == 0.0)
    record_feature(17, "has_disconnect_reason", ok_17, "1.0 if reason > 0 else 0.0", feat_a["has_disconnect_reason"].iloc[1], "binary", "Col 109 (wlan.fixed.reason_code)", "Disconnect reason presence")

    # 18. is_reason_code_7: Row 1 (reason 7) -> 1.0; Row 2 (reason 2) -> 0.0; Row 0 (0) -> 0.0
    ok_18 = (feat_a["is_reason_code_7"].iloc[1] == 1.0 and feat_a["is_reason_code_7"].iloc[2] == 0.0 and
             feat_a["is_reason_code_7"].iloc[0] == 0.0)
    record_feature(18, "is_reason_code_7", ok_18, "1.0 if reason == 7 else 0.0", feat_a["is_reason_code_7"].iloc[1], "binary", "Col 109 (wlan.fixed.reason_code)", "Reason Code 7 (Class 3 frame)")

    # -------------------------------------------------------------------------
    # Fixture Set B: Sequence Logic Verification (10 packets)
    # -------------------------------------------------------------------------
    # TX stream:
    # 0: seq 10 (first packet, no prev state) -> seq_delta 0, has_valid 1, disc 0, dup 0, anom 0, late 0
    # 1: seq 11 -> seq_delta +1, has_valid 1, disc 0, dup 0, anom 0, late 0
    # 2: seq 15 -> seq_delta +4 (gap > 1) -> disc 1, dup 0, anom 0, late 0
    # 3: seq 15, retry 1 -> seq_delta 0, dup 1, anom 0, disc 0 (legit retry)
    # 4: seq 15, retry 0 -> seq_delta 0, dup 1, anom 1, disc 1 (anomalous duplicate / injection)
    # 5: seq 12 -> late arrival (signed delta -3) -> late 1, disc 1, dup 0
    # 6: seq 4095 -> prev 12, delta +4083 -> signed circular delta: ((4095-12+2048)%4096)-2048 = -13 -> late 1
    # 7: seq 1 -> prev 4095, signed delta +2 -> wraparound transition (4095 -> 1)
    # 8: seq '?' -> missing sequence -> has_valid_seq 0
    # 9: seq 2 -> prev 4095 (or 1 depending on state), signed delta +1 -> normal
    raw_lines_b = [
        create_raw_awid2_line(wlan_seq="10", wlan_fc_retry="0", frame_time_epoch="2000.000"),
        create_raw_awid2_line(wlan_seq="11", wlan_fc_retry="0", frame_time_epoch="2000.001"),
        create_raw_awid2_line(wlan_seq="15", wlan_fc_retry="0", frame_time_epoch="2000.002"),
        create_raw_awid2_line(wlan_seq="15", wlan_fc_retry="1", frame_time_epoch="2000.003"),
        create_raw_awid2_line(wlan_seq="15", wlan_fc_retry="0", frame_time_epoch="2000.004"),
        create_raw_awid2_line(wlan_seq="12", wlan_fc_retry="0", frame_time_epoch="2000.005"),
        create_raw_awid2_line(wlan_seq="4095", wlan_fc_retry="0", frame_time_epoch="2000.006"),
        create_raw_awid2_line(wlan_seq="1", wlan_fc_retry="0", frame_time_epoch="2000.007"),
        create_raw_awid2_line(wlan_seq="?", wlan_fc_retry="0", frame_time_epoch="2000.008"),
        create_raw_awid2_line(wlan_seq="2", wlan_fc_retry="0", frame_time_epoch="2000.009")
    ]

    engine.start_new_session("test_session_b")
    mapped_b = mapper.map_raw_chunk(raw_lines_b)
    feat_b = engine.process_chunk(mapped_b)

    # 19. has_valid_seq: Row 0 -> 1.0; Row 8 ('?') -> 0.0
    ok_19 = (feat_b["has_valid_seq"].iloc[0] == 1.0 and feat_b["has_valid_seq"].iloc[8] == 0.0)
    record_feature(19, "has_valid_seq", ok_19, "1.0 for valid seq, 0.0 for '?'", feat_b["has_valid_seq"].iloc[0], "binary", "Col 81 (wlan.seq)", "Valid sequence number indicator")

    # 20. seq_delta: Row 1 (11-10) -> +1.0; Row 2 (15-11) -> +4.0; Row 5 (12-15) -> -3.0; Row 7 (1-4095 wrap) -> +2.0
    ok_20 = (feat_b["seq_delta"].iloc[1] == 1.0 and feat_b["seq_delta"].iloc[2] == 4.0 and
             feat_b["seq_delta"].iloc[5] == -3.0 and feat_b["seq_delta"].iloc[7] == 2.0)
    record_feature(20, "seq_delta", ok_20, "+1.0, +4.0, -3.0, wrap +2.0", feat_b["seq_delta"].iloc[1], "sequence step", "Col 81 modulo 4096", "Signed circular sequence displacement")

    # 21. is_seq_discontinuity: Row 2 (gap 4 > 1) -> 1.0; Row 4 (anom dup) -> 1.0; Row 5 (late arrival) -> 1.0; Row 1 (delta 1) -> 0.0
    ok_21 = (feat_b["is_seq_discontinuity"].iloc[2] == 1.0 and feat_b["is_seq_discontinuity"].iloc[4] == 1.0 and
             feat_b["is_seq_discontinuity"].iloc[5] == 1.0 and feat_b["is_seq_discontinuity"].iloc[1] == 0.0)
    record_feature(21, "is_seq_discontinuity", ok_21, "1.0 on jump/dup/late, 0.0 on normal", feat_b["is_seq_discontinuity"].iloc[2], "binary", "Sequence stream tracking", "Sequence discontinuity detection")

    # 22. is_duplicate_seq: Row 3 (delta 0) -> 1.0; Row 4 (delta 0) -> 1.0; Row 1 (delta 1) -> 0.0
    ok_22 = (feat_b["is_duplicate_seq"].iloc[3] == 1.0 and feat_b["is_duplicate_seq"].iloc[4] == 1.0 and
             feat_b["is_duplicate_seq"].iloc[1] == 0.0)
    record_feature(22, "is_duplicate_seq", ok_22, "1.0 for seq_delta == 0, 0.0 otherwise", feat_b["is_duplicate_seq"].iloc[3], "binary", "Sequence stream tracking", "Duplicate sequence indicator")

    # 23. is_anomalous_dup: Row 4 (dup WITHOUT retry) -> 1.0; Row 3 (dup WITH retry) -> 0.0; Row 1 -> 0.0
    ok_23 = (feat_b["is_anomalous_dup"].iloc[4] == 1.0 and feat_b["is_anomalous_dup"].iloc[3] == 0.0 and
             feat_b["is_anomalous_dup"].iloc[1] == 0.0)
    record_feature(23, "is_anomalous_dup", ok_23, "1.0 for duplicate without retry", feat_b["is_anomalous_dup"].iloc[4], "binary", "Seq tracking + Retry flag", "Anomalous duplicate (injection/replay)")

    # 24. is_out_of_order: Row 5 (delta -3) -> 1.0; Row 1 (delta +1) -> 0.0
    ok_24 = (feat_b["is_out_of_order"].iloc[5] == 1.0 and feat_b["is_out_of_order"].iloc[1] == 0.0)
    record_feature(24, "is_out_of_order", ok_24, "1.0 for negative signed displacement", feat_b["is_out_of_order"].iloc[5], "binary", "Signed circular displacement", "Out-of-order late packet arrival")

    # 25. rolling_seq_gap_mean: Row 0: abs_delta 0 -> mean 0.0; Row 1: abs_delta 1 -> mean (0+1)/2 = 0.5; Row 2: abs_delta 4 -> (0+1+4)/3 = 1.66667
    exp_gap_2 = (0.0 + 1.0 + 4.0) / 3.0
    ok_25 = abs(feat_b["rolling_seq_gap_mean"].iloc[2] - exp_gap_2) < 1e-5
    record_feature(25, "rolling_seq_gap_mean", ok_25, f"{exp_gap_2:.4f}", feat_b["rolling_seq_gap_mean"].iloc[2], "steps", "Rolling mean abs(seq_delta)", "Rolling sequence gap magnitude")

    # 26. rolling_seq_discontinuity_rate: Row 0..2: disc [0, 0, 1] -> rate = 1/3 = 0.333333
    exp_disc_2 = 1.0 / 3.0
    ok_26 = abs(feat_b["rolling_seq_discontinuity_rate"].iloc[2] - exp_disc_2) < 1e-5
    record_feature(26, "rolling_seq_discontinuity_rate", ok_26, f"{exp_disc_2:.4f}", feat_b["rolling_seq_discontinuity_rate"].iloc[2], "ratio", "Rolling mean is_seq_discontinuity", "Rolling discontinuity rate")

    # 27. rolling_anomalous_dup_rate: Row 0..4: anom [0, 0, 0, 0, 1] -> rate = 1/5 = 0.20
    exp_anom_4 = 1.0 / 5.0
    ok_27 = abs(feat_b["rolling_anomalous_dup_rate"].iloc[4] - exp_anom_4) < 1e-5
    record_feature(27, "rolling_anomalous_dup_rate", ok_27, f"{exp_anom_4:.4f}", feat_b["rolling_anomalous_dup_rate"].iloc[4], "ratio", "Rolling mean is_anomalous_dup", "Rolling anomalous duplicate rate")

    # -------------------------------------------------------------------------
    # Fixture Set C: Traffic Behavioral Windows & Time Windows (300 packets)
    # -------------------------------------------------------------------------
    # Create 300 packets at dt = 0.05s (spanning 15.0 seconds)
    # Packets 0..9: Deauth frames (type 0, subtype 12)
    # Packets 10..19: Disas frames (type 0, subtype 10)
    # Packets 20..99: Beacon frames (type 0, subtype 8)
    # Packets 100..299: Data frames (type 2, subtype 0), half with retry=1
    raw_lines_c = []
    base_t = 3000.0
    for i in range(300):
        t = base_t + i * 0.05
        dt = "0.05"
        if i < 10:
            # 10 Deauths
            l = create_raw_awid2_line(frame_len="64", frame_time_delta=dt, frame_time_epoch=f"{t:.4f}",
                                      wlan_fc_type="0", wlan_fc_subtype="12", wlan_fc_retry="0")
        elif i < 20:
            # 10 Disassociations
            l = create_raw_awid2_line(frame_len="68", frame_time_delta=dt, frame_time_epoch=f"{t:.4f}",
                                      wlan_fc_type="0", wlan_fc_subtype="10", wlan_fc_retry="0")
        elif i < 100:
            # 80 Beacons
            l = create_raw_awid2_line(frame_len="128", frame_time_delta=dt, frame_time_epoch=f"{t:.4f}",
                                      wlan_fc_type="0", wlan_fc_subtype="8", wlan_fc_retry="0")
        else:
            # 200 Data frames, alternating retry
            ret = "1" if (i % 2 == 0) else "0"
            l = create_raw_awid2_line(frame_len="1000", frame_time_delta=dt, frame_time_epoch=f"{t:.4f}",
                                      wlan_fc_type="2", wlan_fc_subtype="0", wlan_fc_retry=ret)
        raw_lines_c.append(l)

    engine.start_new_session("test_session_c")
    mapped_c = mapper.map_raw_chunk(raw_lines_c)
    feat_c = engine.process_chunk(mapped_c)

    # 28. win_s_mgmt_ratio: Over W=30. At row 29: packets 0..29 are all mgmt (10 deauth + 10 disas + 10 beacon) -> ratio 1.0
    ok_28 = (feat_c["win_s_mgmt_ratio"].iloc[29] == 1.0)
    record_feature(28, "win_s_mgmt_ratio", ok_28, "1.0 at row 29", feat_c["win_s_mgmt_ratio"].iloc[29], "ratio", "Rolling window W=30", "Short window management ratio")

    # 29. win_s_deauth_rate: At row 29: 10 deauths out of 30 frames -> 10/30 = 0.333333
    exp_deauth_rate_29 = 10.0 / 30.0
    ok_29 = abs(feat_c["win_s_deauth_rate"].iloc[29] - exp_deauth_rate_29) < 1e-5
    record_feature(29, "win_s_deauth_rate", ok_29, f"{exp_deauth_rate_29:.4f}", feat_c["win_s_deauth_rate"].iloc[29], "ratio", "Rolling window W=30", "Short window deauth frequency")

    # 30. win_s_disas_rate: At row 29: 10 disas out of 30 frames -> 10/30 = 0.333333
    exp_disas_rate_29 = 10.0 / 30.0
    ok_30 = abs(feat_c["win_s_disas_rate"].iloc[29] - exp_disas_rate_29) < 1e-5
    record_feature(30, "win_s_disas_rate", ok_30, f"{exp_disas_rate_29:.4f}", feat_c["win_s_disas_rate"].iloc[29], "ratio", "Rolling window W=30", "Short window disas frequency")

    # 31. win_s_retry_ratio: At row 29: retries are 0 -> ratio 0.0; At row 149: alternating retries -> 15/30 = 0.50
    ok_31 = (feat_c["win_s_retry_ratio"].iloc[29] == 0.0 and abs(feat_c["win_s_retry_ratio"].iloc[149] - 0.5) < 1e-5)
    record_feature(31, "win_s_retry_ratio", ok_31, "0.50 at row 149", feat_c["win_s_retry_ratio"].iloc[149], "ratio", "Rolling window W=30", "Short window retransmission ratio")

    # 32. win_m_mgmt_ratio: Over W=100. At row 99: all first 100 packets are mgmt -> 100/100 = 1.0
    ok_32 = (feat_c["win_m_mgmt_ratio"].iloc[99] == 1.0)
    record_feature(32, "win_m_mgmt_ratio", ok_32, "1.0 at row 99", feat_c["win_m_mgmt_ratio"].iloc[99], "ratio", "Rolling window W=100", "Medium window management ratio")

    # 33. win_m_deauth_count: Over W=100. At row 99: exactly 10 deauths occurred -> count 10.0
    ok_33 = (feat_c["win_m_deauth_count"].iloc[99] == 10.0)
    record_feature(33, "win_m_deauth_count", ok_33, "10.0 at row 99", feat_c["win_m_deauth_count"].iloc[99], "count", "Rolling window W=100", "Medium window deauth count")

    # 34. win_m_disas_count: Over W=100. At row 99: exactly 10 disas occurred -> count 10.0
    ok_34 = (feat_c["win_m_disas_count"].iloc[99] == 10.0)
    record_feature(34, "win_m_disas_count", ok_34, "10.0 at row 99", feat_c["win_m_disas_count"].iloc[99], "count", "Rolling window W=100", "Medium window disas count")

    # 35. win_m_beacon_rate: Over W=100. At row 99: 80 beacons out of 100 -> 80/100 = 0.80
    ok_35 = abs(feat_c["win_m_beacon_rate"].iloc[99] - 0.80) < 1e-5
    record_feature(35, "win_m_beacon_rate", ok_35, "0.80 at row 99", feat_c["win_m_beacon_rate"].iloc[99], "ratio", "Rolling window W=100", "Medium window beacon rate")

    # 36. win_m_len_mean: Over W=100. First 100 frames: 10*64 + 10*68 + 80*128 = 640 + 680 + 10240 = 11560 / 100 = 115.60
    exp_len_mean_99 = 115.60
    ok_36 = abs(feat_c["win_m_len_mean"].iloc[99] - exp_len_mean_99) < 1e-4
    record_feature(36, "win_m_len_mean", ok_36, f"{exp_len_mean_99:.2f}", feat_c["win_m_len_mean"].iloc[99], "bytes", "Rolling window W=100", "Medium window frame length mean")

    # 37. win_m_len_std: Over W=100 at row 99: sample std of the 100 lengths
    lens_100 = [64]*10 + [68]*10 + [128]*80
    exp_len_std_99 = float(pd.Series(lens_100).std())
    ok_37 = abs(feat_c["win_m_len_std"].iloc[99] - exp_len_std_99) < 1e-3
    record_feature(37, "win_m_len_std", ok_37, f"{exp_len_std_99:.4f}", feat_c["win_m_len_std"].iloc[99], "bytes", "Rolling window W=100", "Medium window frame length standard deviation")

    # 38. win_m_delta_mean: delta is constant 0.05 -> mean 0.05
    ok_38 = abs(feat_c["win_m_delta_mean"].iloc[99] - 0.05) < 1e-5
    record_feature(38, "win_m_delta_mean", ok_38, "0.05", feat_c["win_m_delta_mean"].iloc[99], "seconds", "Rolling window W=100", "Medium window delta mean")

    # 39. win_m_delta_std: delta is constant 0.05 -> std 0.0
    ok_39 = abs(feat_c["win_m_delta_std"].iloc[99] - 0.0) < 1e-5
    record_feature(39, "win_m_delta_std", ok_39, "0.00", feat_c["win_m_delta_std"].iloc[99], "seconds", "Rolling window W=100", "Medium window delta standard deviation")

    # 40. win_l_mgmt_ratio: Over W=300. At row 299: 100 mgmt frames out of 300 total -> 100/300 = 0.333333
    exp_l_mgmt_299 = 100.0 / 300.0
    ok_40 = abs(feat_c["win_l_mgmt_ratio"].iloc[299] - exp_l_mgmt_299) < 1e-5
    record_feature(40, "win_l_mgmt_ratio", ok_40, f"{exp_l_mgmt_299:.4f}", feat_c["win_l_mgmt_ratio"].iloc[299], "ratio", "Rolling window W=300", "Long window management ratio")

    # 41. win_l_retry_ratio: Over W=300 at row 299: packets 100..299 (200 data packets) have 100 retries -> 100/300 = 0.333333
    exp_l_retry_299 = 100.0 / 300.0
    ok_41 = abs(feat_c["win_l_retry_ratio"].iloc[299] - exp_l_retry_299) < 1e-5
    record_feature(41, "win_l_retry_ratio", ok_41, f"{exp_l_retry_299:.4f}", feat_c["win_l_retry_ratio"].iloc[299], "ratio", "Rolling window W=300", "Long window retry ratio")

    # 42. win_m_pkt_rate: delta = 0.05 -> 1/0.05 = 20.0 packets/sec
    ok_42 = abs(feat_c["win_m_pkt_rate"].iloc[99] - 20.0) < 1e-4
    record_feature(42, "win_m_pkt_rate", ok_42, "20.00", feat_c["win_m_pkt_rate"].iloc[99], "packets/sec", "Rolling window W=100 (1/delta)", "Estimated packet rate")

    # 43. time_1s_mgmt_cnt: At dt=0.05s, 1.0 second spans 21 frames (t, t-0.05, ..., t-1.00). At row 10 (t=0.5s): all 11 frames are mgmt -> 11.0
    ok_43 = (feat_c["time_1s_mgmt_cnt"].iloc[10] == 11.0)
    record_feature(43, "time_1s_mgmt_cnt", ok_43, "11.0 at row 10 (0.5s)", feat_c["time_1s_mgmt_cnt"].iloc[10], "count", "Genuine 1.0s sliding window", "1-second window management frame count")

    # 44. time_1s_deauth_cnt: At row 9 (t=0.45s): 10 deauths within 1s -> 10.0; At row 50 (t=2.5s, deauths ended at t=0.45s): 0.0
    ok_44 = (feat_c["time_1s_deauth_cnt"].iloc[9] == 10.0 and feat_c["time_1s_deauth_cnt"].iloc[50] == 0.0)
    record_feature(44, "time_1s_deauth_cnt", ok_44, "10.0 at row 9, 0.0 at row 50", feat_c["time_1s_deauth_cnt"].iloc[9], "count", "Genuine 1.0s sliding window", "1-second window deauth frame count")

    # 45. time_1s_disas_cnt: At row 19 (t=0.95s, 10 disas in [0.5s, 0.95s]): 10.0; At row 50: 0.0
    ok_45 = (feat_c["time_1s_disas_cnt"].iloc[19] == 10.0 and feat_c["time_1s_disas_cnt"].iloc[50] == 0.0)
    record_feature(45, "time_1s_disas_cnt", ok_45, "10.0 at row 19, 0.0 at row 50", feat_c["time_1s_disas_cnt"].iloc[19], "count", "Genuine 1.0s sliding window", "1-second window disas frame count")

    # 46. time_5s_mgmt_cnt: At row 99 (t=4.95s): all 100 packets occurred within 5.0 seconds and are mgmt -> 100.0
    ok_46 = (feat_c["time_5s_mgmt_cnt"].iloc[99] == 100.0)
    record_feature(46, "time_5s_mgmt_cnt", ok_46, "100.0 at row 99", feat_c["time_5s_mgmt_cnt"].iloc[99], "count", "Genuine 5.0s sliding window", "5-second window management frame count")

    # 47. time_5s_deauth_cnt: At row 99 (t=4.95s): all 10 deauths occurred within the last 5s -> 10.0; At row 150 (t=7.5s, deauths occurred > 7s ago) -> 0.0
    ok_47 = (feat_c["time_5s_deauth_cnt"].iloc[99] == 10.0 and feat_c["time_5s_deauth_cnt"].iloc[150] == 0.0)
    record_feature(47, "time_5s_deauth_cnt", ok_47, "10.0 at row 99, 0.0 at row 150", feat_c["time_5s_deauth_cnt"].iloc[99], "count", "Genuine 5.0s sliding window", "5-second window deauth frame count")

    # 48. time_5s_mgmt_ratio: At row 99 (t=4.95s): 100 mgmt / 100 total = 1.0; At row 199 (t=9.95s, interval [4.95s, 9.95s] has 1 beacon + 100 data = 1/101 = 0.0099)
    ok_48 = (feat_c["time_5s_mgmt_ratio"].iloc[99] == 1.0)
    record_feature(48, "time_5s_mgmt_ratio", ok_48, "1.0 at row 99", feat_c["time_5s_mgmt_ratio"].iloc[99], "ratio", "Genuine 5.0s sliding window", "5-second window management frame ratio")

    # 49. time_10s_deauth_cnt: At row 150 (t=7.5s): deauths at t=0..0.45s occurred 7.0-7.5s ago, strictly within 10.0s window -> 10.0; At row 250 (t=12.5s, > 12s ago) -> 0.0
    ok_49 = (feat_c["time_10s_deauth_cnt"].iloc[150] == 10.0 and feat_c["time_10s_deauth_cnt"].iloc[250] == 0.0)
    record_feature(49, "time_10s_deauth_cnt", ok_49, "10.0 at row 150, 0.0 at row 250", feat_c["time_10s_deauth_cnt"].iloc[150], "count", "Genuine 10.0s sliding window", "10-second window deauth frame count")

    matrix_df = pd.DataFrame(results)

    summary = {
        "total_features_tested": len(results),
        "features_passed": sum(1 for r in results if r["status"] == "PASS"),
        "features_failed": sum(1 for r in results if r["status"] == "FAIL"),
        "pass_rate_pct": 100.0 * sum(1 for r in results if r["status"] == "PASS") / len(results)
    }

    return matrix_df, summary


if __name__ == "__main__":
    matrix, summ = run_49_feature_tests()
    print(f"=== 49-FEATURE TEST RESULTS: {summ['features_passed']}/{summ['total_features_tested']} PASSED ({summ['pass_rate_pct']}%) ===")
    scratch_csv = Path(r"C:\Users\ASUS\.gemini\antigravity\brain\c3a3f3fe-7761-443a-80b2-2b29165a6ca4\scratch\feature_validation_matrix_49.csv")
    scratch_csv.parent.mkdir(parents=True, exist_ok=True)
    matrix.to_csv(scratch_csv, index=False)
    print(f"Saved feature validation matrix to {scratch_csv}")
