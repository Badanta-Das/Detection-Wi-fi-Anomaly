import os
import sys
import tempfile
import pandas as pd
import joblib

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.capture.pcap_replay import PCAPReplayCapture, create_sample_dot11_pcap
from src.streaming.streaming_feature_engine import StreamingFeatureEngine
from src.models.iforest_model import WiFiIsolationForest
from src.evaluation.metrics import WiFiAnomalyEvaluator

with tempfile.NamedTemporaryFile(suffix='.pcap', delete=False) as f:
    tpath = f.name

try:
    create_sample_dot11_pcap(tpath, num_packets=500)
    cap = PCAPReplayCapture(tpath, speed_multiplier=0.0)
    cap.open()
    sfe = StreamingFeatureEngine()

    feat_42 = []
    while True:
        pkt = cap.read_packet()
        if pkt is None:
            break
        f42, f7, _ = sfe.process_packet(pkt)
        feat_42.append(f42)
    cap.close()

    print(f"Processed {len(feat_42)} frames from test PCAP.")
    df = pd.DataFrame(feat_42, columns=sfe.level_a_columns)

    model = WiFiIsolationForest.load("models/iforest_42feat.joblib")
    scaler = joblib.load("models/preprocessor_42feat.joblib")

    scaled = scaler.transform(df.fillna(0.0).values)
    scores = model.score_samples(scaled)
    preds = (scores >= model.threshold).astype(int)

    res = WiFiAnomalyEvaluator.evaluate(
        y_true_labels=None,
        anomaly_scores=scores,
        binary_predictions=preds,
        threshold=model.threshold,
        model_name="AWID3_IForest_42feat",
        pipeline_type="LEVEL_A"
    )

    print("Evaluation Succeeded!")
    print(f"Total records: {res['total_records']}")
    print(f"Anomalies: {res['anomaly_count']} ({res['anomaly_pct']}%)")
    print(f"Score Mean: {res['score_statistics']['mean_score']:.4f}")
finally:
    if os.path.exists(tpath):
        os.remove(tpath)
