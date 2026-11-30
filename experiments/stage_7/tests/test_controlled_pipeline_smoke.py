"""
Controlled Smoke Test for Stage 7 Pipelines
Verifies end-to-end data loading, transformation, and model fitting on micro-batches (<1 sec).
"""

import sys
import unittest
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.decomposition import PCA
from sklearn.preprocessing import RobustScaler

PROJECT_ROOT = Path(r"D:\Study\Unsupervised Learning\Project anti 2")
AWID2_PARQUET = Path(r"D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\awid2_filtered\reduced_train\features.parquet")
AWID3_SAMPLE = PROJECT_ROOT / "data" / "processed" / "1.Deauth" / "Deauth_0_features.csv.gz"
SCHEMA_PATH = PROJECT_ROOT / "experiments" / "stage_7" / "schemas" / "common_feature_schema.json"

class TestControlledPipelineSmoke(unittest.TestCase):

    def test_smoke_load_transform_and_fit(self):
        # 1. Load common features
        import json
        with open(SCHEMA_PATH, "r", encoding="utf-8") as f:
            schema = json.load(f)
        features = schema["retained_feature_list"]
        cat_a = set(schema["category_breakdown"]["Category A (Directly Compatible)"])
        cat_b = [f for f in features if f not in cat_a]

        # 2. Sample 500 rows from AWID2
        import pyarrow.parquet as pq
        pf = pq.ParquetFile(AWID2_PARQUET)
        df_awid2 = pf.read_row_group(0, columns=features).to_pandas().head(500)
        self.assertEqual(len(df_awid2), 500)

        # 3. Sample 500 rows from AWID3
        df_awid3 = pd.read_csv(AWID3_SAMPLE, nrows=500, usecols=features)
        self.assertEqual(len(df_awid3), 500)

        # 4. Concatenate and apply Domain-Aware Scaling
        combined = pd.concat([df_awid2, df_awid3], ignore_index=True)
        self.assertEqual(len(combined), 1000)

        # Scale Category B, keep Category A
        scaler = RobustScaler()
        scaled_b = scaler.fit_transform(combined[cat_b])
        X_trans = np.hstack([combined[list(cat_a)].values, scaled_b])
        self.assertEqual(X_trans.shape, (1000, 45))

        # 5. Fit Isolation Forest
        iforest = IsolationForest(n_estimators=20, max_samples=128, random_state=42)
        iforest.fit(X_trans)
        scores_if = -iforest.score_samples(X_trans)
        self.assertEqual(len(scores_if), 1000)

        # 6. Fit PCA
        pca = PCA(n_components=0.95, random_state=42)
        X_pca = pca.fit_transform(X_trans)
        X_recon = pca.inverse_transform(X_pca)
        recon_err = np.sum((X_trans - X_recon)**2, axis=1)
        self.assertEqual(len(recon_err), 1000)

        # 7. Check cutoff calculation
        cutoff_if = np.percentile(scores_if, 99.0)
        cutoff_pca = np.percentile(recon_err, 99.0)
        self.assertGreater(cutoff_if, 0.0)
        self.assertGreater(cutoff_pca, 0.0)

if __name__ == "__main__":
    unittest.main()
