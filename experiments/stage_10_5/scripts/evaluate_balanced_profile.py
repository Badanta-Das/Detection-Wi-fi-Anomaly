import os, json, joblib
import numpy as np
import pandas as pd
import pyarrow.parquet as pq
from collections import defaultdict, deque
from sklearn.preprocessing import RobustScaler

# 1. Load models and schema
MODELS_DIR = r'experiments/stage_7_5/models'
IF_PATH = os.path.join(MODELS_DIR, 'EXP-F_Track_1_iforest.joblib')
PCA_PATH = os.path.join(MODELS_DIR, 'EXP-D_Track_1_pca.joblib')

with open('experiments/stage_7/schemas/common_feature_schema.json') as f:
    schema = json.load(f)
features_45 = schema['retained_feature_list']
cat_a = schema['category_breakdown']['Category A (Directly Compatible)']

if_model = joblib.load(IF_PATH)
pca_model = joblib.load(PCA_PATH)

AWID2_RAW_TRAIN = r'D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_train\features.parquet'
pf_tr = pq.ParquetFile(AWID2_RAW_TRAIN)
df_rg0 = pf_tr.read_row_group(0, columns=features_45).to_pandas()
df_tr_fit = df_rg0.iloc[:40000]
df_val = df_rg0.iloc[40000:50000]

scaler = RobustScaler()
scaler.fit(df_tr_fit[features_45].values)

val_e1 = -if_model.score_samples(scaler.transform(df_val[features_45].values))
val_xa = df_val[cat_a].values
val_xa_rec = pca_model.inverse_transform(pca_model.transform(val_xa))
val_e2 = np.sum((val_xa - val_xa_rec)**2, axis=1)

sorted_v1 = np.sort(val_e1)
sorted_v2 = np.sort(val_e2)

val_p1 = np.searchsorted(sorted_v1, val_e1) / float(len(sorted_v1))
val_p2 = np.searchsorted(sorted_v2, val_e2) / float(len(sorted_v2))
val_max = np.maximum(val_p1, val_p2)

th_p999 = float(np.percentile(val_max, 99.9))
th_p995 = float(np.percentile(val_max, 99.5))
th_p99 = float(np.percentile(val_max, 99.0))
th_p98 = float(np.percentile(val_max, 98.0))

AWID2_RAW_TEST = r'D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\features.parquet'
AWID2_TEST_LABELS = r'D:\Study\Unsupervised Learning\Datasets for projects\New dataset\processed\reduced_test\labels_atk.parquet'

extra_cols = ['timestamp', 'is_mgmt', 'is_ctrl', 'is_data']
read_cols = list(dict.fromkeys(features_45 + extra_cols))
df_te = pq.read_table(AWID2_RAW_TEST, columns=read_cols).to_pandas()
df_lbl = pq.read_table(AWID2_TEST_LABELS, columns=['label_atk', 'session_id']).to_pandas()

timestamps = df_te['timestamp'].values
labels_atk = df_lbl['label_atk'].values
session_ids = df_lbl['session_id'].values
y_bin = (labels_atk != 'normal').astype(int)
total_records = len(df_te)

# Scores
X_te = df_te[features_45].values
X_te_scaled = scaler.transform(X_te)
te_e1 = -if_model.score_samples(X_te_scaled)
te_xa = df_te[cat_a].values
te_xa_rec = pca_model.inverse_transform(pca_model.transform(te_xa))
te_e2 = np.sum((te_xa - te_xa_rec)**2, axis=1)

s1 = np.searchsorted(sorted_v1, te_e1) / float(len(sorted_v1))
s2 = np.searchsorted(sorted_v2, te_e2) / float(len(sorted_v2))
s_max = np.maximum(s1, s2)

is_mgmt = df_te['is_mgmt'].values
is_ctrl = df_te['is_ctrl'].values
stream_keys = []
for i in range(total_records):
    t_type = 'mgmt' if is_mgmt[i] else ('ctrl' if is_ctrl[i] else 'data')
    stream_keys.append(f"{session_ids[i]}_{t_type}")

# Identify 20 physical attack episodes
episodes = []
curr_atk = None
st_idx = None
for i in range(total_records):
    lbl = labels_atk[i]
    if lbl != 'normal':
        if curr_atk is None:
            curr_atk = lbl
            st_idx = i
        elif curr_atk != lbl or (timestamps[i] - timestamps[i-1] > 5.0):
            episodes.append((st_idx, i - 1, curr_atk))
            curr_atk = lbl
            st_idx = i
    else:
        if curr_atk is not None and (timestamps[i] - timestamps[i-1] > 5.0):
            episodes.append((st_idx, i - 1, curr_atk))
            curr_atk = None
            st_idx = None
if curr_atk is not None:
    episodes.append((st_idx, total_records - 1, curr_atk))

duration_hr = (timestamps[-1] - timestamps[0]) / 3600.0

configs = [
    ('Current Baseline (p99 raw)', (s_max >= th_p99).astype(int), 5.0),
    ('Current Policy 3 (Tier 1 p99.9 OR Tier 2 p98, K=5, lease=5s)', None, 5.0),
    ('Balanced Profile (Tier 1 p99.9 OR Tier 2 p99, K=8, lease=15s)', None, 15.0),
    ('Ultra-Quiet Profile (Tier 1 p99.9 OR Tier 2 p99.5, K=10, lease=30s)', None, 30.0)
]

print(f'Test population: {total_records:,} records, duration={duration_hr:.2f} hrs, episodes={len(episodes)}')

results = []
for name, sig_override, lease in configs:
    if sig_override is not None:
        sig = sig_override
    else:
        if 'Balanced' in name:
            th_base = th_p99
            K = 8
        elif 'Ultra-Quiet' in name:
            th_base = th_p995
            K = 10
        else: # Current Policy 3
            th_base = th_p98
            K = 5

        sig_tier1 = (s_max >= th_p999).astype(int)
        sig_base = (s_max >= th_base).astype(int)
        sig_tier2 = np.zeros(total_records, dtype=int)
        stream_deques = defaultdict(lambda: deque(maxlen=K))
        for i in range(total_records):
            k = stream_keys[i]
            stream_deques[k].append(sig_base[i])
            if len(stream_deques[k]) == K and sum(stream_deques[k]) == K:
                sig_tier2[i] = 1
        sig = np.maximum(sig_tier1, sig_tier2)

    tp = int(np.sum((sig == 1) & (y_bin == 1)))
    fp = int(np.sum((sig == 1) & (y_bin == 0)))
    tn = int(np.sum((sig == 0) & (y_bin == 0)))
    fn = int(np.sum((sig == 0) & (y_bin == 1)))

    rec = tp / float(tp + fn) * 100.0
    fpr = fp / float(fp + tn) * 100.0
    prec = (tp / float(tp + fp) * 100.0) if (tp + fp) > 0 else 0.0

    # Episode recall
    ep_detected = 0
    delays = []
    for ep_st, ep_en, ep_type in episodes:
        sig_slice = np.where(sig[ep_st:ep_en+1] == 1)[0]
        if len(sig_slice) > 0:
            ep_detected += 1
            first_idx = ep_st + sig_slice[0]
            delays.append(timestamps[first_idx] - timestamps[ep_st])

    # Incidents with deduplication lease
    incidents = []
    last_exp = -1.0
    for i in np.where(sig == 1)[0]:
        t = timestamps[i]
        if t > last_exp:
            incidents.append((t, y_bin[i]))
            last_exp = t + lease
    false_inc = sum(1 for t, y in incidents if y == 0)
    inc_per_hr = false_inc / duration_hr

    med_delay = np.median(delays) if delays else 0.0
    
    res = {
        'Profile': name,
        'Packet FPR (%)': round(fpr, 2),
        'False Packets': fp,
        'Packet Recall (%)': round(rec, 2),
        'Episode Recall': f'{ep_detected}/{len(episodes)} ({ep_detected/len(episodes)*100:.1f}%)',
        'False Incidents / Hour': round(inc_per_hr, 1),
        'Median Delay (ms)': round(med_delay * 1000, 1),
        'Deduplication Lease': f'{lease}s'
    }
    results.append(res)
    print(f'=== {name} ===')
    print(f'  Packet FPR:       {fpr:.2f}% ({fp:,} false alarms)')
    print(f'  Packet Recall:    {rec:.2f}%')
    print(f'  Episode Recall:   {ep_detected}/{len(episodes)} ({ep_detected/len(episodes)*100:.1f}%)')
    print(f'  False Incidents:  {inc_per_hr:.1f} inc/hour (Lease={lease}s)')
    print(f'  Median Delay:     {med_delay*1000:.1f} ms')

df_res = pd.DataFrame(results)
df_res.to_csv('experiments/stage_10_5/results/stage10_5_profile_tuning_comparison.csv', index=False)
print('\nSaved to experiments/stage_10_5/results/stage10_5_profile_tuning_comparison.csv')
