import os
import pandas as pd
import numpy as np

CSV_PATH = r"d:\Study\Unsupervised Learning\Datasets for projects\AWID3 dataset\CSV\1.Deauth\Deauth_21.csv"

def inspect_verified_features():
    print(f"Reading sample from {CSV_PATH}...")
    df = pd.read_csv(CSV_PATH, nrows=1000, low_memory=False)
    
    candidate_features = [
        'frame.len', 'frame.time_delta', 'frame.time_relative', 'frame.time_epoch',
        'wlan.fc.type', 'wlan.fc.subtype', 'wlan.fc.retry', 'wlan.fc.protected',
        'wlan.duration', 'radiotap.datarate', 'radiotap.dbm_antsignal',
        'wlan.fixed.reason_code', 'wlan.seq', 'wlan.sa', 'wlan.da', 'wlan.bssid',
        'wlan.ssid', 'wlan.tag', 'wlan_rsna_eapol.keydes.msgnr', 'Label'
    ]
    
    print("\nVerified AWID3 Features Inspection (first 1000 rows):")
    print("-" * 85)
    print(f"{'Feature Name':<30} | {'Present':<8} | {'Dtype':<10} | {'Null Count':<12} | {'Sample Values'}")
    print("-" * 85)
    
    for feat in candidate_features:
        if feat in df.columns:
            s = df[feat]
            null_cnt = s.isna().sum()
            non_null = s.dropna()
            samples = list(non_null.unique()[:3]) if len(non_null) > 0 else ["ALL NULL"]
            sample_str = str(samples)[:35]
            print(f"{feat:<30} | YES      | {str(s.dtype):<10} | {null_cnt:<12} | {sample_str}")
        else:
            print(f"{feat:<30} | NO       | -          | -            | NOT FOUND")
            
    # Also inspect attack row values vs normal row values
    if 'Label' in df.columns:
        # Check if attack frames exist in this file
        print("\nChecking label counts in first 50,000 rows of Deauth_21.csv...")
        df_labels = pd.read_csv(CSV_PATH, usecols=['Label', 'wlan.fc.type', 'wlan.fc.subtype', 'wlan.fixed.reason_code'], low_memory=False)
        print("Label Distribution:")
        print(df_labels['Label'].value_counts())
        
        attack_mask = df_labels['Label'] != 'Normal'
        if attack_mask.any():
            print("\nAttack Packet Signature (first 3 attack rows):")
            sample_attacks = df_labels[attack_mask].head(3)
            print(sample_attacks.to_dict(orient='records'))

if __name__ == "__main__":
    inspect_verified_features()
