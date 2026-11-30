import os
import pandas as pd

PROCESSED_ROOT = r"d:\Study\Unsupervised Learning\Project anti 2\data\processed"

test_candidates = [
    ("1.Deauth", "Deauth_21"),
    ("2.Disas", "Disas_28"),
    ("3.(Re)Assoc", "(Re)Assoc_22"),
    ("4.Rogue_AP", "RogueAP_23"),
    ("5.Krack", "Krack_25"),
    ("6.Kr00k", "Kr00k_31"),
    ("7.SSH", "SSH_27"),
    ("8.Botnet", "Botnet_20"),
    ("9.Malware", "Malware_20"),
    ("10.SQL_Injection", "SQL_Injection_29"),
    ("11.SSDP", "SSDP_23"),
    ("12.Evil_Twin", "Evil_Twin_28"),
    ("13.Website_spoofing", "Website_spoofing_0")
]

print(f"{'Category':<22} | {'Base Name':<22} | {'Total':>8} | {'Normal':>8} | {'Attack':>8} | {'Blank':>6} | {'Attack Label(s)'}")
print("-" * 105)

for cat, base in test_candidates:
    lab_path = os.path.join(PROCESSED_ROOT, cat, f"{base}_labels.csv.gz")
    df = pd.read_csv(lab_path, keep_default_na=False)
    counts = df["Label"].value_counts().to_dict()
    
    total = len(df)
    normal = sum(v for k, v in counts.items() if k.lower() in ["normal", "benign", "0"])
    blank = sum(v for k, v in counts.items() if k == "" or k.lower() in ["nan", "null"])
    attack = total - normal - blank
    
    attack_labels = [f"{k}: {v}" for k, v in counts.items() if k.lower() not in ["normal", "benign", "0"] and k not in ["", "nan", "null"]]
    print(f"{cat:<22} | {base:<22} | {total:>8} | {normal:>8} | {attack:>8} | {blank:>6} | {', '.join(attack_labels)}")
