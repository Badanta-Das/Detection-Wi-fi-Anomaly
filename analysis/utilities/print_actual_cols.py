import pandas as pd

df = pd.read_csv(r"d:\Study\Unsupervised Learning\Project anti 2\data\processed\1.Deauth\Deauth_0_features.csv.gz", nrows=1)
actual_cols = list(df.columns)
print("Actual columns in Deauth_0_features.csv.gz:")
for i, c in enumerate(actual_cols):
    print(f"{i+1:2d}: {c}")
