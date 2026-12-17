"""Fusionne les cinq parties en un seul dataset etiquete."""
import pandas as pd
import glob

parts = glob.glob("data/part_*.csv")
dfs = [pd.read_csv(p) for p in parts]
data = pd.concat(dfs, ignore_index=True)
data.to_csv("data/dataset_labo.csv", index=False)
print(f"Dataset final : {len(data)} flux")
print(data["label"].value_counts())
