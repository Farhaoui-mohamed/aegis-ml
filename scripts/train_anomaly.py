"""
AEGIS-ML — Entrainement du detecteur d'anomalies (Isolation Forest).

Approche non supervisee (cahier des charges) : le modele est entraine
EXCLUSIVEMENT sur le trafic normal. Tout flux qui s'en ecarte est signale comme
anomalie — utile pour reperer des comportements inconnus (approche « zero-day »).

Une anomalie augmente le score de risque mais ne declenche pas seule un blocage.

Sortie : models/anomaly_model.joblib
"""
from __future__ import annotations
import json
import os
import sys

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aegis_schema import FEATURES, TARGET  # noqa: E402
from preprocess import construire_preprocesseur  # noqa: E402

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET = os.path.join(RACINE, "data", "processed", "dataset_final.csv")
SORTIE = os.path.join(RACINE, "models", "anomaly_model.joblib")
META = os.path.join(RACINE, "models", "anomaly_metadata.json")


def main():
    if not os.path.exists(DATASET):
        sys.exit(f"Dataset introuvable : {DATASET}")
    df = pd.read_csv(DATASET).dropna(subset=FEATURES)
    normal = df[df[TARGET].astype(str) == "Normal"]
    if len(normal) < 10:
        sys.exit(f"Trop peu de trafic Normal ({len(normal)}) pour entrainer l'Isolation Forest.")

    X = normal[FEATURES]
    pipe = Pipeline([
        ("pretraitement", construire_preprocesseur()),
        ("iforest", IsolationForest(n_estimators=200, contamination=0.05,
                                    random_state=42, n_jobs=-1)),
    ])
    pipe.fit(X)

    os.makedirs(os.path.dirname(SORTIE), exist_ok=True)
    joblib.dump(pipe, SORTIE)
    json.dump({"modele": "IsolationForest", "entraine_sur": "trafic Normal",
               "n_normal": int(len(normal)), "contamination": 0.05},
              open(META, "w"), indent=2, ensure_ascii=False)
    print(f"Detecteur d'anomalies sauvegarde : {SORTIE} (entraine sur {len(normal)} flux Normal)")


if __name__ == "__main__":
    main()
