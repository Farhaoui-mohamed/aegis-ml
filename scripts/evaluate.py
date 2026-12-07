"""
AEGIS-ML — Block 4 — Etape 6 : evaluation honnete des performances.

Usage :
    python scripts/evaluate.py

Pour eviter toute fuite de donnees sur un petit dataset, l'evaluation repose
sur des predictions HORS-FOLD (cross_val_predict) avec la meme validation
croisee stratifiee et groupee que l'entrainement. Chaque observation est donc
predite par un modele qui ne l'a jamais vue.

Produit :
    reports/classification_report.txt
    reports/confusion_matrix.png
    reports/metrics.json
"""
from __future__ import annotations

import json
import os
import sys
import time

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.metrics import (accuracy_score, balanced_accuracy_score,
                             classification_report, confusion_matrix,
                             ConfusionMatrixDisplay, f1_score,
                             precision_score, recall_score)
from sklearn.model_selection import StratifiedGroupKFold, cross_val_predict
from sklearn.pipeline import Pipeline

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aegis_schema import FEATURES, TARGET, signature_profil  # noqa: E402
from preprocess import construire_preprocesseur  # noqa: E402
from train import modeles_candidats, construire_plis_cv, GRAINE  # noqa: E402

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET = os.path.join(RACINE, "data", "processed", "dataset_final.csv")
MODELE = os.path.join(RACINE, "models", "lab", "lab_model.joblib")
METADATA = os.path.join(RACINE, "models", "lab", "model_metadata.json")
REP_TXT = os.path.join(RACINE, "reports", "lab", "classification_report.txt")
REP_PNG = os.path.join(RACINE, "reports", "lab", "confusion_matrix.png")
REP_JSON = os.path.join(RACINE, "reports", "lab", "metrics.json")


def main():
    for chemin in (DATASET, MODELE, METADATA):
        if not os.path.exists(chemin):
            sys.exit(f"Fichier requis manquant : {chemin}\nLancez d'abord train.py")

    meta = json.load(open(METADATA))
    nom_modele = meta["nom_modele"]
    df = pd.read_csv(DATASET).dropna(subset=FEATURES).reset_index(drop=True)
    X, y = df[FEATURES], df[TARGET].astype(str)
    groupes = signature_profil(df)
    classes = sorted(y.unique().tolist())

    # Predictions hors-fold avec le modele retenu (meme CV que l'entrainement).
    plis, k = construire_plis_cv(X, y, groupes)
    cv = plis
    pipe = Pipeline([("pretraitement", construire_preprocesseur()),
                     ("modele", modeles_candidats()[nom_modele])])
    print(f"Evaluation hors-fold de {nom_modele} ({k} folds)...")
    y_pred = cross_val_predict(pipe, X, y, groups=groupes, cv=cv, n_jobs=-1)

    # Metriques globales
    metriques = {
        "modele": nom_modele,
        "accuracy": round(accuracy_score(y, y_pred), 4),
        "balanced_accuracy": round(balanced_accuracy_score(y, y_pred), 4),
        "precision_macro": round(precision_score(y, y_pred, average="macro",
                                                 zero_division=0), 4),
        "recall_macro": round(recall_score(y, y_pred, average="macro",
                                           zero_division=0), 4),
        "f1_macro": round(f1_score(y, y_pred, average="macro",
                                   zero_division=0), 4),
        "f1_par_classe": {},
    }
    f1c = f1_score(y, y_pred, average=None, labels=classes, zero_division=0)
    for classe, v in zip(classes, f1c):
        metriques["f1_par_classe"][classe] = round(float(v), 4)

    # Temps d'inference moyen (modele reel, deja entraine) + taille
    modele_charge = joblib.load(MODELE)
    echantillon = X.head(min(200, len(X)))
    t0 = time.perf_counter()
    modele_charge.predict(echantillon)
    dt_ms = (time.perf_counter() - t0) / len(echantillon) * 1000
    metriques["temps_prediction_ms_par_flux"] = round(dt_ms, 3)
    metriques["taille_modele_ko"] = round(os.path.getsize(MODELE) / 1024, 1)

    # Rapport texte
    rapport = classification_report(y, y_pred, labels=classes, zero_division=0)
    os.makedirs(os.path.dirname(REP_TXT), exist_ok=True)
    with open(REP_TXT, "w") as f:
        f.write(f"AEGIS-ML — Block 4 — Rapport d'evaluation ({nom_modele})\n")
        f.write("Predictions hors-fold (sans fuite de donnees)\n")
        f.write("=" * 60 + "\n\n")
        f.write(rapport + "\n\n")
        f.write(f"Balanced accuracy : {metriques['balanced_accuracy']}\n")
        f.write(f"F1 macro          : {metriques['f1_macro']}\n")
        f.write(f"Temps/flux (ms)   : {metriques['temps_prediction_ms_par_flux']}\n")
        petites = [c for c in classes if (y == c).sum() < 10]
        if petites:
            f.write(f"\n[AVERTISSEMENT] Classes a faible effectif : {petites}. "
                    "Les scores de ces classes ne prouvent pas une bonne "
                    "generalisation (jeu de test trop petit).\n")
    print(rapport)

    # Matrice de confusion
    cm = confusion_matrix(y, y_pred, labels=classes)
    disp = ConfusionMatrixDisplay(cm, display_labels=classes)
    fig, ax = plt.subplots(figsize=(7, 6))
    disp.plot(ax=ax, cmap="Blues", colorbar=False, xticks_rotation=45)
    ax.set_title(f"Matrice de confusion — {nom_modele} (hors-fold)")
    plt.tight_layout()
    plt.savefig(REP_PNG, dpi=120)

    with open(REP_JSON, "w") as f:
        json.dump(metriques, f, indent=2, ensure_ascii=False)

    # Garde-fou : detecter un modele qui predit presque tout dans une classe
    maj = pd.Series(y_pred).value_counts(normalize=True).max()
    if maj > 0.9 and len(classes) > 1:
        print(f"\n[ALERTE] {maj*100:.0f} % des predictions tombent dans une seule "
              "classe : risque de biais du au desequilibre. A analyser.")

    print(f"\nRapports ecrits dans reports/ (txt, png, json).")


if __name__ == "__main__":
    main()
