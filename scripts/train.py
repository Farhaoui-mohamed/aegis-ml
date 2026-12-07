"""
AEGIS-ML — Block 4 — Etapes 5 & 7 : entrainement, comparaison, sauvegarde.

Usage :
    python scripts/train.py

Compare plusieurs modeles legers par validation croisee STRATIFIEE et GROUPEE
(les profils reseau identiques ne sont jamais a la fois en train et en test,
ce qui evite une performance illusoire), choisit le meilleur selon le F1 macro
puis des criteres de depart, le reentraine sur toutes les donnees et sauvegarde
le pipeline complet + les metadonnees.

Produit :
    models/lab_model.joblib
    models/model_metadata.json
    reports/model_comparison.csv
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys
import warnings

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.model_selection import StratifiedGroupKFold, cross_val_score
from sklearn.pipeline import Pipeline

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aegis_schema import FEATURES, ACTIVE_FEATURES, IGNORED_FEATURES, TARGET, signature_profil  # noqa: E402
from preprocess import construire_preprocesseur  # noqa: E402

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATASET = os.path.join(RACINE, "data", "processed", "dataset_final.csv")
MODELE = os.path.join(RACINE, "models", "lab", "lab_model.joblib")
METADATA = os.path.join(RACINE, "models", "lab", "model_metadata.json")
COMPARAISON = os.path.join(RACINE, "reports", "lab", "model_comparison.csv")

GRAINE = 42
VERSION_MODELE = "1.0.0"


def modeles_candidats():
    """Retourne les modeles a comparer (tous legers, interpretables)."""
    return {
        "RandomForest": RandomForestClassifier(
            n_estimators=300, class_weight="balanced",
            random_state=GRAINE, n_jobs=-1),
        "ExtraTrees": ExtraTreesClassifier(
            n_estimators=300, class_weight="balanced",
            random_state=GRAINE, n_jobs=-1),
        "LogisticRegression": LogisticRegression(
            max_iter=2000, class_weight="balanced",
            random_state=GRAINE),
        "DecisionTree": DecisionTreeClassifier(
            class_weight="balanced", random_state=GRAINE),
    }


def nb_splits(y, groupes):
    """Nombre de folds base sur les profils uniques de chaque classe."""
    tableau = pd.DataFrame({
        "classe": pd.Series(y).reset_index(drop=True),
        "groupe": pd.Series(groupes).reset_index(drop=True)
    })
    mini = int(tableau.groupby("classe")["groupe"].nunique().min())

    if mini < 2:
        raise ValueError(
            "Validation groupee impossible : une classe possede moins de "
            "2 profils distincts."
        )

    return min(5, mini)


def construire_plis_cv(X, y, groupes):
    """Construit et verifie les folds avant tout apprentissage."""
    k = nb_splits(y, groupes)
    splitter = StratifiedGroupKFold(
        n_splits=k, shuffle=True, random_state=GRAINE
    )
    plis = list(splitter.split(X, y, groups=groupes))
    classes = set(pd.Series(y).unique())
    groupes = pd.Series(groupes).reset_index(drop=True)

    for numero, (indices_train, indices_test) in enumerate(plis, start=1):
        classes_test = set(pd.Series(y).iloc[indices_test].unique())

        if classes_test != classes:
            raise ValueError(
                f"Fold {numero} : certaines classes sont absentes du test."
            )

        groupes_train = set(groupes.iloc[indices_train])
        groupes_test = set(groupes.iloc[indices_test])

        if groupes_train.intersection(groupes_test):
            raise ValueError(
                f"Fold {numero} : fuite de profils entre train et test."
            )

    return plis, k


def main():
    if not os.path.exists(DATASET):
        sys.exit(f"Dataset introuvable : {DATASET}\nLancez d'abord prepare_dataset.py")

    df = pd.read_csv(DATASET)
    # On ecarte les lignes dont une caracteristique est inexploitable.
    df = df.dropna(subset=FEATURES).reset_index(drop=True)
    X = df[FEATURES]
    y = df[TARGET].astype(str)
    groupes = signature_profil(df)

    effectif_min = y.value_counts().min()
    if effectif_min < 2:
        warnings.warn("Une classe a moins de 2 observations : validation croisee "
                      "impossible. Verifiez le dataset avant d'exploiter le modele.")

    plis, k = construire_plis_cv(X, y, groupes)
    cv = plis
    print(f"Validation croisee stratifiee et groupee : {k} folds "
          f"(effectif min par classe = {effectif_min})\n")

    lignes = []
    meilleur_nom, meilleur_score = None, -1.0
    for nom, clf in modeles_candidats().items():
        pipe = Pipeline([("pretraitement", construire_preprocesseur()),
                         ("modele", clf)])
        try:
            scores = cross_val_score(pipe, X, y, groups=groupes, cv=cv,
                                     scoring="f1_macro", n_jobs=-1,
                                     error_score="raise")
            moy, ecart = float(scores.mean()), float(scores.std())
        except Exception as exc:
            print(f"  {nom:<20} echec CV : {exc}")
            moy, ecart = float("nan"), float("nan")
        lignes.append({"modele": nom, "f1_macro_moyen": round(moy, 4),
                       "f1_macro_ecart_type": round(ecart, 4)})
        print(f"  {nom:<20} F1 macro = {moy:.4f}  (+/- {ecart:.4f})")
        if not np.isnan(moy) and moy > meilleur_score:
            meilleur_nom, meilleur_score = nom, moy

    comp = pd.DataFrame(lignes).sort_values("f1_macro_moyen", ascending=False)
    os.makedirs(os.path.dirname(COMPARAISON), exist_ok=True)
    comp.to_csv(COMPARAISON, index=False)
    print(f"\nComparaison ecrite : {os.path.relpath(COMPARAISON, RACINE)}")

    if meilleur_nom is None:
        sys.exit("Aucun modele n'a pu etre evalue. Verifiez le dataset.")

    print(f"\nMeilleur modele : {meilleur_nom} (F1 macro CV = {meilleur_score:.4f})")

    # Reentrainement du meilleur modele sur TOUTES les donnees (pour le deploiement).
    pipe_final = Pipeline([("pretraitement", construire_preprocesseur()),
                           ("modele", modeles_candidats()[meilleur_nom])])
    pipe_final.fit(X, y)

    os.makedirs(os.path.dirname(MODELE), exist_ok=True)
    joblib.dump(pipe_final, MODELE)
    taille_ko = round(os.path.getsize(MODELE) / 1024, 1)

    metadata = {
        "nom_modele": meilleur_nom,
        "version_modele": VERSION_MODELE,
        "date_entrainement": dt.datetime.now().isoformat(timespec="seconds"),
        "caracteristiques_entree": FEATURES,          # ordre exact a respecter
        "nb_caracteristiques": len(FEATURES),
        "caracteristiques_actives": ACTIVE_FEATURES,
        "caracteristiques_ignorees": IGNORED_FEATURES,
        "classes": sorted(y.unique().tolist()),
        "metriques_cv": {"f1_macro_moyen": round(meilleur_score, 4),
                         "nb_folds": k},
        "nb_observations_entrainement": int(len(df)),
        "repartition_classes": {
            str(c): int(n) for c, n in y.value_counts().items()
        },
        "avertissement_dataset": (
            "Dataset laboratoire petit et desequilibre. "
            "Les performances ne prouvent pas une generalisation en production."
        ),
        "version_sklearn": sklearn.__version__,
        "taille_modele_ko": taille_ko,
        "note_coherence": ("syn_1s = nombre de flux avec indicateur SYN dans la "
                           "fenetre d'1 s (pas le nombre de paquets SYN). Doit "
                           "rester identique entre extraction et inference."),
    }
    with open(METADATA, "w") as f:
        json.dump(metadata, f, indent=2, ensure_ascii=False)

    print(f"Modele sauvegarde : {os.path.relpath(MODELE, RACINE)} ({taille_ko} Ko)")
    print(f"Metadonnees : {os.path.relpath(METADATA, RACINE)}")


if __name__ == "__main__":
    main()
