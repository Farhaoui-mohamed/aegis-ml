"""
AEGIS-ML — Block 4 — Etapes 1 & 2 : audit des donnees et dataset de reference.

Usage :
    python scripts/prepare_dataset.py

Produit :
    reports/data_audit.txt            rapport d'audit lisible
    data/processed/dataset_final.csv  dataset consolide et valide

Principes (cahier des charges) :
  - ne RIEN inventer, ne pas sur-echantillonner artificiellement ;
  - ne pas supprimer silencieusement les doublons du dataset original
    (on les signale, on ne les efface pas automatiquement) ;
  - documenter chaque decision.
"""
from __future__ import annotations

import argparse
import glob
import os
import sys

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from aegis_schema import (  # noqa: E402
    COLONNES_ATTENDUES, FEATURES, TARGET, NUMERIC_FEATURES,
    CATEGORICAL_FEATURES, CLASSES_ATTENDUES, signature_profil,
)

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOSSIER_DATA = os.path.join(RACINE, "data")
SORTIE = os.path.join(DOSSIER_DATA, "processed", "dataset_final.csv")
RAPPORT = os.path.join(RACINE, "reports", "data_audit.txt")


def _ligne(f, texte=""):
    print(texte)
    f.write(texte + "\n")


def auditer_fichier(chemin, f):
    """Audite un CSV et retourne (df_valide_ou_None, est_exploitable)."""
    nom = os.path.relpath(chemin, RACINE)
    try:
        df = pd.read_csv(chemin)
    except Exception as exc:  # fichier illisible
        _ligne(f, f"  [IGNORE] {nom} : lecture impossible ({exc})")
        return None, False

    cols = list(df.columns)
    manquantes = [c for c in COLONNES_ATTENDUES if c not in cols]
    _ligne(f, f"  {nom}")
    _ligne(f, f"     lignes={len(df)}  colonnes={len(cols)}")
    if manquantes:
        _ligne(f, f"     [NON CONFORME] colonnes manquantes : {manquantes}")
        return None, False

    # Valeurs problematiques
    sous = df[FEATURES]
    n_na = int(sous.isna().sum().sum())
    n_inf = int(np.isinf(sous[NUMERIC_FEATURES]
                         .apply(pd.to_numeric, errors="coerce")).sum().sum())
    n_dup = int(df.duplicated().sum())
    _ligne(f, f"     valeurs manquantes={n_na}  infinies={n_inf}  doublons_exacts={n_dup}")

    # Repartition des labels
    rep = df[TARGET].value_counts()
    for classe, nb in rep.items():
        _ligne(f, f"       - {classe}: {nb}")
    inconnues = set(rep.index) - set(CLASSES_ATTENDUES)
    if inconnues:
        _ligne(f, f"     [ATTENTION] labels hors reference : {sorted(inconnues)}")

    return df, True


def main():
    parser = argparse.ArgumentParser(description="Audit + dataset de reference AEGIS-ML")
    parser.add_argument("--glob", default=os.path.join(DOSSIER_DATA, "*.csv"),
                        help="motif des fichiers a auditer (defaut : data/*.csv)")
    args = parser.parse_args()

    os.makedirs(os.path.dirname(SORTIE), exist_ok=True)
    os.makedirs(os.path.dirname(RAPPORT), exist_ok=True)

    fichiers = sorted(glob.glob(args.glob))
    # On ne consolide jamais le dataset final sur lui-meme.
    fichiers = [c for c in fichiers if os.path.abspath(c) != os.path.abspath(SORTIE)]

    with open(RAPPORT, "w") as f:
        _ligne(f, "=" * 70)
        _ligne(f, "AEGIS-ML — RAPPORT D'AUDIT DES DONNEES (Block 4)")
        _ligne(f, "=" * 70)
        _ligne(f, f"Fichiers analyses : {len(fichiers)}")
        _ligne(f, "")

        valides = []
        for chemin in fichiers:
            df, ok = auditer_fichier(chemin, f)
            if ok:
                valides.append(df)
            _ligne(f, "")

        if not valides:
            _ligne(f, "AUCUN fichier conforme (20 caracteristiques + label). Arret.")
            print("\nEchec : aucun dataset conforme trouve.")
            sys.exit(1)

        # Consolidation
        data = pd.concat(valides, ignore_index=True)[COLONNES_ATTENDUES]

        # Nettoyage minimal, documente (on ne touche pas aux doublons ici)
        avant = len(data)
        data[NUMERIC_FEATURES] = (data[NUMERIC_FEATURES]
                                  .apply(pd.to_numeric, errors="coerce")
                                  .replace([np.inf, -np.inf], np.nan))
        n_lignes_na = int(data[FEATURES].isna().any(axis=1).sum())

        _ligne(f, "=" * 70)
        _ligne(f, "DATASET CONSOLIDE")
        _ligne(f, "=" * 70)
        _ligne(f, f"Total des observations : {avant}")
        _ligne(f, f"Lignes avec au moins une valeur manquante/infinie : {n_lignes_na}")
        _ligne(f, "")

        # Repartition globale des classes
        _ligne(f, "Repartition des classes (dataset consolide) :")
        rep = data[TARGET].value_counts()
        for classe, nb in rep.items():
            _ligne(f, f"  {classe:<12} {nb:>6}  ({100 * nb / len(data):.1f} %)")
        _ligne(f, "")

        # Profils reseau distincts (pour juger la diversite reelle)
        sig = signature_profil(data)
        _ligne(f, f"Profils reseau distincts : {sig.nunique()} "
                  f"(sur {len(data)} observations)")
        _ligne(f, "Profils distincts par classe :")
        for classe in rep.index:
            n = sig[data[TARGET] == classe].nunique()
            _ligne(f, f"  {classe:<12} {n:>4} profils distincts")
        _ligne(f, "")

        # Doublons exacts (signales, pas supprimes)
        _ligne(f, f"Doublons exacts dans le dataset consolide : {int(data.duplicated().sum())}")
        _ligne(f, "  (conserves : voir cahier des charges — ne pas supprimer automatiquement)")
        _ligne(f, "")

        # Caracteristiques constantes (inutiles pour le modele)
        constantes = [c for c in NUMERIC_FEATURES if data[c].nunique(dropna=True) <= 1]
        _ligne(f, f"Caracteristiques numeriques constantes : {constantes or 'aucune'}")

        # Correlations fortes (information redondante)
        corr = data[NUMERIC_FEATURES].corr().abs()
        paires = []
        for i in range(len(NUMERIC_FEATURES)):
            for j in range(i + 1, len(NUMERIC_FEATURES)):
                v = corr.iloc[i, j]
                if v >= 0.95:
                    paires.append((NUMERIC_FEATURES[i], NUMERIC_FEATURES[j], round(v, 3)))
        _ligne(f, f"Paires tres correlees (|r| >= 0.95) : {paires or 'aucune'}")
        _ligne(f, "")

        # Avertissements sur les classes rares
        rares = [c for c, n in rep.items() if n < 10]
        if rares:
            _ligne(f, f"[AVERTISSEMENT] Classes a faible effectif (< 10) : {rares}")
            _ligne(f, "  La validation sera fragile pour ces classes. A signaler dans le rapport.")

        data.to_csv(SORTIE, index=False)
        _ligne(f, "")
        _ligne(f, f"Dataset de reference ecrit : {os.path.relpath(SORTIE, RACINE)}")

    print(f"\nAudit termine. Rapport : {os.path.relpath(RAPPORT, RACINE)}")


if __name__ == "__main__":
    main()
