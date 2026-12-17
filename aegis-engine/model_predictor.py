"""AEGIS-ML — Block 4 — Contrat d'inference pour le moteur."""
from __future__ import annotations
import json, os
import joblib
import pandas as pd

_DOSSIER = os.path.dirname(os.path.abspath(__file__))
_RACINE = os.path.dirname(_DOSSIER)
_MODELE = os.path.join(_RACINE, "models", "lab_model.joblib")
_METADATA = os.path.join(_RACINE, "models", "model_metadata.json")

_modele = None
_caracteristiques = None
_classes = None


class ErreurPrediction(Exception):
    pass


def _charger():
    global _modele, _caracteristiques, _classes
    if _modele is not None:
        return
    if not os.path.exists(_MODELE) or not os.path.exists(_METADATA):
        raise ErreurPrediction(
            f"Modele ou metadonnees introuvables ({_MODELE}). "
            "Entrainez d'abord le modele (scripts/train.py).")
    meta = json.load(open(_METADATA))
    _modele = joblib.load(_MODELE)
    _caracteristiques = list(meta["caracteristiques_entree"])
    _classes = list(meta["classes"])


def predict_flow(features):
    _charger()
    if not isinstance(features, dict):
        raise ErreurPrediction("features doit etre un dictionnaire.")
    manquantes = [c for c in _caracteristiques if c not in features]
    if manquantes:
        raise ErreurPrediction(f"Caracteristiques manquantes : {manquantes}")
    ligne = pd.DataFrame([[features[c] for c in _caracteristiques]],
                         columns=_caracteristiques)
    try:
        proba = _modele.predict_proba(ligne)[0]
    except Exception as exc:
        raise ErreurPrediction(f"Echec de la prediction : {exc}") from exc
    classes_modele = list(_modele.classes_)
    probabilites = {c: round(float(p), 4) for c, p in zip(classes_modele, proba)}
    i = int(proba.argmax())
    return {
        "prediction": classes_modele[i],
        "confidence": round(float(proba[i]), 4),
        "probabilities": probabilites,
    }