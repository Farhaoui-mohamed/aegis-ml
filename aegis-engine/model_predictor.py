"""
AEGIS-ML — Block 4 — Etape 8 : module d'integration dans le moteur AEGIS.

Contrat d'interface STABLE pour aegis-engine/engine.py :

    from model_predictor import predict_flow
    resultat = predict_flow(caracteristiques)   # dict des 20 caracteristiques

Retour :
    {
        "prediction": "WebAttack",
        "confidence": 0.92,
        "probabilities": {"Normal": 0.01, "DoS": 0.01, "PortScan": 0.02,
                          "BruteForce": 0.04, "WebAttack": 0.92}
    }

Regles (cahier des charges) :
  - le modele est charge UNE SEULE fois (au premier appel) ;
  - les 20 caracteristiques doivent toutes etre presentes ;
  - l'ordre des caracteristiques suit model_metadata.json ;
  - en cas d'entree invalide, on leve une erreur explicite — JAMAIS de
    prediction fictive silencieuse.
"""
from __future__ import annotations

import json
import os
from typing import Dict

import joblib
import pandas as pd

_DOSSIER = os.path.dirname(os.path.abspath(__file__))
_RACINE = os.path.dirname(_DOSSIER)
_MODELE = os.path.join(_RACINE, "models", "lab", "lab_model.joblib")
_METADATA = os.path.join(_RACINE, "models", "lab", "model_metadata.json")

_modele = None          # chargement paresseux, une seule fois
_caracteristiques = None
_classes = None


class ErreurPrediction(Exception):
    """Entree incompatible ou modele indisponible."""


def _charger():
    """Charge le modele et les metadonnees une seule fois."""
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


def predict_flow(features: Dict) -> Dict:
    """Classifie un flux. `features` : dict des 20 caracteristiques.

    Leve ErreurPrediction si une caracteristique manque ou si l'entree est
    invalide. Ne retourne jamais une prediction inventee.
    """
    _charger()

    if not isinstance(features, dict):
        raise ErreurPrediction("features doit etre un dictionnaire.")

    manquantes = [c for c in _caracteristiques if c not in features]
    if manquantes:
        raise ErreurPrediction(f"Caracteristiques manquantes : {manquantes}")

    # Construction d'une ligne dans l'ORDRE exact attendu par le modele.
    ligne = pd.DataFrame([[features[c] for c in _caracteristiques]],
                         columns=_caracteristiques)

    try:
        proba = _modele.predict_proba(ligne)[0]
    except Exception as exc:
        raise ErreurPrediction(f"Echec de la prediction : {exc}") from exc

    classes_modele = list(_modele.classes_)
    probabilites = {classe: round(float(p), 4)
                    for classe, p in zip(classes_modele, proba)}
    i = int(proba.argmax())
    return {
        "prediction": classes_modele[i],
        "confidence": round(float(proba[i]), 4),
        "probabilities": probabilites,
    }


if __name__ == "__main__":
    # Petit essai manuel : remplit les 20 caracteristiques avec des zeros.
    _charger()
    exemple = {c: 0 for c in _caracteristiques}
    exemple.update({"app_proto": "http", "flow_state": "established", "port_dest": 5000})
    print(json.dumps(predict_flow(exemple), indent=2, ensure_ascii=False))
