"""
AEGIS-ML — Detection par IA (executee DANS le dashboard) — version vectorisee.

Suricata = capteur (eve.json). Ce module fait travailler l'IA :
  - classification supervisee des flux (ExtraTrees) ;
  - detection d'anomalies non supervisee (Isolation Forest, approche zero-day) :
    une anomalie augmente le score de risque mais ne declenche pas seule un blocage,
    et un flux juge normal mais atypique est signale comme « Anomalie ».

Classification faite EN UN SEUL appel au modele sur tout le lot (rapide).
"""
from __future__ import annotations

import collections
import json
import os

import pandas as pd

from feature_extractor import FlowFeatureBuilder
import model_predictor as mp
import explainer

MAX_EXPLICATIONS = 60          # top-3 SHAP calcule pour les N alertes les plus recentes

LAB_SUBNET = "172.30.0."
SEUIL_CONFIANCE = 0.50
LIMITE_DEFAUT = 2000
BONUS_ANOMALIE = 0.08          # ajout au score d'une attaque confirmee aussi anormale
SCORE_ANOMALIE_SEULE = 0.55    # flux "Normal" mais atypique : alerte sans blocage

MITRE = {
    "PortScan": "T1046 (Network Service Discovery)",
    "DoS": "T1499.001 (Endpoint DoS: OS Exhaustion Flood)",
    "BruteForce": "T1110 (Brute Force)",
    "WebAttack": "T1190 (Exploit Public-Facing Application)",
    "Anomalie": "Détection non supervisée (comportement inconnu / zero-day)",
    "Normal": "-",
}

_anomaly_model = None
_anomaly_charge = False


def _pertinent(evt: dict) -> bool:
    src = evt.get("src_ip", "")
    dst = evt.get("dest_ip", "")
    if ":" in src or ":" in dst:
        return False
    if int(evt.get("dest_port", 0) or 0) == 0:
        return False
    if LAB_SUBNET not in src and LAB_SUBNET not in dst:
        return False
    return True


def info_modele() -> dict:
    chemin = os.path.join(os.path.dirname(mp._MODELE), "model_metadata.json") \
        if hasattr(mp, "_MODELE") else "/models/model_metadata.json"
    try:
        return json.load(open(chemin))
    except Exception:
        return {}


def _charger_anomalie():
    """Charge le detecteur d'anomalies une seule fois (optionnel)."""
    global _anomaly_model, _anomaly_charge
    if _anomaly_charge:
        return
    _anomaly_charge = True
    chemin = os.path.join(os.path.dirname(mp._MODELE), "anomaly_model.joblib") \
        if hasattr(mp, "_MODELE") else "/models/anomaly_model.joblib"
    try:
        import joblib
        if os.path.exists(chemin):
            _anomaly_model = joblib.load(chemin)
    except Exception:
        _anomaly_model = None


def detecter(eve_path: str, limite: int = LIMITE_DEFAUT):
    """Lit eve.json, classe les flux (supervise + anomalie), retourne (alertes, nb_flux)."""
    mp._charger()
    _charger_anomalie()
    model = mp._modele
    colonnes = mp._caracteristiques
    builder = FlowFeatureBuilder()

    if not os.path.exists(eve_path):
        return [], 0
    with open(eve_path) as f:
        lignes = f.readlines()
    if limite:
        lignes = lignes[-limite:]

    rangees, contexte = [], []
    for ligne in lignes:
        ligne = ligne.strip()
        if not ligne:
            continue
        try:
            evt = json.loads(ligne)
        except json.JSONDecodeError:
            continue
        if evt.get("event_type") != "flow" or not _pertinent(evt):
            continue
        feats = builder.build(evt)
        rangees.append([feats[c] for c in colonnes])
        contexte.append((evt, feats))

    nb_flux = len(rangees)
    if nb_flux == 0:
        return [], 0

    X = pd.DataFrame(rangees, columns=colonnes)
    probas = model.predict_proba(X)
    classes_modele = list(model.classes_)

    # Detection d'anomalies (Isolation Forest) : -1 = anomalie, 1 = normal
    if _anomaly_model is not None:
        try:
            anomalies = [p == -1 for p in _anomaly_model.predict(X)]
        except Exception:
            anomalies = [False] * nb_flux
    else:
        anomalies = [False] * nb_flux

    historique = collections.defaultdict(int)
    alertes, indices = [], []
    for idx, ((evt, feats), probs, anom) in enumerate(zip(contexte, probas, anomalies)):
        i = int(probs.argmax())
        classe = classes_modele[i]
        conf = float(probs[i])
        src = evt.get("src_ip", "?")

        if classe == "Normal":
            # Zero-day : flux juge normal mais atypique -> alerte faible, pas de blocage
            if anom:
                alertes.append(_alerte(evt, feats, "Anomalie", conf,
                                       SCORE_ANOMALIE_SEULE, probs, classes_modele, True))
                indices.append(idx)
            continue

        if conf < SEUIL_CONFIANCE:
            continue

        historique[src] += 1
        bonus = min(historique[src] / 10.0, 0.30) + (BONUS_ANOMALIE if anom else 0.0)
        score = round(min(conf + bonus, 1.0), 3)
        alertes.append(_alerte(evt, feats, classe, conf, score, probs, classes_modele, anom))
        indices.append(idx)

    _ajouter_explications(model, X, alertes, indices)
    return alertes, nb_flux


def _ajouter_explications(model, X, alertes, indices):
    """Calcule le top-3 SHAP pour les alertes les plus recentes et l'attache."""
    if not alertes:
        return
    cibles = list(range(len(alertes)))[-MAX_EXPLICATIONS:]
    lignes = [indices[j] for j in cibles]
    classes = [alertes[j]["classe"] for j in cibles]
    try:
        tops = explainer.expliquer(model, X.iloc[lignes], classes)
    except Exception:
        tops = [[] for _ in cibles]
    for j, top in zip(cibles, tops):
        alertes[j]["explication"] = [{"variable": n, "contribution": v} for n, v in top]


def _alerte(evt, feats, classe, conf, score, probs, classes_modele, anom):
    return {
        "horodatage": evt.get("timestamp", ""),
        "source": evt.get("src_ip", "?"),
        "destination": evt.get("dest_ip", ""),
        "port": feats["port_dest"],
        "classe": classe,
        "confiance": round(float(conf), 3),
        "score_risque": round(float(score), 3),
        "anomalie": int(bool(anom)),
        "mitre": MITRE.get(classe, "-"),
        "probabilites": {c: round(float(p), 4) for c, p in zip(classes_modele, probs)},
    }


def ecrire_alertes(path: str, alertes: list):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        for a in alertes:
            f.write(json.dumps(a, ensure_ascii=False) + "\n")
