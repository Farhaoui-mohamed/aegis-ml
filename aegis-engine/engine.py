"""
AEGIS-ML — Bloc 5 — Moteur de detection temps reel.

Lit le flux eve.json de Suricata, calcule les 20 caracteristiques via le module
PARTAGE feature_extractor, interroge le modele de deploiement via le contrat
model_predictor.predict_flow(), calcule un score de risque, associe une technique
MITRE ATT&CK, puis journalise l'alerte dans runtime/alerts.json.

La REPONSE (blocage nftables, WAF, honeypot) est le Bloc 6 : ici on se contente
d'un point d'extension `appliquer_reponse` laisse vide, pour garder ce module
purement defensif et testable seul.

Usage (dans le conteneur aegis-engine) :
    python engine.py
"""
from __future__ import annotations

import collections
import json
import os
import time

from feature_extractor import FlowFeatureBuilder
from model_predictor import predict_flow, ErreurPrediction

EVE = os.environ.get("AEGIS_EVE", "/var/log/suricata/eve.json")
ALERTS = os.environ.get("AEGIS_ALERTS", "/runtime/alerts.json")

# Correspondance classe -> technique MITRE ATT&CK.
MITRE = {
    "PortScan": "T1046 (Network Service Discovery)",
    "DoS": "T1499.001 (Endpoint DoS: OS Exhaustion Flood)",
    "BruteForce": "T1110 (Brute Force)",
    "WebAttack": "T1190 (Exploit Public-Facing Application)",
    "Normal": "-",
}
LAB_SUBNET = "172.30.0."

def _pertinent(evt: dict) -> bool:
    """Ne garde que le trafic IPv4 du laboratoire, avec un port de service reel.
    Ecarte le bruit de fond IPv6 (voisinage, multicast) qui cause des faux positifs."""
    src = evt.get("src_ip", "")
    dst = evt.get("dest_ip", "")
    if ":" in src or ":" in dst:          # adresses IPv6 -> bruit, ignore
        return False
    if int(evt.get("dest_port", 0) or 0) == 0:   # pas de port de service reel
        return False
    if LAB_SUBNET not in src and LAB_SUBNET not in dst:  # hors labo
        return False
    return True

# Seuil de confiance en dessous duquel on n'ouvre pas d'alerte ferme.
SEUIL_CONFIANCE = 0.50

# Compteur d'evenements suspects par IP (repetition -> score de risque).
_historique = collections.defaultdict(int)


def score_risque(confidence: float, src_ip: str, classe: str) -> float:
    """Combine la confiance du modele et la repetition des alertes par IP."""
    if classe != "Normal":
        _historique[src_ip] += 1
    bonus_repetition = min(_historique[src_ip] / 10.0, 0.30)  # jusqu'a +0.30
    return round(min(confidence + bonus_repetition, 1.0), 3)


def ecrire_alerte(alerte: dict):
    os.makedirs(os.path.dirname(ALERTS), exist_ok=True)
    with open(ALERTS, "a") as f:
        f.write(json.dumps(alerte, ensure_ascii=False) + "\n")


def appliquer_reponse(src_ip: str, classe: str, score: float):
    """Point d'extension du Bloc 6 (reponse IPS graduee). Vide ici."""
    return


def suivre(path: str):
    """Suit le fichier comme `tail -f` : attend sa creation puis lit les ajouts."""
    while not os.path.exists(path):
        print(f"[engine] en attente de {path} ...")
        time.sleep(2)
    with open(path) as f:
        f.seek(0, os.SEEK_END)
        while True:
            ligne = f.readline()
            if not ligne:
                time.sleep(0.5)
                continue
            yield ligne


def traiter_evenement(evt: dict, builder: FlowFeatureBuilder):
    """Classe un evenement flow et retourne l'alerte, ou None si trafic normal."""
    if evt.get("event_type") != "flow":
        return None
    if not _pertinent(evt):
        return None

    feats = builder.build(evt)
    try:
        resultat = predict_flow(feats)
    except ErreurPrediction as exc:
        print(f"[engine] prediction impossible : {exc}")
        return None

    classe = resultat["prediction"]
    confidence = resultat["confidence"]
    if classe == "Normal" or confidence < SEUIL_CONFIANCE:
        return None

    src = evt.get("src_ip", "?")
    score = score_risque(confidence, src, classe)
    return {
        "horodatage": evt.get("timestamp", ""),
        "source": src,
        "destination": evt.get("dest_ip", ""),
        "port": feats["port_dest"],
        "classe": classe,
        "confiance": confidence,
        "score_risque": score,
        "mitre": MITRE.get(classe, "-"),
        "probabilites": resultat["probabilities"],
    }


def main():
    print("[engine] AEGIS-ML — moteur de detection demarre.")
    builder = FlowFeatureBuilder()
    for ligne in suivre(EVE):
        try:
            evt = json.loads(ligne)
        except json.JSONDecodeError:
            continue
        alerte = traiter_evenement(evt, builder)
        if alerte is None:
            continue
        ecrire_alerte(alerte)
        print(f"[ALERTE] {alerte['source']} -> {alerte['classe']} "
              f"(score {alerte['score_risque']}, {alerte['mitre']})")
        appliquer_reponse(alerte["source"], alerte["classe"], alerte["score_risque"])


if __name__ == "__main__":
    main()
