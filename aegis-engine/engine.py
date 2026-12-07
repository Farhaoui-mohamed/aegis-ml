"""Moteur AEGIS-ML : alertes Suricata et classification IA des flux."""

import json
import time
import os
from datetime import datetime

from model_predictor import predict_flow, ErreurPrediction

EVE_PATH = "/var/log/suricata/eve.json"
RUNTIME_PATH = "/runtime"
EVENTS_PATH = os.path.join(RUNTIME_PATH, "events.jsonl")

SOURCE_IP = "172.30.0.2"
TARGET_IP = "172.30.0.10"

# Historique des flux clôturés observés, pour les statistiques temporelles.
historique_flux = []


def timestamp_unix(value):
    """Convertit une date Suricata en timestamp Unix."""
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    ).timestamp()


def follow(path):
    """Suit les nouveaux événements du fichier eve.json."""
    while not os.path.exists(path):
        print(f"[engine] En attente de {path} ...")
        time.sleep(2)

    with open(path, "r", encoding="utf-8") as f:
        f.seek(0, os.SEEK_END)

        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def write_event(event):
    """Ajoute un événement au fichier JSONL."""
    os.makedirs(RUNTIME_PATH, exist_ok=True)

    with open(EVENTS_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")
        f.flush()


def save_alert(evt):
    """Conserve le traitement des alertes Suricata."""
    alert = evt.get("alert", {})
    severity_number = alert.get("severity")

    severity_map = {
        1: "High",
        2: "Medium",
        3: "Low",
    }

    event = {
        "event_type": "alert",
        "timestamp": evt.get("timestamp"),
        "source": evt.get("src_ip"),
        "destination": evt.get("dest_ip"),
        "source_port": evt.get("src_port"),
        "destination_port": evt.get("dest_port"),
        "protocol": evt.get("proto"),
        "signature": alert.get("signature"),
        "sid": alert.get("signature_id"),
        "severity": severity_map.get(severity_number, "Unknown"),
        "alert_action": alert.get("action"),
        "prediction": None,
        "risk_score": None,
        "explanation": None,
        "mitre_attack": None,
    }

    write_event(event)
    return event


def extract_features(evt):
    """Construit les 20 caractéristiques selon le contrat du dataset."""

    global historique_flux

    # Même périmètre que l'extraction du dataset.
    if evt.get("src_ip") != SOURCE_IP:
        return None

    if evt.get("dest_ip") != TARGET_IP:
        return None

    flow = evt.get("flow", {})

    # On ne prédit que les flux finalisés.
    if flow.get("state") != "closed":
        return None

    try:
        debut = timestamp_unix(flow["start"])
        fin = timestamp_unix(flow["end"])
    except (KeyError, TypeError, ValueError):
        return None

    pe = flow.get("pkts_toserver", 0)
    pr = flow.get("pkts_toclient", 0)
    oe = flow.get("bytes_toserver", 0)
    orc = flow.get("bytes_toclient", 0)

    duree_ms = max(0, (fin - debut) * 1000)
    secondes = max(duree_ms / 1000, 0.001)

    tcp = evt.get("tcp", {})
    port = evt.get("dest_port", 0) or 0
    syn = int(bool(tcp.get("syn", False)))

    # Historique des flux déjà observés.
    historique_flux.append((debut, port, syn))

    # Même définition de fenêtre que l'extracteur :
    # (timestamp - 1 seconde, timestamp].
    fenetre = [
        item for item in historique_flux
        if debut - 1 < item[0] <= debut
    ]

    connexions_1s = len(fenetre)
    syn_1s = sum(item[2] for item in fenetre)
    ports_uniques_1s = len({item[1] for item in fenetre})

    # Les événements arrivant tardivement peuvent être désordonnés.
    # On conserve les observations encore utiles aux fenêtres suivantes.
    historique_flux = [
        item for item in historique_flux
        if item[0] > debut - 1
    ]

    # Limite de sécurité mémoire.
    if len(historique_flux) > 10000:
        historique_flux = sorted(
            historique_flux, key=lambda item: item[0]
        )[-10000:]

    return {
        "duree_ms": round(duree_ms, 2),
        "pkts_envoyes": pe,
        "pkts_recus": pr,
        "octets_envoyes": oe,
        "octets_recus": orc,
        "debit_octets": round((oe + orc) / secondes, 2),
        "debit_pkts": round((pe + pr) / secondes, 2),
        "taille_moy_envoi": round(oe / pe, 2) if pe else 0,
        "taille_moy_recu": round(orc / pr, 2) if pr else 0,
        "port_dest": port,
        "tcp_syn": syn,
        "tcp_rst": int(bool(tcp.get("rst", False))),
        "tcp_fin": int(bool(tcp.get("fin", False))),
        "tcp_psh": int(bool(tcp.get("psh", False))),
        "tcp_ack": int(bool(tcp.get("ack", False))),
        "app_proto": evt.get("app_proto") or "unknown",
        "flow_state": flow.get("state") or "unknown",
        "connexions_1s": connexions_1s,
        "syn_1s": syn_1s,
        "ports_uniques_1s": ports_uniques_1s,
    }


def save_prediction(evt, features, resultat):
    """Enregistre une prédiction IA comme événement distinct."""
    event = {
        "event_type": "prediction",
        "timestamp": evt.get("timestamp"),
        "source": evt.get("src_ip"),
        "destination": evt.get("dest_ip"),
        "source_port": evt.get("src_port"),
        "destination_port": evt.get("dest_port"),
        "protocol": evt.get("proto"),
        "signature": "Classification IA",
        "severity": None,
        "prediction": resultat["prediction"],
        "confidence": resultat["confidence"],
        "probabilities": resultat["probabilities"],
        "risk_score": None,
        "explanation": (
            "Classification par le modèle léger AEGIS-ML "
            "sur les flux du laboratoire."
        ),
        "temporal_window_mode": "observed_closed_flows",
        "features": features,
    }

    write_event(event)
    return event


def process_flow(evt):
    """Extrait, classe et enregistre un flux éligible."""
    features = extract_features(evt)

    if features is None:
        return

    try:
        resultat = predict_flow(features)
    except ErreurPrediction as exc:
        print(f"[IA] Erreur de prédiction : {exc}")
        return
    except Exception as exc:
        print(f"[IA] Erreur inattendue : {exc}")
        return

    event = save_prediction(evt, features, resultat)

    print(
        f"[IA] {event['source']} -> {event['destination']}:"
        f"{event['destination_port']} | "
        f"{resultat['prediction']} "
        f"(confiance={resultat['confidence']:.2%})"
    )


def main():
    print("[engine] AEGIS-ML démarre.")
    print(f"[engine] Lecture : {EVE_PATH}")
    print(f"[engine] Export : {EVENTS_PATH}")
    print(f"[IA] Modèle laboratoire : {SOURCE_IP} -> {TARGET_IP}")

    for line in follow(EVE_PATH):
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue

        if evt.get("event_type") == "alert":
            event = save_alert(evt)
            print(
                f"[ALERTE] {event['source']} -> "
                f"{event['signature']} | Exportée dans runtime"
            )

        elif evt.get("event_type") == "flow":
            process_flow(evt)


if __name__ == "__main__":
    main()
