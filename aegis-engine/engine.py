"""Moteur AEGIS-ML : lecture Suricata et export des alertes."""
import json
import time
import os

EVE_PATH = "/var/log/suricata/eve.json"
RUNTIME_PATH = "/runtime"
EVENTS_PATH = os.path.join(RUNTIME_PATH, "events.jsonl")


def follow(path):
    """Suit les nouveaux événements du fichier eve.json."""
    while not os.path.exists(path):
        print(f"[engine] En attente de {path} ...")
        time.sleep(2)

    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def save_event(evt):
    """Enregistre une alerte Suricata au format JSONL."""
    alert = evt.get("alert", {})
    severity_number = alert.get("severity")

    severity_map = {
        1: "High",
        2: "Medium",
        3: "Low",
    }

    event = {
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

        # Réservé à l'intégration du modèle IA
        "prediction": None,
        "risk_score": None,
        "explanation": None,
        "mitre_attack": None,
    }

    os.makedirs(RUNTIME_PATH, exist_ok=True)

    with open(EVENTS_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(event, ensure_ascii=False) + "\n")
        f.flush()

    return event


def main():
    print("[engine] AEGIS-ML demarre.")
    print(f"[engine] Lecture : {EVE_PATH}")
    print(f"[engine] Export : {EVENTS_PATH}")

    for line in follow(EVE_PATH):
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue

        if evt.get("event_type") == "alert":
            event = save_event(evt)
            print(
                f"[ALERTE] {event['source']} -> "
                f"{event['signature']} | "
                f"Exportée dans runtime"
            )

        elif evt.get("event_type") == "flow":
            # TODO : extraction des caractéristiques et prédiction IA
            pass


if __name__ == "__main__":
    main()
