"""Moteur AEGIS-ML (squelette semaine 1).
Role final : lire eve.json, extraire les caracteristiques par fenetre glissante,
interroger les modeles (RF/XGBoost/Isolation Forest + WAF NLP), calculer un score
de risque, expliquer l'alerte (SHAP) et appliquer la reponse graduee via nftables.

Semaine 1 : on se contente de LIRE le flux Suricata et d'afficher les alertes,
pour prouver que la chaine target -> suricata -> engine fonctionne."""
import json
import time
import os

EVE_PATH = "/var/log/suricata/eve.json"

def follow(path):
    """Suit le fichier comme 'tail -f' : attend qu'il existe puis lit les nouvelles lignes."""
    while not os.path.exists(path):
        print(f"[engine] en attente de {path} ...")
        time.sleep(2)
    with open(path, "r") as f:
        f.seek(0, os.SEEK_END)
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line

def main():
    print("[engine] AEGIS-ML demarre. Lecture des evenements Suricata...")
    for line in follow(EVE_PATH):
        try:
            evt = json.loads(line)
        except json.JSONDecodeError:
            continue
        etype = evt.get("event_type")
        src = evt.get("src_ip", "?")
        if etype == "alert":
            sig = evt.get("alert", {}).get("signature", "")
            print(f"[ALERTE] {src} -> {sig}")
        elif etype == "flow":
            # TODO (semaine 3) : construire le vecteur de caracteristiques et appeler le modele
            pass
        # TODO (semaine 3) : scoring de risque + decision IPS (nftables)

if __name__ == "__main__":
    main()
