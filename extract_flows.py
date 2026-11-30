"""Extrait les flux de eve.json et leur attribue une etiquette donnee.
Usage : python extract_flows.py NOM_ETIQUETTE fichier_sortie.csv"""
import json
import csv
import sys
import subprocess

LABEL = sys.argv[1]
SORTIE = sys.argv[2]

CHAMPS = ["duree", "pkts_envoyes", "pkts_recus",
          "octets_envoyes", "octets_recus", "port_dest", "label"]

# Recupere eve.json depuis le conteneur suricata
raw = subprocess.run(
    ["docker", "compose", "exec", "-T", "suricata", "cat", "/var/log/suricata/eve.json"],
    capture_output=True, text=True).stdout

lignes = []
for ligne in raw.splitlines():
    try:
        e = json.loads(ligne)
    except json.JSONDecodeError:
        continue
    if e.get("event_type") != "flow":
        continue
    flow = e.get("flow", {})
    lignes.append({
        "duree": flow.get("age", 0),
        "pkts_envoyes": flow.get("pkts_toserver", 0),
        "pkts_recus": flow.get("pkts_toclient", 0),
        "octets_envoyes": flow.get("bytes_toserver", 0),
        "octets_recus": flow.get("bytes_toclient", 0),
        "port_dest": e.get("dest_port", 0),
        "label": LABEL,
    })

with open(SORTIE, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=CHAMPS)
    w.writeheader()
    w.writerows(lignes)
print(f"{len(lignes)} flux '{LABEL}' ecrits dans {SORTIE}")
