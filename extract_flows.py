"""Extrait les flux de eve.json avec des caracteristiques enrichies.
Usage : python extract_flows.py NOM_ETIQUETTE fichier_sortie.csv"""
import json, csv, sys, subprocess

LABEL = sys.argv[1]
SORTIE = sys.argv[2]

CHAMPS = ["duree_ms", "pkts_envoyes", "pkts_recus", "octets_envoyes", "octets_recus",
          "debit_octets", "debit_pkts", "taille_moy_envoi", "taille_moy_recu",
          "port_dest", "label"]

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
    pe = flow.get("pkts_toserver", 0)
    pr = flow.get("pkts_toclient", 0)
    oe = flow.get("bytes_toserver", 0)
    orc = flow.get("bytes_toclient", 0)
    # duree en millisecondes a partir de start/end
    duree_ms = 0
    try:
        from datetime import datetime
        fmt = "%Y-%m-%dT%H:%M:%S.%f%z"
        d = datetime.strptime(flow["start"], fmt)
        f = datetime.strptime(flow["end"], fmt)
        duree_ms = (f - d).total_seconds() * 1000
    except Exception:
        pass
    secs = max(duree_ms / 1000.0, 0.001)
    lignes.append({
        "duree_ms": round(duree_ms, 2),
        "pkts_envoyes": pe,
        "pkts_recus": pr,
        "octets_envoyes": oe,
        "octets_recus": orc,
        "debit_octets": round((oe + orc) / secs, 2),
        "debit_pkts": round((pe + pr) / secs, 2),
        "taille_moy_envoi": round(oe / pe, 2) if pe else 0,
        "taille_moy_recu": round(orc / pr, 2) if pr else 0,
        "port_dest": e.get("dest_port", 0),
        "label": LABEL,
    })

with open(SORTIE, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=CHAMPS)
    w.writeheader()
    w.writerows(lignes)
print(f"{len(lignes)} flux '{LABEL}' ecrits dans {SORTIE}")
