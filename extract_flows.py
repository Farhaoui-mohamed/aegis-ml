
"""Extrait les flux Suricata d'une capture temporelle précise.

Usage :
python extract_flows.py LABEL sortie.csv DEBUT_UNIX FIN_UNIX
"""
import csv
import json
import sys
import subprocess
from datetime import datetime

SOURCE_IP = "172.30.0.2"
TARGET_IP = "172.30.0.10"

CHAMPS = [
    "duree_ms", "pkts_envoyes", "pkts_recus",
    "octets_envoyes", "octets_recus",
    "debit_octets", "debit_pkts",
    "taille_moy_envoi", "taille_moy_recu",
    "port_dest",
    "tcp_syn", "tcp_rst", "tcp_fin", "tcp_psh", "tcp_ack",
    "app_proto", "flow_state",
    "connexions_1s", "syn_1s", "ports_uniques_1s",
    "label"
]


def timestamp_unix(value):
    """Convertit une date Suricata en timestamp Unix."""
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    ).timestamp()


def main():
    if len(sys.argv) != 5:
        print("Usage: python extract_flows.py LABEL sortie.csv DEBUT FIN")
        sys.exit(1)

    label, sortie = sys.argv[1], sys.argv[2]
    debut, fin = float(sys.argv[3]), float(sys.argv[4])

    if debut >= fin:
        sys.exit("Erreur : le début doit précéder la fin.")

    result = subprocess.run(
        [
            "docker", "compose", "exec", "-T",
            "suricata", "cat", "/var/log/suricata/eve.json"
        ],
        capture_output=True,
        text=True,
        check=True
    )

    lignes = []
    ports = set()

    for ligne in result.stdout.splitlines():
        try:
            event = json.loads(ligne)
        except json.JSONDecodeError:
            continue

        if event.get("event_type") != "flow":
            continue

        if event.get("src_ip") != SOURCE_IP:
            continue

        if event.get("dest_ip") != TARGET_IP:
            continue

        flow = event.get("flow", {})

        try:
            debut_flux = timestamp_unix(flow["start"])
            fin_flux = timestamp_unix(flow["end"])
        except (KeyError, TypeError, ValueError):
            continue

        if debut_flux < debut or fin_flux > fin:
            continue

        pe = flow.get("pkts_toserver", 0)
        pr = flow.get("pkts_toclient", 0)
        oe = flow.get("bytes_toserver", 0)
        orc = flow.get("bytes_toclient", 0)

        duree_ms = max(0, (fin_flux - debut_flux) * 1000)
        secondes = max(duree_ms / 1000, 0.001)

        tcp = event.get("tcp", {})

        lignes.append({
            "duree_ms": round(duree_ms, 2),
            "pkts_envoyes": pe,
            "pkts_recus": pr,
            "octets_envoyes": oe,
            "octets_recus": orc,
            "debit_octets": round((oe + orc) / secondes, 2),
            "debit_pkts": round((pe + pr) / secondes, 2),
            "taille_moy_envoi": round(oe / pe, 2) if pe else 0,
            "taille_moy_recu": round(orc / pr, 2) if pr else 0,
            "port_dest": event.get("dest_port", 0),
            "tcp_syn": int(bool(tcp.get("syn", False))),
            "tcp_rst": int(bool(tcp.get("rst", False))),
            "tcp_fin": int(bool(tcp.get("fin", False))),
            "tcp_psh": int(bool(tcp.get("psh", False))),
            "tcp_ack": int(bool(tcp.get("ack", False))),
            "app_proto": event.get("app_proto") or "unknown",
            "flow_state": flow.get("state") or "unknown",
            "connexions_1s": 0,
            "syn_1s": 0,
            "ports_uniques_1s": 0,
            "_timestamp": debut_flux,
            "_port": event.get("dest_port", 0),
            "_syn": int(bool(tcp.get("syn", False))),
            "label": label
        })

        ports.add(event.get("dest_port", 0))

    for ligne in lignes:
        t = ligne["_timestamp"]
        fenetre = [autre for autre in lignes if t - 1 < autre["_timestamp"] <= t]
        ligne["connexions_1s"] = len(fenetre)
        ligne["syn_1s"] = sum(autre["_syn"] for autre in fenetre)
        ligne["ports_uniques_1s"] = len({autre["_port"] for autre in fenetre})

    for ligne in lignes:
        del ligne["_timestamp"], ligne["_port"], ligne["_syn"]

    with open(sortie, "w", newline="", encoding="utf-8") as fichier:
        writer = csv.DictWriter(fichier, fieldnames=CHAMPS)
        writer.writeheader()
        writer.writerows(lignes)

    print(f"Capture : {label}")
    print(f"Flux retenus : {len(lignes)}")
    print(f"Ports destination : {sorted(ports)}")
    print(f"Fichier : {sortie}")


if __name__ == "__main__":
    main()
