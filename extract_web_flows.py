"""Extrait les flux ayant déclenché une alerte Web Suricata."""

import csv
import json
import subprocess
from datetime import datetime
from pathlib import Path

SOURCE_IP = "172.30.0.2"
TARGET_IP = "172.30.0.10"

WEB_SIDS = {1000002, 1000003, 1000004}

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
    return datetime.fromisoformat(
        value.replace("Z", "+00:00")
    ).timestamp()


def main():
    result = subprocess.run(
        [
            "docker", "compose", "exec", "-T",
            "suricata", "cat", "/var/log/suricata/eve.json"
        ],
        capture_output=True,
        text=True,
        check=True
    )

    events = []

    for line in result.stdout.splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue

    # Identifier les flux ayant déclenché une alerte Web.
    alert_ids = set()
    sid_counts = {sid: 0 for sid in WEB_SIDS}

    for event in events:
        if event.get("event_type") != "alert":
            continue

        sid = event.get("alert", {}).get("signature_id")

        if sid not in WEB_SIDS:
            continue

        if event.get("src_ip") != SOURCE_IP:
            continue

        if event.get("dest_ip") != TARGET_IP:
            continue

        flow_id = event.get("flow_id")

        if flow_id is not None:
            alert_ids.add(flow_id)
            sid_counts[sid] += 1

    # Récupérer tous les flux entre RedTeam et la cible.
    all_flows = []

    for event in events:
        if event.get("event_type") != "flow":
            continue

        if event.get("src_ip") != SOURCE_IP:
            continue

        if event.get("dest_ip") != TARGET_IP:
            continue

        flow = event.get("flow", {})

        try:
            start = timestamp_unix(flow["start"])
            end = timestamp_unix(flow["end"])
        except (KeyError, TypeError, ValueError):
            continue

        all_flows.append({
            "event": event,
            "start": start,
            "end": end
        })

    # Ne retenir que les flux associés aux alertes Web.
    selected = [
        item for item in all_flows
        if item["event"].get("flow_id") in alert_ids
    ]

    rows = []

    for item in selected:
        event = item["event"]
        flow = event.get("flow", {})
        tcp = event.get("tcp", {})

        pe = flow.get("pkts_toserver", 0) or 0
        pr = flow.get("pkts_toclient", 0) or 0
        oe = flow.get("bytes_toserver", 0) or 0
        oc = flow.get("bytes_toclient", 0) or 0

        duration_ms = max(0, (item["end"] - item["start"]) * 1000)
        seconds = max(duration_ms / 1000, 0.001)

        # Contexte temporel calculé sur tous les flux du laboratoire.
        t = item["start"]
        window = [
            other for other in all_flows
            if t - 1 < other["start"] <= t
        ]

        rows.append({
            "duree_ms": round(duration_ms, 2),
            "pkts_envoyes": pe,
            "pkts_recus": pr,
            "octets_envoyes": oe,
            "octets_recus": oc,
            "debit_octets": round((oe + oc) / seconds, 2),
            "debit_pkts": round((pe + pr) / seconds, 2),
            "taille_moy_envoi": round(oe / pe, 2) if pe else 0,
            "taille_moy_recu": round(oc / pr, 2) if pr else 0,
            "port_dest": event.get("dest_port", 0),
            "tcp_syn": int(bool(tcp.get("syn", False))),
            "tcp_rst": int(bool(tcp.get("rst", False))),
            "tcp_fin": int(bool(tcp.get("fin", False))),
            "tcp_psh": int(bool(tcp.get("psh", False))),
            "tcp_ack": int(bool(tcp.get("ack", False))),
            "app_proto": event.get("app_proto") or "unknown",
            "flow_state": flow.get("state") or "unknown",
            "connexions_1s": len(window),
            "syn_1s": sum(
                int(bool(other["event"].get("tcp", {}).get("syn", False)))
                for other in window
            ),
            "ports_uniques_1s": len({
                other["event"].get("dest_port", 0)
                for other in window
            }),
            "label": "WebAttack"
        })

    output = Path("data/part_web_nouveau.csv")
    output.parent.mkdir(parents=True, exist_ok=True)

    with output.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=CHAMPS)
        writer.writeheader()
        writer.writerows(rows)

    print("========== EXTRACTION WEB ==========")
    print("Alertes par SID :")
    for sid, count in sorted(sid_counts.items()):
        print(f"  SID {sid} : {count}")

    print("Flow ID distincts :", len(alert_ids))
    print("Flux correspondants :", len(selected))
    print("Lignes extraites :", len(rows))
    print("Colonnes :", len(CHAMPS))
    print("Fichier :", output)


if __name__ == "__main__":
    main()
