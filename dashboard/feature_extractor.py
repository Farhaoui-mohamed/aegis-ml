"""
AEGIS-ML — Bloc 5 — Extraction partagee des caracteristiques.

C'est le COEUR de la coherence du systeme : cette classe calcule les 20
caracteristiques a partir des evenements `flow` de Suricata (eve.json).

Elle est destinee a etre utilisee des DEUX cotes :
  - hors ligne, pour reconstruire un dataset (meme logique que extract_flows.py) ;
  - en ligne, dans le moteur temps reel (engine.py).

Garantir que les deux cotes utilisent CE module, et uniquement lui, elimine tout
ecart entre les donnees d'entrainement et les donnees d'inference.

Les trois caracteristiques de fenetre glissante (connexions_1s, syn_1s,
ports_uniques_1s) sont statefulles : elles dependent des flux recents de la
meme source. La classe maintient donc une fenetre d'1 seconde par IP source.

Rappel de coherence (cahier des charges) :
    syn_1s = nombre de FLUX portant un indicateur SYN dans la fenetre d'1 s,
    et non le nombre de paquets SYN.
"""
from __future__ import annotations

import collections
from datetime import datetime, timezone

# Ordre canonique identique a scripts/aegis_schema.py — ne pas diverger.
FEATURES = [
    "duree_ms", "pkts_envoyes", "pkts_recus", "octets_envoyes", "octets_recus",
    "debit_octets", "debit_pkts", "taille_moy_envoi", "taille_moy_recu",
    "port_dest", "tcp_syn", "tcp_rst", "tcp_fin", "tcp_psh", "tcp_ack",
    "app_proto", "flow_state", "connexions_1s", "syn_1s", "ports_uniques_1s",
]

FENETRE_SECONDES = 1.0


def _parse_ts(valeur: str) -> datetime:
    """Analyse un horodatage Suricata (ISO 8601 avec fuseau)."""
    if not valeur:
        return datetime.now(timezone.utc)
    try:
        # Suricata : 2024-01-01T12:00:00.123456+0000
        return datetime.strptime(valeur, "%Y-%m-%dT%H:%M:%S.%f%z")
    except ValueError:
        try:
            return datetime.fromisoformat(valeur)
        except ValueError:
            return datetime.now(timezone.utc)


class FlowFeatureBuilder:
    """Transforme un evenement `flow` eve.json en vecteur de 20 caracteristiques.

    Utilisation :
        builder = FlowFeatureBuilder()
        for evt in evenements_flow_dans_l_ordre_temporel:
            feats = builder.build(evt)   # dict pret pour predict_flow()
    """

    def __init__(self):
        # Par IP source : file des (instant, port_dest, avait_syn) de la fenetre.
        self._fenetre = collections.defaultdict(collections.deque)

    # ---- fenetre glissante -------------------------------------------------
    def _maj_fenetre(self, src_ip, instant, port_dest, avait_syn):
        file = self._fenetre[src_ip]
        file.append((instant, port_dest, avait_syn))
        limite = instant - FENETRE_SECONDES
        while file and file[0][0] < limite:
            file.popleft()
        connexions = len(file)
        syn = sum(1 for (_, _, s) in file if s)
        ports = len({p for (_, p, _) in file})
        return connexions, syn, ports

    # ---- extraction --------------------------------------------------------
    @staticmethod
    def _flags(flow_tcp):
        """Indicateurs TCP agreges du flux (1 si present, sinon 0)."""
        if not flow_tcp:
            return dict(syn=0, rst=0, fin=0, psh=0, ack=0)
        return {
            "syn": int(bool(flow_tcp.get("syn"))),
            "rst": int(bool(flow_tcp.get("rst"))),
            "fin": int(bool(flow_tcp.get("fin"))),
            "psh": int(bool(flow_tcp.get("psh"))),
            "ack": int(bool(flow_tcp.get("ack"))),
        }

    def build(self, evt: dict) -> dict:
        """Construit le dict des 20 caracteristiques pour un evenement flow."""
        flow = evt.get("flow", {})
        pe = int(flow.get("pkts_toserver", 0))
        pr = int(flow.get("pkts_toclient", 0))
        oe = int(flow.get("bytes_toserver", 0))
        orc = int(flow.get("bytes_toclient", 0))

        debut = _parse_ts(flow.get("start", evt.get("timestamp", "")))
        fin = _parse_ts(flow.get("end", evt.get("timestamp", "")))
        duree_ms = max((fin - debut).total_seconds() * 1000.0, 0.0)
        secs = max(duree_ms / 1000.0, 0.001)

        src_ip = evt.get("src_ip", "?")
        port_dest = int(evt.get("dest_port", 0) or 0)
        flags = self._flags(flow.get("tcp") or evt.get("tcp"))

        instant = fin.timestamp()
        connexions, syn_1s, ports_uniques = self._maj_fenetre(
            src_ip, instant, port_dest, bool(flags["syn"]))

        return {
            "duree_ms": round(duree_ms, 2),
            "pkts_envoyes": pe,
            "pkts_recus": pr,
            "octets_envoyes": oe,
            "octets_recus": orc,
            "debit_octets": round((oe + orc) / secs, 2),
            "debit_pkts": round((pe + pr) / secs, 2),
            "taille_moy_envoi": round(oe / pe, 2) if pe else 0.0,
            "taille_moy_recu": round(orc / pr, 2) if pr else 0.0,
            "port_dest": port_dest,
            "tcp_syn": flags["syn"],
            "tcp_rst": flags["rst"],
            "tcp_fin": flags["fin"],
            "tcp_psh": flags["psh"],
            "tcp_ack": flags["ack"],
            "app_proto": evt.get("app_proto", "unknown") or "unknown",
            "flow_state": flow.get("state", "unknown") or "unknown",
            "connexions_1s": connexions,
            "syn_1s": syn_1s,
            "ports_uniques_1s": ports_uniques,
        }
