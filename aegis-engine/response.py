"""AEGIS-ML — Bloc 6 — Reponse IPS graduee (blocage nftables reversible)."""
from __future__ import annotations
import subprocess

LISTE_BLANCHE = {"172.30.0.1", "127.0.0.1"}   # passerelle, local : jamais bloquer
ACTIONS = "/runtime/actions.log"
SEUIL_BLOCAGE = 0.85
DUREE_BLOCAGE = "300s"                         # 5 min, expiration automatique


def _nft(cmd):
    subprocess.run(["nft"] + cmd.split(), capture_output=True, text=True)


def init_firewall():
    """Cree la table, un set a expiration et la regle de blocage."""
    _nft("add table inet aegis")
    _nft("add set inet aegis bloquees { type ipv4_addr ; flags timeout ; }")
    _nft("add chain inet aegis entree { type filter hook input priority 0 ; policy accept ; }")
    _nft("add rule inet aegis entree ip saddr @bloquees drop")
    print("[response] Pare-feu nftables initialise.")


def _journal(ip, classe, score, action):
    try:
        with open(ACTIONS, "a") as f:
            f.write(f"{ip};{classe};{score:.2f};{action}\n")
    except OSError:
        pass


def appliquer_reponse(src_ip, classe, score):
    """Reponse graduee selon le score de risque."""
    if src_ip in LISTE_BLANCHE:
        return
    if classe == "WebAttack":
        # Les injections Web sont bloquees par le WAF (403) cote application.
        _journal(src_ip, classe, score, "WAF-403 (application)")
        return
    if score >= SEUIL_BLOCAGE:
        _nft(f"add element inet aegis bloquees {{ {src_ip} timeout {DUREE_BLOCAGE} }}")
        _journal(src_ip, classe, score, f"BLOCAGE {DUREE_BLOCAGE}")
        print(f"[response] {src_ip} BLOQUE {DUREE_BLOCAGE} ({classe}, score {score:.2f})")
    elif score >= 0.65:
        _journal(src_ip, classe, score, "surveillance")
