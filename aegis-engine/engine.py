"""
AEGIS-ML — Moteur d'APPLICATION (reponse IPS graduee).

L'IA tourne dans le dashboard (ai_detector) : c'est elle qui detecte et ecrit les
verdicts dans runtime/alerts.json. Ce moteur ne fait plus de detection : il LIT
les verdicts de l'IA et applique une reponse PROPORTIONNELLE au risque, car lui
seul partage la pile reseau de la cible (necessaire pour nftables).

Reponse graduee a 3 paliers :
    score >= 0.85            -> BLOCAGE     : drop total, IP bannie 5 min
    0.65 <= score < 0.85     -> LIMITATION  : rate-limit (debit bride), le trafic
                                              legitime passe, l'attaque est etranglee
    score <  0.65            -> SURVEILLANCE: alerte seule, aucune action reseau

Usage (conteneur aegis-engine) :
    python engine.py
"""
from __future__ import annotations

import json
import os
import subprocess
import time

ALERTS = os.environ.get("AEGIS_ALERTS", "/runtime/alerts.json")
ACTIONS = os.environ.get("AEGIS_ACTIONS", "/runtime/actions.log")

LISTE_BLANCHE = {"172.30.0.1", "127.0.0.1"}   # passerelle, local : jamais toucher
SEUIL_BLOCAGE = 0.85
SEUIL_LIMITATION = 0.65
DUREE = "300s"                                  # 5 min, expiration automatique
TAUX_LIMITE = "10/second"                       # debit autorise avant drop
RAFALE = "20 packets"                           # tolerance de rafale
INTERVALLE = 5                                  # secondes entre deux lectures
REJOURNAL = 60                                  # ne pas re-journaliser une IP avant N s


def _nft(cmd):
    subprocess.run(["nft"] + cmd.split(), capture_output=True, text=True)


def init_firewall():
    _nft("delete table inet aegis")   # repart propre (ignore si la table n'existe pas)
    _nft("add table inet aegis")
    _nft("add set inet aegis bloquees { type ipv4_addr ; flags timeout ; }")
    _nft("add set inet aegis limitees { type ipv4_addr ; flags timeout ; }")
    _nft("add chain inet aegis entree { type filter hook input priority 0 ; policy accept ; }")
    # Ordre important : le blocage total prime sur la limitation.
    _nft("add rule inet aegis entree ip saddr @bloquees drop")
    # Limitation per-IP : chaque source a son propre quota (meter), le trafic sous le
    # seuil passe, l'exces est jete.
    _nft(f"add rule inet aegis entree ip saddr @limitees meter aegis_rl "
         f"{{ ip saddr limit rate over {TAUX_LIMITE} burst {RAFALE} }} drop")
    print("[engine] Pare-feu nftables initialise (blocage + limitation per-IP).")


def _journal(ip, classe, score, action):
    try:
        with open(ACTIONS, "a") as f:
            f.write(f"{ip};{classe};{score:.2f};{action}\n")
    except OSError:
        pass


def lire_verdicts(path):
    """Retourne, par IP, (score max, classe au score max) depuis alerts.json."""
    parip = {}
    if not os.path.exists(path):
        return parip
    with open(path) as f:
        for ligne in f:
            ligne = ligne.strip()
            if not ligne:
                continue
            try:
                a = json.loads(ligne)
            except json.JSONDecodeError:
                continue
            ip = a.get("source")
            s = float(a.get("score_risque", 0))
            if ip and (ip not in parip or s > parip[ip][0]):
                parip[ip] = (s, a.get("classe", "?"))
    return parip


def appliquer(ip, score, classe, dernier_journal, maintenant):
    """Applique le palier correspondant au score et journalise (anti-spam)."""
    if score >= SEUIL_BLOCAGE:
        # Escalade : on bannit et on retire l'IP de la limitation si elle y etait.
        _nft(f"add element inet aegis bloquees {{ {ip} timeout {DUREE} }}")
        _nft(f"delete element inet aegis limitees {{ {ip} }}")
        action, etiquette = f"BLOCAGE {DUREE}", f"BLOQUE {DUREE}"
    elif score >= SEUIL_LIMITATION:
        _nft(f"add element inet aegis limitees {{ {ip} timeout {DUREE} }}")
        action, etiquette = f"LIMITATION {TAUX_LIMITE}", f"LIMITE a {TAUX_LIMITE}"
    else:
        return  # surveillance : aucune action reseau

    if ip not in dernier_journal or maintenant - dernier_journal[ip] > REJOURNAL:
        _journal(ip, classe, score, action)
        print(f"[engine] {ip} {etiquette} ({classe}, score {score:.2f})")
        dernier_journal[ip] = maintenant


def main():
    print("[engine] AEGIS-ML — moteur d'application (reponse IPS graduee) demarre.")
    init_firewall()
    dernier_journal = {}          # ip -> horodatage du dernier journal
    while True:
        verdicts = lire_verdicts(ALERTS)
        maintenant = time.time()
        for ip, (score, classe) in verdicts.items():
            if ip in LISTE_BLANCHE:
                continue
            appliquer(ip, score, classe, dernier_journal, maintenant)
        time.sleep(INTERVALLE)


if __name__ == "__main__":
    main()
