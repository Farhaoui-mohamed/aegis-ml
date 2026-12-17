#!/usr/bin/env bash
# =============================================================================
# AEGIS-ML — Simulation propre pour la demonstration / soutenance.
#
# Deroule un scenario d'attaque realiste en 6 phases, avec des pauses pour que
# le dashboard (ouvert sur le port 8501) se remplisse proprement et raconte une
# histoire : trafic normal -> reconnaissance -> acces -> exploitation -> DoS.
#
# A lancer depuis la racine du depot, avec la pile deja demarree
# (docker compose up -d) ET le dashboard ouvert dans le navigateur.
#   bash demo.sh
# =============================================================================
set -u
E="docker compose exec -T"

titre() { echo; echo "=============================================================="; \
          echo ">>> $1"; echo "=============================================================="; }
reset_ips() { $E aegis-engine nft flush set inet aegis bloquees >/dev/null 2>&1 || true; }

titre "PHASE 0 — Remise a zero (pare-feu + alertes)"
reset_ips
$E aegis-engine sh -c "echo -n > /runtime/alerts.json" 2>/dev/null || true
echo "Etat reinitialise. Ouvrez le dashboard (port 8501) et gardez-le ouvert."
sleep 3

titre "PHASE 1 — Trafic legitime (ligne de base)"
$E redteam python attacks/trafic_normal.py
sleep 8

titre "PHASE 2 — Reconnaissance : balayage de ports"
reset_ips
$E redteam python attacks/port_scan.py
sleep 10

titre "PHASE 3 — Acces : force brute SSH"
reset_ips
$E redteam python attacks/brute_ssh.py
sleep 10

titre "PHASE 4 — Exploitation : injections Web (SQLi / XSS)"
reset_ips
$E redteam python attacks/web_inject.py
sleep 10

titre "PHASE 5 — Deni de service : SYN flood (debit plafonne)"
reset_ips
$E redteam python attacks/syn_flood.py
sleep 10

titre "PHASE 6 — Preuve de la reponse IPS"
echo "On relance un scan SANS remise a zero : l'attaquant est maintenant bloque."
$E redteam python attacks/port_scan.py
echo
echo "Resultat attendu : 'Ports ouverts : []' (paquets rejetes par le pare-feu)."

titre "Attente de la fermeture des flux par Suricata (~60 s)"
sleep 60

echo
echo "Termine. Le dashboard (port 8501) montre maintenant les 4 familles"
echo "d'attaques classees par l'IA, la chronologie, MITRE ATT&CK et les blocages."
