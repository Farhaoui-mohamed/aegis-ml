#!/usr/bin/env bash
# AEGIS-ML — remise a zero propre avant une demo / un test.
# Ordre important : on vide les VERDICTS persistants AVANT de purger le pare-feu,
# sinon le moteur re-bloque dans les 5 s (il sonde alerts.json en continu).
set -u
[ -f docker-compose.yml ] || { echo "Lance-moi a la racine du repo aegis-ml."; exit 1; }

echo "[reset] 1/4  capteur Suricata (eve.json)"
docker compose exec -T suricata sh -c "echo -n > /var/log/suricata/eve.json" 2>/dev/null || true

echo "[reset] 2/4  verdicts IA persistants (alerts.json, actions.log, uptime.jsonl)"
docker compose exec -T aegis-engine sh -c ": > /runtime/alerts.json; : > /runtime/actions.log; : > /runtime/uptime.jsonl" 2>/dev/null || true

echo "[reset] 3/4  pare-feu (IP bloquees / limitees)"
docker compose exec -T aegis-engine sh -c "nft flush set inet aegis bloquees 2>/dev/null; nft flush set inet aegis limitees 2>/dev/null" || true

echo "[reset] 4/4  verification :"
docker compose exec -T aegis-engine nft list set inet aegis bloquees 2>/dev/null

echo "[reset] OK - etat propre, le service est de nouveau joignable depuis redteam."
