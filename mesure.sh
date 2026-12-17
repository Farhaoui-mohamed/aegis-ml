#!/usr/bin/env bash
# Mesure MTTD et MTTR pour une attaque. Usage : bash mesure.sh <script_attaque>
set -u
ATT="${1:-port_scan.py}"
E="docker compose exec -T"
maintenant() { date +%s.%N; }

echo "== Remise a zero =="
$E aegis-engine nft flush set inet aegis bloquees >/dev/null 2>&1 || true
$E aegis-engine sh -c "echo -n > /runtime/alerts.json"
$E suricata sh -c "echo -n > /var/log/suricata/eve.json" 2>/dev/null || true

t0=$(maintenant)
echo "T0 lancement $ATT : $(date +%H:%M:%S)"
$E redteam python attacks/$ATT >/dev/null 2>&1

echo "Attente de la detection par l'IA (max 120 s)..."
t1=""
for i in $(seq 1 120); do
  $E dashboard python -c "import ai_detector as d; a,_=d.detecter('/var/log/suricata/eve.json'); d.ecrire_alertes('/runtime/alerts.json',a)" 2>/dev/null
  n=$($E dashboard sh -c "grep -c . /runtime/alerts.json 2>/dev/null" | tr -d '\r')
  if [ "${n:-0}" -gt 0 ]; then t1=$(maintenant); break; fi
  sleep 1
done
if [ -z "$t1" ]; then echo "Pas de detection en 120 s."; exit 1; fi
echo "T1 1re alerte IA : $(date +%H:%M:%S)"

echo "Attente du blocage par le moteur (max 60 s)..."
t2=""
for i in $(seq 1 60); do
  b=$($E aegis-engine sh -c "nft list set inet aegis bloquees 2>/dev/null | grep -c elements")
  if [ "${b:-0}" -gt 0 ]; then t2=$(maintenant); break; fi
  sleep 1
done

echo "----------------------------------------"
awk "BEGIN{printf \"MTTD (detection) : %.1f s\n\", $t1-$t0}"
if [ -n "$t2" ]; then
  awk "BEGIN{printf \"MTTR (reponse)   : %.1f s\n\", $t2-$t1}"
else
  echo "MTTR : pas de blocage reseau (normal pour une attaque Web -> WAF 403)."
fi
