# AEGIS-ML — Guide de test & démonstration

Guide pas à pas pour tester le projet de A à Z (destiné à toute l'équipe).
IDPS hybride à détection par IA — TEK-UP, ING-4 SSIR.

---

## 1. Récupérer le projet

```bash
# première fois :
git clone https://github.com/Farhaoui-mohamed/aegis-ml
cd aegis-ml

# déjà cloné : récupérer la dernière version avant de travailler
git pull
```

> Travail en équipe : **toujours `git pull` avant**, et `git push` après chaque session,
> pour éviter les conflits sur `main`.

---

## 2. Démarrer le laboratoire (5 conteneurs)

```bash
docker compose up -d --build
docker compose ps
```

✅ Attendu : **5 conteneurs `Up`**
`aegis-target` et `aegis-dashboard` en `healthy`, plus `aegis-suricata`, `aegis-engine`, `aegis-redteam`.

Ouvrir le **dashboard SOC** : onglet « Ports » du Codespace → port **8501** → ouvrir dans le navigateur.

> ⚠️ Après **toute modification de code**, reconstruire l'image concernée :
> `docker compose up -d --build <service>` (le code est copié dans l'image au build).

---

## 3. Vérifications système

```bash
# Le WAF a bien chargé son modèle NLP
docker compose logs target-app | grep "\[WAF\]"
#   -> [WAF] modele NLP charge : /models/waf_model.joblib

# Le pare-feu à 3 paliers est en place
docker compose exec aegis-engine nft list table inet aegis
#   -> set bloquees + set limitees + regle "meter" (limitation per-IP)
```

---

## 4. Remise à zéro propre (AVANT chaque démo)

```bash
bash reset.sh
```

Vide le capteur (`eve.json`), les verdicts persistants (`alerts.json`, `actions.log`)
et le pare-feu. La dernière ligne doit montrer le set `bloquees` **vide**.

> Pourquoi c'est important : les verdicts sont persistants (volume Docker). Sans reset,
> le moteur re-bloque l'attaquant au démarrage, et comme le trafic « légitime » part du
> même conteneur redteam, il serait bloqué aussi (timeout).

---

## 5. Générer le trafic et lancer les attaques

```bash
# Trafic légitime (doit passer en HTTP 200)
docker compose exec redteam python attacks/trafic_normal.py

# Les 4 attaques
docker compose exec redteam python attacks/port_scan.py     # scan de ports
docker compose exec redteam python attacks/syn_flood.py     # déni de service
docker compose exec redteam python attacks/brute_ssh.py     # brute force SSH
docker compose exec redteam python attacks/web_inject.py    # injections SQLi / XSS
```

⏱️ **Attendre ~60-90 s** avant de regarder le dashboard : le MTTD (~55 s) vient du délai
de fermeture des flux par Suricata, **pas de l'IA** (qui classe en < 1 ms). C'est normal.

---

## 6. Tester le login (endpoint d'API, sans page visible)

`/login` est une **API en POST** (pas de formulaire HTML) : on la teste par requête,
comme un vrai attaquant. Le conteneur redteam n'a pas `curl`, on utilise Python + requests :

```bash
# 1. Login normal -> reponse de l'API
docker compose exec redteam python -c "import requests; r=requests.post('http://172.30.0.10:5000/login', data={'username':'labuser','password':'Password123'}); print(r.status_code, r.text)"

# 2. Injection SQL sur le login -> le WAF doit renvoyer 403
docker compose exec redteam python -c "import requests; r=requests.post('http://172.30.0.10:5000/login', data={'username':\"admin' OR 1=1-- -\",'password':'x'}); print('HTTP', r.status_code)"
```

✅ Attendu :
- Commande 1 → `200` avec `{"status":"denied"}` (ou `ok`) = l'API répond.
- Commande 2 → **`HTTP 403`** = le WAF a bloqué l'injection SQL avant la base de données.

> Depuis l'hôte (qui a `curl`), équivalent :
> ```bash
> curl -s -o /dev/null -w "HTTP %{http_code}\n" -X POST http://localhost:5000/login -d "username=admin' OR 1=1-- -&password=x"
> ```
> Et pour le XSS, dans le navigateur (endpoint `/search`, en GET) :
> `http://localhost:5000/search?q=<script>alert(1)</script>` → 403.

---

## 7. Vérifier le dashboard (les 6 preuves)

Sur le port 8501, tu dois voir :
1. 🩺 **Disponibilité du service** : 🟢 EN LIGNE ~100 %
2. **Moteur IA** + nombre de flux analysés en direct
3. **KPIs** : alertes, sources hostiles, alertes critiques, **IP bloquées + IP limitées**
4. **Flux de menaces** : PortScan / DoS / BruteForce / WebAttack
5. **Décision de l'IA** + bloc **« Pourquoi (SHAP · top-3) »** (variables explicatives)
6. **Actions de prévention** : lignes `BLOCAGE` (et `LIMITATION` si score intermédiaire)

---

## 8. Prouver que le blocage fonctionne

```bash
# L'IP de l'attaquant est dans le set bloquees
docker compose exec aegis-engine nft list set inet aegis bloquees

# L'attaque relancée échoue : le scan revient vide
docker compose exec redteam python attacks/port_scan.py
#   -> Ports ouverts : []
```

Le blocage est **réversible** : expiration automatique après 5 minutes.

---

## 9. Mesure de disponibilité (depuis l'hôte)

```bash
python3 scripts/mesure_dispo.py --attaque
```

✅ Attendu : **~100 %** de disponibilité sur les 3 phases (avant / pendant / après).
Prouve que l'IPS neutralise l'attaquant **sans couper les clients légitimes**.

---

## 10. Dépannage

| Problème | Cause | Solution |
|---|---|---|
| `trafic_normal` timeout | l'attaquant (redteam) est bloqué | `bash reset.sh` |
| Aucune alerte au dashboard | délai de fermeture des flux Suricata | attendre ~60-90 s (MTTD) |
| Modif de code sans effet | code copié dans l'image au build | `docker compose up -d --build <service>` |
| `curl: not found` dans redteam | image slim sans curl | utiliser `python -c` (voir §6) |
| Conteneur `aegis-engine` ne redémarre pas | partage le netns de target-app | `docker compose up -d --force-recreate aegis-engine` |

---

## Arrêter le laboratoire

```bash
docker compose down
```

---

## Rappel architecture (pour l'oral)

- **Suricata** = capteur (produit `eve.json`), ne fait aucune décision.
- **Dashboard** = l'**IA travaille ici** : lit les flux, les classe (ExtraTrees), détecte les
  anomalies (Isolation Forest), explique (SHAP), écrit les verdicts.
- **Moteur (aegis-engine)** = applique la réponse graduée (nftables), car il partage la pile
  réseau de la cible.
- **target-app** = application vulnérable protégée par le WAF (NLP + regex).
- **redteam** = lance les attaques.

Chaque membre doit savoir expliquer **tout** le système, pas seulement sa partie.
