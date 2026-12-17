# 🛡️ AEGIS-ML — IDPS intelligent, explicable et autodéfensif

![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Python](https://img.shields.io/badge/Python-3.11-3776AB?logo=python&logoColor=white)
![scikit-learn](https://img.shields.io/badge/scikit--learn-1.9-F7931E?logo=scikitlearn&logoColor=white)
![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-FF4B4B?logo=streamlit&logoColor=white)
![Suricata](https://img.shields.io/badge/Capteur-Suricata-E4002B)
![Usage](https://img.shields.io/badge/usage-p%C3%A9dagogique-informational)

Prototype de système de **détection et de prévention d'intrusions (IDPS)** déployé dans un
laboratoire **100 % conteneurisé** (Docker Compose) sur GitHub Codespaces. Détection
**hybride Suricata + Machine Learning**, **explicabilité SHAP**, et **réponse graduée**
automatique via nftables. Modèles entraînés sur Kaggle Notebooks.

> **Projet Python — ING-4 SSIR, TEK-UP University.** Encadrant : Dr. Nader Karmous.
> Trinôme : Maram Bekir · Mohamed Farhaoui · Fatma Ben Rjab.

---

## ✨ Ce qui distingue AEGIS-ML

- **L'IA travaille dans le dashboard, pas dans le capteur.** Suricata ne fait qu'observer ;
  c'est le tableau de bord qui classe les flux en direct, détecte les anomalies et explique
  ses décisions. Le moteur applique la réponse.
- **Trois modèles complémentaires** : classification supervisée (ExtraTrees), filtrage
  applicatif NLP (TF-IDF + SVM), et détection d'anomalies non supervisée (Isolation Forest,
  approche *zero-day*).
- **Décisions explicables (SHAP)** : chaque alerte indique les 3 variables qui ont pesé.
- **Réponse proportionnelle au risque** : surveiller → limiter le débit → bloquer, le tout
  réversible automatiquement.
- **Honnêteté scientifique** : benchmark CICIDS2017 séparé du modèle de déploiement
  (décalage de domaine démontré), limites documentées.
- **Reproductible** : tout le labo démarre d'une seule commande.

---

## 🚀 Démarrage rapide (dans un Codespace)

```bash
docker compose up --build
```

Puis, dans l'onglet **PORTS** du Codespace :

| Port | Service |
|------|---------|
| **8501** | Tableau de bord SOC (détection IA + supervision) |
| **5000** | Application cible (Flask vulnérable) |

Lancer une attaque (dans un autre terminal) :

```bash
docker compose exec redteam python attacks/port_scan.py
```

> 📘 Pour tout tester de A à Z (attaques, login, dashboard, disponibilité),
> voir **[GUIDE_TEST.md](GUIDE_TEST.md)**.

---

## 🧩 Architecture

```mermaid
flowchart LR
    RT["🔴 redteam<br/>(attaques)"] -->|trafic| TA["🎯 target-app<br/>Flask + WAF + SSH"]
    SUR["🛰️ Suricata<br/>(capteur)"] -. observe .-> TA
    SUR -->|eve.json| DASH["🧠 dashboard<br/>MOTEUR IA + SOC"]
    DASH -->|"classification · anomalie · SHAP"| DASH
    DASH -->|alerts.json| ENG["⚙️ aegis-engine<br/>réponse IPS (nftables)"]
    ENG -->|"blocage / limitation"| TA
```

**Séparation nette des responsabilités :** chaque conteneur a un seul rôle — capteur
(Suricata) / détection IA (dashboard) / réponse (moteur) / cible (target-app) / attaquant
(redteam). Suricata et le moteur partagent la pile réseau de la cible
(`network_mode: service:target-app`) pour voir le trafic et le protéger via nftables.

### Détection (Machine Learning)

| Modèle | Type | Rôle |
|---|---|---|
| **ExtraTrees** | Supervisé (20 caractéristiques, 5 classes) | Classe les attaques connues (PortScan, DoS, BruteForce, WebAttack) — F1-macro ≈ 0,97 |
| **TF-IDF + LinearSVM** | NLP | WAF applicatif : détecte les requêtes HTTP malveillantes (SQLi / XSS) |
| **Isolation Forest** | Non supervisé | Détection d'anomalies / comportements inconnus (*zero-day*) |

> **Verrou technique démontré :** un modèle entraîné sur CIC-IDS2017 (≈ 99,9 % en benchmark)
> chute à ~7 % sur le trafic réel du labo (décalage de domaine). D'où un **modèle de
> déploiement** entraîné sur le trafic du laboratoire.

### Réponse graduée (IPS)

| Score IA | Palier | Action |
|---|---|---|
| ≥ 0,85 | 🔴 Blocage | `drop` nftables, IP bannie 5 min (réversible) |
| 0,65 – 0,85 | 🟠 Limitation | rate-limit *per-IP* (le trafic légitime passe, l'attaque est étranglée) |
| < 0,65 | 🟢 Surveillance | alerte seule |
| SQLi / XSS | 🧱 WAF | HTTP 403 avant d'atteindre la base |

---

## 📂 Structure du dépôt

```
.devcontainer/      configuration Codespaces (Docker-in-Docker)
docker-compose.yml  orchestration des 5 conteneurs
target-app/         application Flask vulnérable + SSH + WAF (la cible)
suricata/           règles et configuration du capteur
aegis-engine/       moteur de RÉPONSE IPS (applique les verdicts, nftables)
dashboard/          tableau de bord SOC + MOTEUR IA (Streamlit)
redteam/            scripts d'attaque (Scapy, Paramiko, Requests)
scripts/            entraînement, évaluation et mesures des modèles
models/             modèles .joblib (lab, WAF, anomalies)
data/processed/     dataset final (le reste des données n'est PAS versionné)
reports/            résultats d'évaluation (métriques, matrices, SHAP)
docs/               documentation d'architecture et guides
notebooks/          analyse, entraînement, explicabilité (Kaggle)
tests/              tests unitaires
GUIDE_TEST.md       guide de test / démonstration pas à pas
reset.sh            remise à zéro du labo avant une démo
```

---

## 👥 Répartition du trinôme

- **Membre 1 — Docker, Suricata, réponse IPS** : `docker-compose.yml`, `suricata/`,
  moteur de réponse `aegis-engine/`, scripts réseau (`port_scan.py`, `syn_flood.py`).
- **Membre 2 — Data science & IA (Kaggle)** : préparation des datasets, entraînement,
  export `.joblib`, SHAP, moteur IA dans `dashboard/` (`ai_detector.py`, `explainer.py`).
- **Membre 3 — Applicatif & dashboard** : `target-app/`, WAF, `brute_ssh.py`,
  `web_inject.py`, interface `dashboard/`.

> Exigence de l'encadrant : **chaque membre doit savoir expliquer tout le système**,
> pas seulement sa partie.

---

## ⚠️ Avertissement

Toutes les attaques restent **dans le réseau Docker interne** et ne visent que la cible du
laboratoire (liste autorisée dans `redteam/attacks/config.py`). Projet **pédagogique**,
**non destiné à la production**.
