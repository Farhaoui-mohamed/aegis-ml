# AEGIS-ML — IDPS intelligent, explicable et autodefensif

Prototype de systeme de detection et de prevention d'intrusions (IDPS) deploye dans
un laboratoire **100 % conteneurise** (Docker Compose) sur **GitHub Codespaces**.
Detection hybride **Suricata + Machine Learning**, explicabilite **SHAP**, reponse
graduee via **nftables**. Modeles entraines sur **Kaggle Notebooks**.

Projet Python — ING-4 SSIR, TEK-UP University. Encadrant : Dr. Nader Karmous.

## Demarrage rapide (dans un Codespace)
```bash
docker compose up --build
```
Puis, dans l'onglet **PORTS** du Codespace :
- port **8501** → tableau de bord SOC
- port **5000** → application cible

Pour lancer une attaque (dans un autre terminal) :
```bash
docker compose exec redteam python attacks/port_scan.py
```

## Structure du depot
```
.devcontainer/     configuration Codespaces (Docker-in-Docker)
docker-compose.yml orchestration des 5 conteneurs
target-app/        application Flask vulnerable + SSH (la cible)
suricata/          regles de detection
aegis-engine/      moteur IA + reponse IPS (lecture de eve.json)
dashboard/         tableau de bord SOC (Streamlit)
redteam/           scripts d'attaque (Scapy, Paramiko, Requests)
models/            modeles .joblib exportes depuis Kaggle
data/              datasets locaux (NON versionnes)
docs/              documentation d'architecture
```

## Repartition du trinome
- **Membre 1** — Docker, Suricata, reponse IPS : `docker-compose.yml`, `suricata/`, partie IPS de `aegis-engine/`, scripts reseau (`port_scan.py`, `syn_flood.py`).
- **Membre 2** — Data science & IA (Kaggle) : preparation des datasets, entrainement, export `.joblib`, SHAP, partie IA de `aegis-engine/`.
- **Membre 3** — Applicatif & dashboard : `target-app/`, WAF, `brute_ssh.py`, `web_inject.py`, `dashboard/`.

## Avertissement
Toutes les attaques restent dans le reseau Docker interne et ne visent que la cible
du laboratoire (liste autorisee dans `redteam/attacks/config.py`). Outil pedagogique,
non destine a la production.
