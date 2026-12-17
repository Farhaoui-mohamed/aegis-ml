# AEGIS-ML — L'IA tourne dans le dashboard (nouvelle architecture)

Conformément à la demande : **c'est le dashboard qui fait travailler l'IA**, pas
Suricata. Suricata reste un simple **capteur** (il écrit `eve.json`).

## Qui fait quoi maintenant

| Composant | Rôle |
|---|---|
| **Suricata** | Capteur : capture le trafic, écrit les flux dans `eve.json`. Aucune décision. |
| **Dashboard** | **Cerveau IA** : charge `lab_model.joblib`, lit `eve.json`, calcule les 20 caractéristiques, **classe chaque flux avec l'IA**, affiche les verdicts et écrit `runtime/alerts.json`. |
| **aegis-engine** | **Bras armé** : lit les verdicts de l'IA (`alerts.json`) et applique le blocage nftables (il partage le réseau de la cible). Plus aucune détection ici. |

## Fichiers livrés

- `dashboard/dashboard.py` — interface SOC + panneau « Moteur IA ».
- `dashboard/ai_detector.py` — **la détection par IA** (fonctions pures testables).
- `dashboard/feature_extractor.py`, `dashboard/model_predictor.py` — modules partagés.
- `dashboard/requirements.txt`, `dashboard/Dockerfile` — avec scikit-learn, joblib, plotly.
- `aegis-engine/engine.py` — moteur d'application allégé (lit alerts.json → bloque).
- `aegis-engine/Dockerfile` — nftables, sans dépendances ML.

## Installation

1. Décompresser à la racine du dépôt (écrase dashboard/ et aegis-engine/) :

```bash
unzip -o aegis-ia-dashboard.zip -d .
```

2. **Modifier `docker-compose.yml`** — services `dashboard` et `aegis-engine` :

```yaml
  aegis-engine:
    build: ./aegis-engine
    container_name: aegis-engine
    network_mode: "service:target-app"
    cap_add: ["NET_ADMIN"]
    volumes:
      - runtime-data:/runtime            # lit alerts.json (IA), ecrit actions.log
    depends_on: [dashboard]

  dashboard:
    build: ./dashboard
    container_name: aegis-dashboard
    networks: [aegis-net]
    ports: ["8501:8501"]
    volumes:
      - eve-logs:/var/log/suricata:ro    # lit les flux captes par Suricata
      - ./models:/models:ro              # charge le modele IA
      - runtime-data:/runtime            # ecrit les verdicts de l'IA
    depends_on: [suricata]
```

3. Reconstruire :

```bash
docker compose up -d --build dashboard aegis-engine
```

4. Ouvrir le port **8501**, puis lancer une attaque :

```bash
docker compose exec redteam python attacks/port_scan.py
```

Le dashboard classe les flux en direct (panneau « Moteur IA », graphiques,
probabilités par classe), écrit les verdicts, et le moteur bloque l'IP.

## Limite importante à connaître (et à dire en soutenance)

Comme l'IA tourne **dans le dashboard**, la détection n'a lieu que lorsque le
dashboard est **ouvert dans un navigateur** (l'analyse se relance à chaque
rafraîchissement automatique). Pour la démonstration : gardez l'onglet du
dashboard ouvert — il analyse alors en continu (toutes les 5 s) et le moteur
applique les blocages. C'est le compromis assumé de « l'IA dans le dashboard » :
le SOC humain regarde l'écran, et l'IA travaille tant que la console est active.
