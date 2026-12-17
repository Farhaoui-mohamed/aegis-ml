# AEGIS-ML — Dashboard pro + simulation propre

## 1. Dashboard professionnel
Remplacez `dashboard/dashboard.py` par la version de ce paquet, puis :

```bash
docker compose up -d --build dashboard
```

Nouveautes de design : thème SOC sombre (police Inter), en-tête avec statut live,
bandeau « Moteur IA », 5 cartes KPI à liseré coloré (dont « alertes critiques »),
**jauge de niveau de menace**, donut, chronologie empilée, top sources, MITRE
ATT&CK, **flux de menaces en direct** (badges de sévérité) et panneau d'explication
de la décision de l'IA (probabilités par classe). Tout reste piloté par l'IA
(ai_detector) : Suricata n'est que le capteur.

## 2. Simulation propre (`demo.sh`)
À lancer depuis la racine, pile démarrée (`docker compose up -d`) **et dashboard
ouvert sur le port 8501** :

```bash
bash demo.sh
```

Scénario en 6 phases : trafic normal → reconnaissance → force brute SSH →
injections Web → SYN flood → preuve du blocage (re-scan vide). Des pauses laissent
le dashboard se remplir proprement. Entre chaque famille d'attaque, le pare-feu est
remis à zéro pour que chaque type soit bien capté et classé par l'IA ; la dernière
phase, elle, démontre le blocage persistant.

Astuce soutenance : gardez le dashboard ouvert pendant tout `demo.sh`, et
enregistrez une vidéo d'écran comme plan de secours.
