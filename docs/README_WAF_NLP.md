# AEGIS-ML — WAF NLP (TF-IDF + Linear SVM) — écart #1 du cahier des charges

Le WAF applicatif utilise désormais un **classifieur Machine Learning** qui inspecte
chaque requête HTTP (exigence du cahier des charges), avec les règles regex en filet.

## Contenu
- `scripts/train_waf.py` — entraîne TF-IDF(char n-grammes) + LinearSVC.
- `target-app/app.py` — WAF à 2 couches : modèle NLP (prioritaire) + regex (repli).
- `target-app/requirements.txt` — ajoute scikit-learn / joblib / numpy.
- `models/waf_model.joblib` — modèle prêt à l'emploi (entraîné sur payloads réalistes).

## Installation
```bash
unzip -o aegis-waf-nlp.zip -d .
```
Puis, dans `docker-compose.yml`, ajouter au service **target-app** l'accès au modèle :
```yaml
    volumes:
      - ./models:/models:ro
```
Reconstruire :
```bash
docker compose up -d --build target-app
```
(la 1re construction installe scikit-learn : ~1 min)

## Tester
```bash
docker compose exec redteam python attacks/web_inject.py   # -> 403 (WAF-ML)
docker compose logs --tail=15 target-app                   # lignes [WAF-ML] 403
```

## Réentraîner sur CSIC 2010 (comme prévu au cahier)
Télécharger le CSV CSIC 2010 depuis Kaggle, puis :
```bash
python scripts/train_waf.py --csic chemin/vers/csic2010.csv
```
Le script détecte automatiquement les colonnes texte/label. Le modèle est sauvegardé
dans `models/waf_model.joblib`, rechargé par le WAF au prochain démarrage de target-app.

## Démo avant/après
- `WAF_ENABLED=0` dans l'environnement de target-app → injections passent.
- `WAF_ENABLED=1` (défaut) → injections bloquées en 403.
