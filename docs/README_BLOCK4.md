# AEGIS-ML — Block 4 : modèle IA léger (déploiement)

Pipeline complet pour entraîner un modèle de Machine Learning **aligné sur les
20 caractéristiques réellement extraites par Suricata** dans le laboratoire, et
l'exposer au moteur AEGIS via un contrat d'interface stable.

> Rappel projet : le modèle CICIDS2017 (52 caractéristiques, 99,9 %) reste le
> **benchmark** de méthode. Ici on construit le modèle de **déploiement**,
> entraîné sur le trafic du labo, car un modèle CICIDS ne se transfère pas
> (décalage de domaine démontré au bloc 4 initial).

## Installation

```bash
pip install -r requirements-block4.txt
```

## Ordre d'exécution

```bash
# 1. Audit des données + dataset de référence consolidé
python scripts/prepare_dataset.py
#    -> reports/data_audit.txt
#    -> data/processed/dataset_final.csv

# 2. Entraînement + comparaison (RF, Extra Trees, LogReg, Decision Tree)
python scripts/train.py
#    -> models/lab_model.joblib
#    -> models/model_metadata.json
#    -> reports/model_comparison.csv

# 3. Évaluation honnête (prédictions hors-fold, sans fuite de données)
python scripts/evaluate.py
#    -> reports/classification_report.txt
#    -> reports/confusion_matrix.png
#    -> reports/metrics.json

# 4. Tests
pytest -q

# 5. Notebooks (analyse, entraînement, SHAP)
#    ouvrir notebooks/01_data_analysis.ipynb, 02_model_training.ipynb,
#    03_model_explainability.ipynb
```

## Intégration dans le moteur

```python
from model_predictor import predict_flow   # aegis-engine/model_predictor.py

resultat = predict_flow({
    "duree_ms": 12.0, "pkts_envoyes": 8, "pkts_recus": 6,
    "octets_envoyes": 793, "octets_recus": 600, "debit_octets": 4200.0,
    "debit_pkts": 40.0, "taille_moy_envoi": 99.0, "taille_moy_recu": 100.0,
    "port_dest": 5000, "tcp_syn": 1, "tcp_rst": 0, "tcp_fin": 0,
    "tcp_psh": 2, "tcp_ack": 5, "app_proto": "http",
    "flow_state": "established", "connexions_1s": 2, "syn_1s": 1,
    "ports_uniques_1s": 1,
})
# -> {"prediction": "...", "confidence": 0.xx, "probabilities": {...}}
```

Le module charge le modèle une seule fois, vérifie les 20 caractéristiques et
leur ordre (lu depuis `model_metadata.json`), et lève une erreur explicite en
cas d'entrée invalide — jamais de prédiction fictive.

## Choix d'ingénierie

- **Pipeline Scikit-learn** (`ColumnTransformer` + modèle) : le prétraitement
  est réajusté dans chaque fold → aucune fuite de données. Le pipeline se
  recharge sans code maison (uniquement des transformateurs standard).
- **Validation stratifiée ET groupée** (`StratifiedGroupKFold`) : les profils
  réseau identiques ne sont jamais à la fois en entraînement et en test, ce qui
  évite une performance illusoire.
- **`class_weight="balanced"`** sur tous les modèles pour compenser le
  déséquilibre (DoS majoritaire, WebAttack rare).
- **Sélection** sur le F1 macro et le recall des classes rares, pas l'accuracy.
- **Garde-fou** : alerte si le modèle prédit > 90 % dans une seule classe.

## Cohérence critique

`syn_1s` = nombre de **flux** portant un indicateur SYN dans la fenêtre d'1 s
(pas le nombre de paquets SYN). Cette définition doit rester **identique** entre
`extract_flows.py` (extraction) et le moteur (inférence), sinon le modèle reçoit
des valeurs incohérentes.

## Dépôt / branche

Travailler sur la branche `feature/block4-lightweight-model`, puis Pull Request.
Les fichiers volumineux (`.joblib`, CSV de données) sont à committer avec `-f`
s'ils sont ignorés par `.gitignore`.
