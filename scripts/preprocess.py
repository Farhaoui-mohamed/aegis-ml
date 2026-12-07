"""
AEGIS-ML — Block 4 — Pretraitement (etape 4 du cahier des charges).

Construit un preprocesseur Scikit-learn (ColumnTransformer) qui :
  - impute puis standardise les variables numeriques ;
  - impute puis encode (one-hot) les variables categorielles, y compris le
    port de destination.

Le preprocesseur est TOUJOURS encapsule dans le meme Pipeline que le modele.
Il n'est donc jamais ajuste (fit) sur l'ensemble des donnees avant le
decoupage train/test : chaque fold de validation croisee reajuste le
preprocesseur sur son propre train, ce qui elimine les fuites de donnees.

N'utilise que des transformateurs standard de Scikit-learn : le pipeline
sauvegarde se recharge sans aucun code maison (important pour le moteur).
"""
from __future__ import annotations

from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler

try:
    from .aegis_schema import ACTIVE_NUMERIC_FEATURES, ACTIVE_CATEGORICAL_FEATURES
except ImportError:
    from aegis_schema import ACTIVE_NUMERIC_FEATURES, ACTIVE_CATEGORICAL_FEATURES


def construire_preprocesseur() -> ColumnTransformer:
    """Retourne le ColumnTransformer de pretraitement."""
    traitement_numerique = Pipeline(steps=[
        ("imputation", SimpleImputer(strategy="median")),
        ("standardisation", StandardScaler()),
    ])

    traitement_categoriel = Pipeline(steps=[
        ("imputation", SimpleImputer(strategy="most_frequent")),
        # handle_unknown="ignore" : un port ou un protocole jamais vu a
        # l'entrainement donne un vecteur nul au lieu de faire planter
        # l'inference. min_frequency regroupe les valeurs tres rares.
        ("onehot", OneHotEncoder(handle_unknown="ignore",
                                 sparse_output=False,
                                 min_frequency=1)),
    ])

    return ColumnTransformer(
        transformers=[
            ("num", traitement_numerique, ACTIVE_NUMERIC_FEATURES),
            ("cat", traitement_categoriel, ACTIVE_CATEGORICAL_FEATURES),
        ],
        remainder="drop",
        verbose_feature_names_out=False,
    )
