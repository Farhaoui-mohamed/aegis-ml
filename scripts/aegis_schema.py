"""
AEGIS-ML — Schema partage du Block 4 (source unique de verite).

Toute la chaine (preparation, pretraitement, entrainement, evaluation,
inference) importe les constantes d'ici. Ne JAMAIS redefinir l'ordre des
caracteristiques ailleurs : le moteur d'inference depend de cet ordre exact.
"""
from __future__ import annotations
import hashlib
import pandas as pd

# ---------------------------------------------------------------------------
# Les 20 caracteristiques d'entree, dans l'ORDRE CANONIQUE (= ordre attendu
# par le moteur AEGIS et par model_metadata.json). Ne pas reordonner.
# ---------------------------------------------------------------------------
FEATURES = [
    "duree_ms",
    "pkts_envoyes",
    "pkts_recus",
    "octets_envoyes",
    "octets_recus",
    "debit_octets",
    "debit_pkts",
    "taille_moy_envoi",
    "taille_moy_recu",
    "port_dest",
    "tcp_syn",
    "tcp_rst",
    "tcp_fin",
    "tcp_psh",
    "tcp_ack",
    "app_proto",
    "flow_state",
    "connexions_1s",
    "syn_1s",
    "ports_uniques_1s",
]

TARGET = "label"

# Variables categorielles (encodage one-hot). port_dest est traite comme une
# categorie : un numero de port n'a pas de sens ordinal (443 n'est pas
# "superieur" a 80).
CATEGORICAL_FEATURES = ["port_dest", "app_proto", "flow_state"]

# Tout le reste est numerique (compteurs, debits, tailles, fenetres).
NUMERIC_FEATURES = [c for c in FEATURES if c not in CATEGORICAL_FEATURES]

# Variables constantes observees dans le dataset laboratoire actuel.
# Elles restent dans FEATURES pour conserver le contrat d'entree du moteur,
# mais ne sont pas utilisees par le preprocesseur.
IGNORED_FEATURES = ["tcp_syn", "tcp_ack", "flow_state"]

ACTIVE_FEATURES = [c for c in FEATURES if c not in IGNORED_FEATURES]
ACTIVE_NUMERIC_FEATURES = [
    c for c in NUMERIC_FEATURES if c not in IGNORED_FEATURES
]
ACTIVE_CATEGORICAL_FEATURES = [
    c for c in CATEGORICAL_FEATURES if c not in IGNORED_FEATURES
]

# Classes attendues par le projet. La liste reellement reconnue par le modele
# est celle presente dans les donnees et est inscrite dans model_metadata.json.
CLASSES_ATTENDUES = ["Normal", "DoS", "PortScan", "BruteForce", "WebAttack"]

# Colonnes completes d'un dataset labo valide.
COLONNES_ATTENDUES = FEATURES + [TARGET]

# Note de coherence (a respecter entre extraction et inference) :
#   syn_1s = nombre de FLUX portant un indicateur SYN dans la fenetre d'1 s,
#   et non le nombre exact de paquets SYN. La meme definition doit etre
#   utilisee par extract_flows.py (labo) et par le moteur en temps reel.


def signature_profil(df: pd.DataFrame) -> pd.Series:
    """Empreinte d'un flux a partir de ses caracteristiques.

    Deux flux quasi identiques (meme profil reseau) obtiennent la meme
    signature. Sert a regrouper les profils pour un decoupage train/test
    sans fuite de donnees (GroupKFold).
    """
    num = df[NUMERIC_FEATURES].fillna(0).round(0).astype("int64", errors="ignore").astype(str)
    cat = df[CATEGORICAL_FEATURES].astype(str)
    combine = pd.concat([num, cat], axis=1)[FEATURES]
    joined = combine.agg("|".join, axis=1)
    return joined.map(lambda s: hashlib.md5(s.encode()).hexdigest()[:12])
