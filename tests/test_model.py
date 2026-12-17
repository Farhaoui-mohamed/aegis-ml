"""
AEGIS-ML — Block 4 — Etape 9 : tests du modele et du module d'inference.

Lancer :
    pytest -q

Les tests sont SAUTES automatiquement si le modele n'a pas encore ete entraine,
pour ne pas bloquer une integration continue avant la livraison du modele.
"""
from __future__ import annotations

import json
import os
import sys
import time

import pytest

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RACINE, "aegis-engine"))
sys.path.insert(0, os.path.join(RACINE, "scripts"))

MODELE = os.path.join(RACINE, "models", "lab", "lab_model.joblib")
METADATA = os.path.join(RACINE, "models", "lab", "model_metadata.json")

pytestmark = pytest.mark.skipif(
    not (os.path.exists(MODELE) and os.path.exists(METADATA)),
    reason="Modele non entraine : lancez scripts/train.py avant les tests.")

from aegis_schema import FEATURES, CLASSES_ATTENDUES  # noqa: E402
import model_predictor as mp  # noqa: E402


@pytest.fixture
def flux_valide():
    f = {c: 0 for c in FEATURES}
    f.update({"app_proto": "http", "flow_state": "established", "port_dest": 5000})
    return f


def test_chargement_modele():
    mp._charger()
    assert mp._modele is not None
    assert mp._caracteristiques is not None


def test_metadata_contient_20_caracteristiques():
    meta = json.load(open(METADATA))
    assert meta["nb_caracteristiques"] == 20
    assert meta["caracteristiques_entree"] == FEATURES   # ordre exact


def test_ordre_des_caracteristiques():
    meta = json.load(open(METADATA))
    assert list(meta["caracteristiques_entree"]) == FEATURES


def test_prediction_flux_valide(flux_valide):
    r = mp.predict_flow(flux_valide)
    assert r["prediction"] in CLASSES_ATTENDUES
    assert 0.0 <= r["confidence"] <= 1.0


def test_classes_du_modele_connues():
    meta = json.load(open(METADATA))
    assert set(meta["classes"]).issubset(set(CLASSES_ATTENDUES))


def test_format_probabilites(flux_valide):
    r = mp.predict_flow(flux_valide)
    somme = sum(r["probabilities"].values())
    # Tolerance large : chaque probabilite est arrondie a 4 decimales.
    assert abs(somme - 1.0) < 1e-2       # les probabilites somment a ~1
    assert all(0.0 <= p <= 1.0 for p in r["probabilities"].values())


def test_caracteristique_manquante(flux_valide):
    del flux_valide["port_dest"]
    with pytest.raises(mp.ErreurPrediction):
        mp.predict_flow(flux_valide)


def test_entree_incorrecte():
    with pytest.raises(mp.ErreurPrediction):
        mp.predict_flow(["pas", "un", "dict"])


def test_reproductibilite(flux_valide):
    r1 = mp.predict_flow(flux_valide)
    r2 = mp.predict_flow(flux_valide)
    assert r1 == r2                       # meme entree -> meme sortie


def test_temps_inference(flux_valide):
    t0 = time.perf_counter()
    mp.predict_flow(flux_valide)
    assert (time.perf_counter() - t0) < 1.0   # < 1 s par flux
