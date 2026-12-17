"""
AEGIS-ML — Explicabilite des decisions de l'IA (SHAP).

Pour chaque alerte, on calcule les variables qui ont le plus pese dans la decision
du modele (ExtraTrees) via shap.TreeExplainer, puis on RE-AGREGE les colonnes
one-hot (port_dest_80, app_proto_http, ...) vers les 20 variables d'origine.

Expose : expliquer(X, classes_predites) -> liste de top-3 [(variable, contribution), ...]
Degradation propre : si shap est absent ou echoue, renvoie des listes vides.
"""
from __future__ import annotations

CATEGORIELLES = ("port_dest", "app_proto", "flow_state")

_explainer = None
_source = None          # pour chaque colonne transformee -> variable d'origine
_classes = None
_charge = False


def _variable_source(nom: str) -> str:
    for c in CATEGORIELLES:
        if nom.startswith(c + "_"):
            return c
    return nom


def _init(pipeline):
    """Prepare l'explainer a partir du pipeline (pretraitement + modele)."""
    global _explainer, _source, _classes, _charge
    _charge = True
    try:
        import shap
        pre = pipeline.named_steps["pretraitement"]
        clf = pipeline.named_steps["modele"]
        noms = list(pre.get_feature_names_out())
        _source = [_variable_source(n) for n in noms]
        _classes = list(clf.classes_)
        _explainer = shap.TreeExplainer(clf)
    except Exception:
        _explainer = None


def expliquer(pipeline, X, classes_predites, k: int = 3):
    """
    X : DataFrame des variables d'origine (lignes a expliquer).
    classes_predites : classe predite pour chaque ligne (meme ordre).
    Retourne, par ligne, une liste de k tuples (variable, contribution_signee)
    triee par contribution decroissante vers la classe predite.
    """
    if not _charge:
        _init(pipeline)
    if _explainer is None or len(X) == 0:
        return [[] for _ in range(len(X))]

    try:
        X_trans = pipeline.named_steps["pretraitement"].transform(X)
        valeurs = _explainer.shap_values(X_trans)   # list[classe] ou array 3D
    except Exception:
        return [[] for _ in range(len(X))]

    resultats = []
    idx_classe = {c: i for i, c in enumerate(_classes)}
    for i, classe in enumerate(classes_predites):
        ci = idx_classe.get(classe)
        if ci is None:
            resultats.append([])
            continue
        if isinstance(valeurs, list):
            vec = valeurs[ci][i]
        else:
            vec = valeurs[i, :, ci]
        # agregation signee par variable d'origine
        agrege = {}
        for nom_src, v in zip(_source, vec):
            agrege[nom_src] = agrege.get(nom_src, 0.0) + float(v)
        top = sorted(agrege.items(), key=lambda kv: kv[1], reverse=True)[:k]
        resultats.append([(nom, round(val, 4)) for nom, val in top])
    return resultats
