"""Application/API cible VOLONTAIREMENT vulnerable (laboratoire isole uniquement).
Vulnerabilites : injection SQL sur /login, XSS reflechi sur /search.

WAF a DEUX couches :
  1. Modele NLP (TF-IDF + Linear SVM) entraine sur CSIC 2010 / payloads  <- exigence cahier
  2. Regles (regex) en filet de securite / repli si le modele est absent
Interrupteur : variable d'environnement WAF_ENABLED (1 = actif, 0 = desactive)."""
import os
import re
import sqlite3
from flask import Flask, request, jsonify, abort

app = Flask(__name__)

WAF_ENABLED = os.environ.get("WAF_ENABLED", "1") == "1"
WAF_MODEL = os.environ.get("WAF_MODEL", "/models/waf_model.joblib")

# --- Couche 1 : modele NLP (chargement unique, repli propre si absent) ---
_waf_model = None
try:
    import joblib
    if os.path.exists(WAF_MODEL):
        _waf_model = joblib.load(WAF_MODEL)
        print(f"[WAF] modele NLP charge : {WAF_MODEL}", flush=True)
    else:
        print("[WAF] modele NLP absent -> repli sur les regles regex", flush=True)
except Exception as exc:
    print(f"[WAF] chargement modele impossible ({exc}) -> regex", flush=True)

# --- Couche 2 : regles regex (repli) ---
MOTIFS = [re.compile(p, re.IGNORECASE) for p in [
    r"union\s+select", r"or\s+1\s*=\s*1", r"'\s*or\s*'", r"'--", r";\s*drop\s+",
    r"<script", r"onerror\s*=", r"onload\s*=", r"javascript:", r"\.\./",
]]


def get_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users(id INTEGER, username TEXT, password TEXT)")
    conn.execute("INSERT INTO users VALUES (1,'admin','S3cret!')")
    return conn


def _paires_requete():
    return [f"{k}={v}" for k, v in
            list(request.args.items()) + list(request.form.items())]


@app.before_request
def waf():
    if not WAF_ENABLED:
        return
    paires = _paires_requete()
    if not paires:
        return
    # Couche 1 : classifieur NLP
    if _waf_model is not None:
        malveillant = False
        try:
            malveillant = any(p == "malveillant" for p in _waf_model.predict(paires))
        except Exception as exc:
            print(f"[WAF-ML] erreur inference ({exc})", flush=True)
        if malveillant:
            print(f"[WAF-ML] 403 requete malveillante de {request.remote_addr}", flush=True)
            abort(403)
    # Couche 2 : regex (repli / defense en profondeur)
    blob = " ".join(paires)
    for motif in MOTIFS:
        if motif.search(blob):
            print(f"[WAF-REGEX] 403 de {request.remote_addr} : {motif.pattern}", flush=True)
            abort(403)


@app.route("/")
def home():
    return "AEGIS-ML : application cible de laboratoire. Endpoints : /login (POST), /search?q="


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("username", "")
    pwd = request.form.get("password", "")
    conn = get_db()
    query = f"SELECT * FROM users WHERE username='{user}' AND password='{pwd}'"
    try:
        row = conn.execute(query).fetchone()
    except Exception as exc:
        return jsonify(error=str(exc)), 400
    return (jsonify(status="ok"), 200) if row else (jsonify(status="denied"), 401)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    return f"<html><body><p>Resultats pour : {q}</p></body></html>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
