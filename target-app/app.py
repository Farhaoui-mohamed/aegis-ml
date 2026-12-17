"""Application/API cible VOLONTAIREMENT vulnerable (laboratoire isole uniquement).
Vulnerabilites : injection SQL sur /login, XSS reflechi sur /search.
Un WAF (filtre before_request) rejette les charges malveillantes avec un 403.
Interrupteur : variable d'environnement WAF_ENABLED (1 = actif, 0 = desactive)."""
import os
import re
import sqlite3
from flask import Flask, request, jsonify, abort

app = Flask(__name__)

WAF_ENABLED = os.environ.get("WAF_ENABLED", "1") == "1"

# Motifs d'attaque Web (SQL Injection et XSS).
MOTIFS_WAF = [re.compile(p, re.IGNORECASE) for p in [
    r"union\s+select", r"or\s+1\s*=\s*1", r"'\s*or\s*'", r"'--", r";\s*drop\s+",
    r"<script", r"onerror\s*=", r"onload\s*=", r"javascript:", r"<img[^>]+src",
]]


def get_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users(id INTEGER, username TEXT, password TEXT)")
    conn.execute("INSERT INTO users VALUES (1,'admin','S3cret!')")
    return conn


@app.before_request
def waf():
    """WAF : inspecte parametres et formulaire, rejette (403) toute charge malveillante."""
    if not WAF_ENABLED:
        return
    cibles = list(request.args.values()) + list(request.form.values())
    contenu = " ".join(cibles)
    for motif in MOTIFS_WAF:
        if motif.search(contenu):
            print(f"[WAF] 403 requete malveillante de {request.remote_addr} : "
                  f"{motif.pattern}", flush=True)
            abort(403)


@app.route("/")
def home():
    return "AEGIS-ML : application cible de laboratoire. Endpoints : /login (POST), /search?q="


@app.route("/login", methods=["POST"])
def login():
    user = request.form.get("username", "")
    pwd = request.form.get("password", "")
    conn = get_db()
    # ---- VULNERABLE : requete construite par concatenation (injection SQL) ----
    query = f"SELECT * FROM users WHERE username='{user}' AND password='{pwd}'"
    try:
        row = conn.execute(query).fetchone()
    except Exception as exc:
        return jsonify(error=str(exc)), 400
    return (jsonify(status="ok"), 200) if row else (jsonify(status="denied"), 401)


@app.route("/search")
def search():
    q = request.args.get("q", "")
    # ---- VULNERABLE : la saisie est renvoyee sans echappement (XSS reflechi) ----
    return f"<html><body><p>Resultats pour : {q}</p></body></html>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
