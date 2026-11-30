"""Application/API cible VOLONTAIREMENT vulnerable (laboratoire isole uniquement).
Points faibles presents expres : injection SQL sur /login, XSS reflechi sur /search.
Ils servent de cible aux scripts d'attaque et au WAF de detection."""
from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)

def get_db():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users(id INTEGER, username TEXT, password TEXT)")
    conn.execute("INSERT INTO users VALUES (1,'admin','S3cret!')")
    return conn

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
