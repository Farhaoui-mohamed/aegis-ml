"""Attaque 4 — Injections Web SQLi et XSS (A COMPLETER en semaine 2).
Objectif : envoyer des charges utiles connues a l'application Flask et verifier l'effet.

Etapes a implementer avec requests :
  SQL Injection (sur POST /login) :
    1. assert_authorized(TARGET)
    2. payload classique : username="admin' OR '1'='1" , password="x"
    3. requests.post(f"http://{TARGET}:{WEB_PORT}/login", data=...)
    4. si la reponse est 200/ok => l'injection a contourne l'authentification.
  XSS (sur GET /search) :
    5. payload : q="<script>alert(1)</script>"
    6. verifier si le script est renvoye tel quel dans la reponse (reflechi).
"""
from config import TARGET, WEB_PORT, assert_authorized
# import requests

def sqli_login(target):
    assert_authorized(target)
    raise NotImplementedError("A implementer en semaine 2 — voir les etapes ci-dessus.")

def xss_search(target):
    assert_authorized(target)
    raise NotImplementedError("A implementer en semaine 2 — voir les etapes ci-dessus.")

if __name__ == "__main__":
    sqli_login(TARGET)
    xss_search(TARGET)
