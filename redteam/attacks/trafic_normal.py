"""Generation de trafic HTTP normal pour le laboratoire."""
import time
import requests
from config import TARGET, WEB_PORT, assert_authorized


def trafic_normal(target, nb_requetes=20, pause=1):
    assert_authorized(target)

    url = f"http://{target}:{WEB_PORT}/"

    print(f"[normal] Envoi de {nb_requetes} requetes vers {url}")

    for i in range(nb_requetes):
        try:
            response = requests.get(url, timeout=5)
            print(f"Requete {i + 1} : HTTP {response.status_code}")

        except requests.RequestException as e:
            print(f"Erreur : {e}")

        time.sleep(pause)

    print("[normal] Generation terminee.")


if __name__ == "__main__":
    trafic_normal(TARGET)
