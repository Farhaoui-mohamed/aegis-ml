"""Simulation controlee de tentatives SSH echouees dans le laboratoire."""

import time
import paramiko
from config import TARGET, SSH_PORT, assert_authorized

USER = "labuser"
NB_TENTATIVES = 10


def tentative_ssh(target, user, password):
    assert_authorized(target)

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        client.connect(
            target,
            port=SSH_PORT,
            username=user,
            password=password,
            timeout=3,
            allow_agent=False,
            look_for_keys=False,
            auth_timeout=3,
            banner_timeout=3
        )
        print("[ssh] Connexion reussie.")
        return True

    except paramiko.AuthenticationException:
        print("[ssh] Authentification refusee.")
        return False

    except (paramiko.SSHException, OSError) as e:
        print(f"[ssh] Erreur : {e}")
        return False

    finally:
        client.close()


if __name__ == "__main__":
    print(f"[BruteForce] {NB_TENTATIVES} tentatives vers {TARGET}:{SSH_PORT}")

    for i in range(NB_TENTATIVES):
        password = f"MotDePasseTest-{i}-Incorrect"
        print(f"Tentative {i + 1}/{NB_TENTATIVES}")
        tentative_ssh(TARGET, USER, password)
        time.sleep(1)

    print("[BruteForce] Simulation terminee.")
