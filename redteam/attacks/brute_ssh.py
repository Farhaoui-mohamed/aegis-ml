"""Verification de la connexion SSH dans le laboratoire."""
import paramiko
from config import TARGET, SSH_PORT, assert_authorized


def teste_connexion(target, user, password):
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
            look_for_keys=False
        )
        print("[ssh] Connexion reussie.")
        return True

    except paramiko.AuthenticationException:
        print("[ssh] Authentification refusee.")
        return False

    except paramiko.SSHException as e:
        print(f"[ssh] Erreur SSH : {e}")
        return False

    finally:
        client.close()


if __name__ == "__main__":
    teste_connexion(TARGET, "labuser", "MOT_DE_PASSE_AUTORISE")
