"""Attaque 3 — Force brute SSH (A COMPLETER en semaine 2).
Objectif : tester une petite liste de mots de passe sur le compte 'labuser'.

Etapes a implementer avec paramiko :
  1. assert_authorized(TARGET)
  2. definir une liste bornee de mots de passe (inclure 'Password123' qui doit reussir)
  3. pour chaque mot de passe : tenter client.connect(TARGET, port=SSH_PORT,
     username='labuser', password=pwd, timeout=3)
  4. si la connexion reussit : afficher le mot de passe trouve et s'arreter.
  5. fermer proprement chaque connexion (try/finally).
"""
from config import TARGET, SSH_PORT, assert_authorized
# import paramiko

def brute_ssh(target, user="labuser", passwords=None):
    assert_authorized(target)
    raise NotImplementedError("A implementer en semaine 2 — voir les etapes ci-dessus.")

if __name__ == "__main__":
    brute_ssh(TARGET)
