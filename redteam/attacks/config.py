"""Configuration et garde-fou de securite commun a tous les scripts d'attaque.
Regle d'or : une attaque ne doit JAMAIS viser une adresse hors du laboratoire."""

# Seules ces adresses peuvent etre ciblees (le conteneur cible du labo).
ALLOWED_TARGETS = {"172.30.0.10", "target"}

TARGET = "172.30.0.10"   # IP interne de target-app dans le reseau aegis-net
WEB_PORT = 5000
SSH_PORT = 22

def assert_authorized(target: str):
    """Arrete immediatement le script si la cible n'est pas autorisee."""
    if target not in ALLOWED_TARGETS:
        raise SystemExit(
            f"[SECURITE] Cible '{target}' non autorisee. "
            f"Cibles permises : {ALLOWED_TARGETS}. Script interrompu."
        )
    print(f"[securite] Cible autorisee : {target}")
