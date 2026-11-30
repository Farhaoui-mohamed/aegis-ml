"""Attaque 2 — Deni de service SYN Flood (A COMPLETER en semaine 2).
Objectif : envoyer un flux de paquets SYN A DEBIT PLAFONNE vers le port Web.

Etapes a implementer :
  1. assert_authorized(TARGET)
  2. boucle bornee (ex. 500 paquets max) avec une petite pause (time.sleep)
     pour NE PAS saturer l'environnement Codespaces.
  3. a chaque tour : send(IP(dst=TARGET)/TCP(dport=WEB_PORT, flags="S", sport=RandShort()))
  4. afficher le nombre de paquets envoyes.

Rappel : garder un debit faible. Le but est de mesurer la hausse de latence,
pas de casser la machine hote partagee.
"""
from config import TARGET, WEB_PORT, assert_authorized
# from scapy.all import IP, TCP, send, RandShort
# import time

def syn_flood(target, port, nb_paquets=500, pause=0.01):
    assert_authorized(target)
    raise NotImplementedError("A implementer en semaine 2 — voir les etapes ci-dessus.")

if __name__ == "__main__":
    syn_flood(TARGET, WEB_PORT)
