"""Attaque 1 — Reconnaissance par balayage de ports (SYN scan).
Exemple complet servant de modele pour les autres scripts.
Usage (depuis le conteneur redteam) :  python attacks/port_scan.py
"""
from scapy.all import IP, TCP, sr1, conf
from config import TARGET, assert_authorized

conf.verb = 0  # Scapy silencieux

def syn_scan(target, ports):
    assert_authorized(target)          # garde-fou obligatoire
    print(f"[scan] Balayage SYN de {target} sur {len(ports)} ports...")
    ouverts = []
    for port in ports:
        # Envoi d'un SYN ; une reponse SYN-ACK (flag 0x12) = port ouvert
        rep = sr1(IP(dst=target) / TCP(dport=port, flags="S"), timeout=1)
        if rep is not None and rep.haslayer(TCP) and rep[TCP].flags == 0x12:
            ouverts.append(port)
            print(f"  [+] port {port} OUVERT")
    print(f"[scan] Termine. Ports ouverts : {ouverts}")
    return ouverts

if __name__ == "__main__":
    # Plage de ports bornee (labo) : inclut 22 (SSH) et 5000 (Flask)
    ports = [21, 22, 23, 25, 80, 443, 3306, 5000, 8080]
    syn_scan(TARGET, ports)
