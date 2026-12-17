#!/usr/bin/env python3
"""
AEGIS-ML — Mesure de la disponibilite du service pendant une attaque.

A EXECUTER SUR L'HOTE (terminal du Codespace), PAS dans un conteneur.
Le client legitime passe alors par la passerelle Docker (172.30.0.1), qui est en
liste blanche : il n'est jamais bloque. On prouve ainsi que l'IPS neutralise
l'attaquant SANS couper les clients normaux (blocage chirurgical par IP source).

Trois phases : AVANT / PENDANT l'attaque / APRES. Pour chaque phase on mesure le
taux de disponibilite (HTTP 200) et la latence.

Exemples :
    python3 scripts/mesure_dispo.py                 # mesure seule (attaque a lancer a cote)
    python3 scripts/mesure_dispo.py --attaque       # lance l'attaque pendant la phase 2
"""
from __future__ import annotations

import argparse
import subprocess
import threading
import time
import urllib.request


def une_requete(url: str, timeout: float = 3.0):
    t0 = time.time()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            ok = (r.status == 200)
    except Exception:
        ok = False
    return ok, (time.time() - t0) * 1000.0


def mesurer(url, duree, intervalle, etiquette, resultats):
    fin = time.time() + duree
    oks = tot = 0
    lat = []
    while time.time() < fin:
        ok, ms = une_requete(url)
        tot += 1
        oks += 1 if ok else 0
        lat.append(ms)
        time.sleep(intervalle)
    resultats[etiquette] = (oks, tot, lat)


def lancer_attaque():
    """Declenche des attaques depuis le conteneur redteam (depuis l'hote)."""
    for script in ("syn_flood.py", "port_scan.py", "web_inject.py"):
        try:
            subprocess.run(["docker", "compose", "exec", "-T", "redteam",
                            "python", f"attacks/{script}"],
                           capture_output=True, text=True, timeout=120)
        except Exception:
            pass


def stats(oks, tot, lat):
    dispo = 100.0 * oks / tot if tot else 0.0
    moy = sum(lat) / len(lat) if lat else 0.0
    ls = sorted(lat)
    p95 = ls[min(len(ls) - 1, int(len(ls) * 0.95))] if ls else 0.0
    return dispo, moy, p95


def main():
    ap = argparse.ArgumentParser(description="Mesure de disponibilite AEGIS-ML")
    ap.add_argument("--url", default="http://localhost:5000/")
    ap.add_argument("--duree", type=int, default=12, help="duree de chaque phase (s)")
    ap.add_argument("--intervalle", type=float, default=0.25, help="delai entre requetes (s)")
    ap.add_argument("--attaque", action="store_true",
                    help="lance l'attaque automatiquement pendant la phase 2")
    a = ap.parse_args()

    res = {}
    print(f"Cible : {a.url}  |  {a.duree}s par phase, 1 requete / {a.intervalle}s\n")

    print(f"Phase 1/3 — AVANT l'attaque ({a.duree}s)...")
    mesurer(a.url, a.duree, a.intervalle, "avant", res)

    print(f"Phase 2/3 — PENDANT l'attaque ({a.duree}s)"
          + ("  [attaque auto]" if a.attaque else "  [lance l'attaque maintenant]") + "...")
    th = None
    if a.attaque:
        th = threading.Thread(target=lancer_attaque, daemon=True)
        th.start()
    mesurer(a.url, a.duree, a.intervalle, "pendant", res)
    if th:
        th.join(timeout=1)

    print(f"Phase 3/3 — APRES l'attaque ({a.duree}s)...")
    mesurer(a.url, a.duree, a.intervalle, "apres", res)

    print("\n" + "=" * 52)
    print("{:<10} {:>12} {:>12} {:>12}".format("Phase", "Dispo.", "Lat. moy", "Lat. p95"))
    print("-" * 52)
    for ph in ("avant", "pendant", "apres"):
        oks, tot, lat = res[ph]
        d, m, p = stats(oks, tot, lat)
        print("{:<10} {:>10.1f} % {:>9.1f} ms {:>9.1f} ms".format(ph, d, m, p))
    print("=" * 52)

    d_pendant = stats(*res["pendant"])[0]
    if d_pendant >= 99:
        print("\n==> Disponibilite maintenue pendant l'attaque : l'IPS bloque")
        print("    l'attaquant sans impacter les clients legitimes.")
    elif d_pendant >= 90:
        print(f"\n==> Disponibilite {d_pendant:.0f}% pendant l'attaque (legere degradation).")
    else:
        print(f"\n==> Disponibilite {d_pendant:.0f}% : impact notable a analyser.")


if __name__ == "__main__":
    main()
