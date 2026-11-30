# Architecture d'AEGIS-ML

## Astuce reseau : comment Suricata voit tout le trafic

Dans Docker, chaque conteneur a par defaut sa propre pile reseau isolee, donc une
sonde ne verrait que son propre trafic. Pour contourner cela SANS materiel :

- `target-app` possede la pile reseau (adresse 172.30.0.10).
- `suricata` et `aegis-engine` la PARTAGENT grace a `network_mode: "service:target-app"`.
  Ils voient donc exactement le trafic de la cible, et le moteur peut poser des
  regles nftables qui protegent la cible (meme pile = memes regles).
- `redteam` est separe : il attaque 172.30.0.10 depuis l'exterieur.
- `dashboard` est separe : il lit seulement le fichier eve.json partage.

```
  redteam  ──attaque──>  [ target-app + suricata + aegis-engine ]  (meme pile reseau)
                                        │ eve.json (volume partage)
                                        v
                                    dashboard
```

## Les 4 attaques et leur reponse
| Attaque        | Script             | Reponse IPS                         |
|----------------|--------------------|-------------------------------------|
| Port Scanning  | port_scan.py       | Alerte puis blocage si recidive     |
| SYN Flood      | syn_flood.py       | Limitation de debit + blocage       |
| Brute force    | brute_ssh.py       | Blocage / redirection honeypot      |
| SQLi + XSS     | web_inject.py      | HTTP 403 + blocage si repetition    |
