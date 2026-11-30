#!/bin/bash
set -e
/usr/sbin/sshd                 # demarre le serveur SSH en arriere-plan
exec python app.py             # puis l'application Flask (processus principal)
