FROM python:3.11-slim

# Serveur SSH pour le scenario de brute force
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /var/run/sshd

# Compte de test (mot de passe faible VOLONTAIREMENT : cible du brute force en labo)
RUN useradd -m -s /bin/bash labuser && echo 'labuser:Password123' | chpasswd

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py entrypoint.sh ./
RUN chmod +x entrypoint.sh

EXPOSE 5000 22
ENTRYPOINT ["./entrypoint.sh"]
