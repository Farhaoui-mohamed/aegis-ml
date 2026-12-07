FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nftables iptables \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /engine

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY engine.py .
COPY model_predictor.py .

CMD ["python", "-u", "engine.py"]
