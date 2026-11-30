"""Tableau de bord SOC (squelette semaine 1).
Lit eve.json et affiche les dernieres alertes Suricata.
Sera enrichi (scores de risque, facteurs SHAP, MITRE ATT&CK) en semaine 3-4."""
import json
import os
import pandas as pd
import streamlit as st

EVE_PATH = "/var/log/suricata/eve.json"

st.set_page_config(page_title="AEGIS-ML SOC", layout="wide")
st.title("AEGIS-ML — Tableau de bord SOC")

def load_alerts(limit=200):
    rows = []
    if not os.path.exists(EVE_PATH):
        return pd.DataFrame()
    with open(EVE_PATH) as f:
        for line in f:
            try:
                e = json.loads(line)
            except json.JSONDecodeError:
                continue
            if e.get("event_type") == "alert":
                rows.append({
                    "horodatage": e.get("timestamp", ""),
                    "source": e.get("src_ip", ""),
                    "destination": e.get("dest_ip", ""),
                    "signature": e.get("alert", {}).get("signature", ""),
                })
    return pd.DataFrame(rows[-limit:])

df = load_alerts()
col1, col2 = st.columns(2)
col1.metric("Alertes chargees", len(df))
col2.metric("Sources distinctes", df["source"].nunique() if not df.empty else 0)

st.subheader("Dernieres alertes")
if df.empty:
    st.info("Aucune alerte pour l'instant. Lancez une attaque depuis le conteneur redteam.")
else:
    st.dataframe(df.iloc[::-1], use_container_width=True)

st.caption("Squelette semaine 1 — actualisez la page pour recharger.")
