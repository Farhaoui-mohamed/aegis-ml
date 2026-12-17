"""AEGIS-ML — Bloc 7 — Tableau de bord SOC (alertes, scores, MITRE, actions)."""
import json
import os
import pandas as pd
import streamlit as st

ALERTS = "/runtime/alerts.json"
ACTIONS = "/runtime/actions.log"

st.set_page_config(page_title="AEGIS-ML SOC", layout="wide")
st.title("AEGIS-ML — Centre de supervision (SOC)")


def charger_alertes():
    if not os.path.exists(ALERTS):
        return pd.DataFrame()
    lignes = []
    with open(ALERTS) as f:
        for l in f:
            l = l.strip()
            if not l:
                continue
            try:
                lignes.append(json.loads(l))
            except json.JSONDecodeError:
                continue
    return pd.DataFrame(lignes)


def charger_actions():
    if not os.path.exists(ACTIONS) or os.path.getsize(ACTIONS) == 0:
        return pd.DataFrame()
    try:
        return pd.read_csv(ACTIONS, sep=";",
                           names=["IP", "classe", "score", "action"])
    except Exception:
        return pd.DataFrame()


df = charger_alertes()
act = charger_actions()

c1, c2, c3, c4 = st.columns(4)
c1.metric("Alertes", len(df))
c2.metric("Sources distinctes", df["source"].nunique() if not df.empty else 0)
nb_bloquees = (act[act["action"].str.contains("BLOCAGE", na=False)]["IP"].nunique()
               if not act.empty else 0)
c3.metric("IP bloquees", nb_bloquees)
c4.metric("Score max", f"{df['score_risque'].max():.2f}" if not df.empty else "0")

if not df.empty:
    col1, col2 = st.columns(2)
    with col1:
        st.subheader("Alertes par type d'attaque")
        st.bar_chart(df["classe"].value_counts())
    with col2:
        st.subheader("Principales sources")
        st.bar_chart(df["source"].value_counts().head(5))

    st.subheader("Dernieres alertes")
    cols = [c for c in ["horodatage", "source", "port", "classe",
                        "score_risque", "mitre"] if c in df.columns]
    st.dataframe(df[cols].iloc[::-1].head(50), use_container_width=True)
else:
    st.info("Aucune alerte pour l'instant. Lancez une attaque depuis le conteneur redteam.")

st.subheader("Actions de prevention appliquees")
if not act.empty:
    st.dataframe(act.iloc[::-1].head(30), use_container_width=True)
else:
    st.info("Aucune action de prevention pour l'instant.")

if st.button("Rafraichir"):
    st.rerun()
st.caption("Source des donnees : volume /runtime. Cliquez Rafraichir pour recharger.")
