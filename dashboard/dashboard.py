"""Dashboard SOC AEGIS-ML : alertes Suricata et résultats du moteur."""
import json
import os
import pandas as pd
import streamlit as st

EVENTS_PATH = "/runtime/events.jsonl"

st.set_page_config(page_title="AEGIS-ML SOC", layout="wide")
st.title("AEGIS-ML — Tableau de bord SOC")
st.caption("Surveillance des alertes et analyse de sécurité")


def load_events(limit=200):
    rows = []

    if not os.path.exists(EVENTS_PATH):
        return pd.DataFrame()

    with open(EVENTS_PATH, encoding="utf-8") as f:
        for line in f:
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue

            rows.append(event)

    return pd.DataFrame(rows[-limit:])


df = load_events()

if df.empty:
    st.info("Aucun événement disponible. Lancez un test depuis le conteneur redteam.")
else:
    col1, col2, col3, col4 = st.columns(4)

    col1.metric("Alertes chargées", len(df))
    col2.metric("Sources distinctes", df["source"].nunique())
    col3.metric("Alertes High", (df["severity"] == "High").sum())
    col4.metric("Alertes Medium", (df["severity"] == "Medium").sum())

    st.subheader("Dernières alertes")

    display_columns = [
        "timestamp",
        "source",
        "destination",
        "destination_port",
        "protocol",
        "signature",
        "severity",
        "prediction",
        "risk_score",
    ]

    available_columns = [c for c in display_columns if c in df.columns]

    st.dataframe(
        df[available_columns].iloc[::-1],
        use_container_width=True,
        hide_index=True,
    )

    st.subheader("Détails de l'analyse IA")

    if "prediction" in df.columns:
        predictions = df["prediction"].dropna()

        if predictions.empty:
            st.info("Les prédictions IA seront disponibles après l'intégration du modèle compatible avec le dataset du laboratoire.")
        else:
            st.write("Répartition des classes prédites :")
            st.bar_chart(predictions.value_counts())

    st.subheader("Détails des événements")

    selected_index = st.selectbox(
        "Choisir une alerte",
        options=list(range(len(df))),
        format_func=lambda i: (
            f"{df.iloc[i].get('timestamp', '')} — "
            f"{df.iloc[i].get('signature', 'Alerte inconnue')}"
        ),
    )

    st.json(df.iloc[selected_index].to_dict())

st.caption("AEGIS-ML SOC — Actualisez la page pour charger les nouveaux événements.")
