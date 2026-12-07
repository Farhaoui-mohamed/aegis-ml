"""Dashboard SOC AEGIS-ML : alertes Suricata et prédictions IA."""
import json
import os
import pandas as pd
import streamlit as st

EVENTS_PATH = "/runtime/events.jsonl"

st.set_page_config(page_title="AEGIS-ML SOC", layout="wide")
st.title("AEGIS-ML — Tableau de bord SOC")
st.caption("Surveillance Suricata et classification IA des flux")


def load_events(limit=500):
    rows = []

    if not os.path.exists(EVENTS_PATH):
        return pd.DataFrame()

    with open(EVENTS_PATH, encoding="utf-8") as f:
        for line in f:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue

    return pd.DataFrame(rows[-limit:])


df = load_events()

if df.empty:
    st.info("Aucun événement disponible. Lancez un test depuis le conteneur redteam.")

else:
    # Compatibilité avec les anciennes alertes sans event_type.
    if "event_type" not in df.columns:
        df["event_type"] = "alert"
    else:
        df["event_type"] = df["event_type"].fillna("alert")

    alerts = df[df["event_type"] == "alert"].copy()
    predictions = df[df["event_type"] == "prediction"].copy()

    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Alertes Suricata", len(alerts))
    col2.metric("Flux classifiés par IA", len(predictions))
    col3.metric(
        "Alertes High",
        (alerts["severity"] == "High").sum()
        if "severity" in alerts else 0
    )
    col4.metric(
        "Alertes Medium",
        (alerts["severity"] == "Medium").sum()
        if "severity" in alerts else 0
    )

    st.subheader("Dernières alertes Suricata")

    if alerts.empty:
        st.info("Aucune alerte Suricata disponible.")
    else:
        columns = [
            "timestamp", "source", "destination",
            "destination_port", "protocol", "signature",
            "severity", "prediction", "risk_score"
        ]
        available = [c for c in columns if c in alerts.columns]
        st.dataframe(
            alerts[available].iloc[::-1],
            use_container_width=True,
            hide_index=True
        )

    st.subheader("Analyse IA — Modèle laboratoire")

    if predictions.empty:
        st.info("Aucune prédiction IA disponible pour le moment.")
    else:
        st.write("Répartition des classes prédites :")
        st.bar_chart(predictions["prediction"].value_counts())

        prediction_columns = [
            "timestamp", "source", "destination",
            "destination_port", "prediction", "confidence"
        ]
        available = [
            c for c in prediction_columns if c in predictions.columns
        ]
        st.dataframe(
            predictions[available].iloc[::-1],
            use_container_width=True,
            hide_index=True
        )

    st.subheader("Détails des événements")

    df = df.reset_index(drop=True)

    selected_index = st.selectbox(
        "Choisir un événement",
        options=list(range(len(df))),
        format_func=lambda i: (
            f"{df.iloc[i].get('timestamp', '')} — "
            f"{df.iloc[i].get('event_type', 'alert')} — "
            f"{df.iloc[i].get('signature', 'Classification IA')}"
        ),
    )

    st.json(df.iloc[selected_index].to_dict())

st.caption("AEGIS-ML SOC — Actualisez la page pour charger les nouveaux événements.")
