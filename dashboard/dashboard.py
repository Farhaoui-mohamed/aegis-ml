"""
AEGIS-ML — Tableau de bord SOC (design professionnel).

Suricata = capteur. L'IA (module ai_detector) tourne ICI : elle lit les flux,
les classe en direct, affiche les verdicts et écrit runtime/alerts.json. Le
moteur (aegis-engine) applique les blocages à partir de ces verdicts.
"""
from __future__ import annotations

import json
import os
import time
import urllib.request
from datetime import datetime

import pandas as pd
import streamlit as st

import ai_detector as ai

try:
    import plotly.express as px
    import plotly.graph_objects as go
    HAS_PLOTLY = True
except Exception:
    HAS_PLOTLY = False

try:
    from streamlit_autorefresh import st_autorefresh
    HAS_AUTOREFRESH = True
except Exception:
    HAS_AUTOREFRESH = False

EVE = os.environ.get("AEGIS_EVE", "/var/log/suricata/eve.json")
ALERTS = os.environ.get("AEGIS_ALERTS", "/runtime/alerts.json")
ACTIONS = os.environ.get("AEGIS_ACTIONS", "/runtime/actions.log")
TARGET_URL = os.environ.get("AEGIS_TARGET", "http://target-app:5000/")
UPTIME_LOG = os.environ.get("AEGIS_UPTIME", "/runtime/uptime.jsonl")


def maj_disponibilite(url=TARGET_URL, timeout=2.0):
    """Ping le service, enregistre le point, renvoie (en_ligne, dispo%, latence_moy).

    Mesure ACTIVE (le dashboard envoie une vraie requete) : prouve en direct que le
    service reste joignable pour un client legitime, meme pendant une attaque.
    Les points sont conserves sur une fenetre glissante de 5 minutes.
    """
    t0 = time.time()
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            en_ligne = (r.status == 200)
    except Exception:
        en_ligne = False
    ms = (time.time() - t0) * 1000.0

    pts = []
    try:
        if os.path.exists(UPTIME_LOG):
            with open(UPTIME_LOG) as f:
                pts = f.read().splitlines()[-299:]
        pts.append(json.dumps({"ts": time.time(), "up": int(en_ligne), "ms": round(ms, 1)}))
        with open(UPTIME_LOG, "w") as f:
            f.write("\n".join(pts) + "\n")
    except OSError:
        pts = [json.dumps({"ts": time.time(), "up": int(en_ligne), "ms": round(ms, 1)})]

    recents, maintenant = [], time.time()
    for ligne in pts:
        try:
            e = json.loads(ligne)
            if maintenant - e["ts"] <= 300:
                recents.append(e)
        except Exception:
            pass
    if not recents:
        recents = [{"up": int(en_ligne), "ms": ms}]
    dispo = 100.0 * sum(e["up"] for e in recents) / len(recents)
    lat = sum(e["ms"] for e in recents) / len(recents)
    return en_ligne, dispo, lat

COULEURS = {"DoS": "#f43f5e", "PortScan": "#f59e0b", "BruteForce": "#a855f7",
            "WebAttack": "#ec4899", "Anomalie": "#06b6d4", "Normal": "#22c55e"}
PLOT_BG = "rgba(0,0,0,0)"

st.set_page_config(page_title="AEGIS-ML • SOC", page_icon="🛡️",
                   layout="wide", initial_sidebar_state="expanded")

# --------------------------------------------------------------------------- #
# Thème
# --------------------------------------------------------------------------- #
st.markdown("""
<style>
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&display=swap');
html, body, [class*="css"] { font-family: 'Inter', system-ui, sans-serif; }
.stApp { background: radial-gradient(1200px 600px at 20% -10%, #0d1830 0%, #070b16 55%); }
.block-container { padding-top: 1.2rem; padding-bottom: 2.5rem; max-width: 1500px; }
#MainMenu, footer, header { visibility: hidden; }
section[data-testid="stSidebar"] { background:#0b1222; border-right:1px solid #1e293b; }

.hdr { display:flex; align-items:center; justify-content:space-between;
  padding:1rem 1.4rem; border-radius:18px; margin-bottom:1rem;
  background:linear-gradient(100deg,#0b1222 0%,#101c38 55%,#0b1222 100%);
  border:1px solid #243049; box-shadow:0 10px 30px rgba(0,0,0,.35); }
.hdr-title { font-size:1.55rem; font-weight:800; color:#f1f5f9; letter-spacing:.3px; }
.hdr-sub { color:#64748b; font-size:.85rem; margin-top:.15rem; }
.badge { padding:.3rem .8rem; border-radius:999px; font-size:.78rem; font-weight:700; }
.b-ai { background:#2e1065; color:#d8b4fe; border:1px solid #6d28d9; }
.dot { height:9px; width:9px; border-radius:50%; display:inline-block; margin-right:6px;
  background:#22c55e; box-shadow:0 0 8px #22c55e; }

.ai-strip { background:linear-gradient(90deg,#15123a 0%,#0f172a 100%);
  border:1px solid #6d28d9; border-radius:14px; padding:.8rem 1.2rem; color:#e9d5ff;
  font-size:.92rem; margin-bottom:1rem; }

.kpi { position:relative; background:#0f1728; border:1px solid #1e293b;
  border-radius:16px; padding:1.05rem 1.15rem; overflow:hidden; }
.kpi:before { content:""; position:absolute; top:0; left:0; right:0; height:3px;
  background:var(--accent, #38bdf8); opacity:.9; }
.kpi .lbl { color:#8b9bb4; font-size:.72rem; text-transform:uppercase; letter-spacing:.8px; font-weight:600; }
.kpi .val { color:#f8fafc; font-size:2rem; font-weight:800; line-height:1.05; margin-top:.25rem; }
.kpi .hint { color:#5b6b85; font-size:.73rem; margin-top:.25rem; }

.card { background:#0f1728; border:1px solid #1e293b; border-radius:16px; padding:1rem 1.1rem; }
.sect { color:#e2e8f0; font-weight:700; font-size:1.02rem; margin:.3rem 0 .5rem 0;
  padding-left:.6rem; border-left:3px solid #38bdf8; }
.feed-row { display:flex; align-items:center; justify-content:space-between;
  padding:.55rem .8rem; border-radius:10px; margin-bottom:.4rem; background:#0b1222;
  border:1px solid #1b2742; }
.sev { padding:.15rem .6rem; border-radius:999px; font-size:.72rem; font-weight:700; }
.sev-c { background:#7f1d1d; color:#fecaca; } .sev-e { background:#78350f; color:#fed7aa; }
.sev-m { background:#334155; color:#cbd5e1; }
.mono { font-family:ui-monospace, monospace; color:#cbd5e1; font-size:.82rem; }
</style>
""", unsafe_allow_html=True)


# --------------------------------------------------------------------------- #
# Données
# --------------------------------------------------------------------------- #
def charger_actions() -> pd.DataFrame:
    if not os.path.exists(ACTIONS) or os.path.getsize(ACTIONS) == 0:
        return pd.DataFrame()
    try:
        return pd.read_csv(ACTIONS, sep=";", names=["IP", "classe", "score", "action"])
    except Exception:
        return pd.DataFrame()


def severite(s):
    return "Critique" if s >= 0.85 else ("Élevée" if s >= 0.65 else "Moyenne")


# Barre latérale
st.sidebar.markdown("## 🛡️ AEGIS-ML")
st.sidebar.markdown("##### Console SOC")
st.sidebar.markdown("---")
auto = st.sidebar.toggle("Analyse automatique (IA)", value=True)
intervalle = st.sidebar.slider("Intervalle (s)", 3, 30, 5)
if auto and HAS_AUTOREFRESH:
    st_autorefresh(interval=intervalle * 1000, key="refresh")
elif auto and not HAS_AUTOREFRESH:
    st.sidebar.caption("`streamlit-autorefresh` absent.")

# L'IA travaille ici (mise en cache : on ne reclasse que si eve.json a change)
meta = ai.info_modele()


@st.cache_data(ttl=intervalle, show_spinner="Analyse des flux par l'IA...")
def _analyser(signature):
    a, n = ai.detecter(EVE)
    ai.ecrire_alertes(ALERTS, a)       # verdicts transmis au moteur d'application
    return a, n


try:
    _st = os.stat(EVE)
    _sig = (round(_st.st_mtime, 1), _st.st_size)
except FileNotFoundError:
    _sig = (0, 0)
alertes, nb_flux = _analyser(_sig)
df = pd.DataFrame(alertes)
act = charger_actions()
if not df.empty:
    df["dt"] = pd.to_datetime(df["horodatage"], errors="coerce", utc=True)

classes_dispo = sorted(df["classe"].unique()) if not df.empty else []
filtre = st.sidebar.multiselect("Filtrer par type", classes_dispo, default=classes_dispo)
if not df.empty and filtre:
    df = df[df["classe"].isin(filtre)]
st.sidebar.markdown("---")
if st.sidebar.button("🔄 Analyser maintenant", use_container_width=True):
    st.rerun()
st.sidebar.caption("Suricata = capteur · IA = dashboard")

# En-tête
modele = meta.get("nom_modele", "IA")
st.markdown(f"""
<div class="hdr">
  <div>
    <div class="hdr-title">🛡️ AEGIS-ML — Centre de supervision SOC</div>
    <div class="hdr-sub">IDPS hybride · Détection par Intelligence Artificielle · TEK-UP</div>
  </div>
  <div style="text-align:right;">
    <span class="badge b-ai">🧠 Moteur IA : {modele}</span>
    <div class="hdr-sub" style="margin-top:.4rem;"><span class="dot"></span>Système actif · {datetime.now().strftime('%H:%M:%S')}</div>
  </div>
</div>
""", unsafe_allow_html=True)

st.markdown(f"""
<div class="ai-strip">
  🧠 <b>Détection par IA</b> — modèle <b>{modele}</b> ·
  {meta.get('nb_caracteristiques', 20)} caractéristiques · {len(meta.get('classes', []))} classes ·
  <b>{nb_flux}</b> flux analysés en direct dans le dashboard · Suricata = capteur uniquement.
</div>
""", unsafe_allow_html=True)

# Disponibilité du service (mesure active, en direct)
en_ligne, dispo_pct, lat_moy = maj_disponibilite()
_etat = "🟢 EN LIGNE" if en_ligne else "🔴 INJOIGNABLE"
_coul = "#22c55e" if en_ligne else "#f43f5e"
st.markdown(f"""
<div class="ai-strip" style="border-left:4px solid {_coul}">
  🩺 <b style="color:{_coul}">Disponibilité du service : {_etat}</b> ·
  <b>{dispo_pct:.1f}%</b> sur les 5 dernières minutes · latence moyenne <b>{lat_moy:.0f} ms</b> ·
  mesure active depuis le dashboard (prouve la continuité de service pour les clients légitimes).
</div>
""", unsafe_allow_html=True)

# KPIs
total = len(df)
sources = df["source"].nunique() if not df.empty else 0
score_max = df["score_risque"].max() if not df.empty else 0.0
critiques = int((df["score_risque"] >= 0.85).sum()) if not df.empty else 0
bloquees = (act[act["action"].astype(str).str.contains("BLOCAGE", na=False)]["IP"].nunique()
            if not act.empty else 0)
limitees = (act[act["action"].astype(str).str.contains("LIMITATION", na=False)]["IP"].nunique()
            if not act.empty else 0)


def kpi(col, label, val, accent, hint):
    col.markdown(f'<div class="kpi" style="--accent:{accent}"><div class="lbl">{label}</div>'
                 f'<div class="val">{val}</div><div class="hint">{hint}</div></div>',
                 unsafe_allow_html=True)


k1, k2, k3, k4, k5 = st.columns(5)
kpi(k1, "Flux analysés (IA)", nb_flux, "#a855f7", "classés par le modèle")
kpi(k2, "Alertes", total, "#38bdf8", "flux malveillants")
kpi(k3, "Sources hostiles", sources, "#f59e0b", "IP distinctes")
kpi(k4, "Alertes critiques", critiques, "#f43f5e", "score ≥ 0.85")
kpi(k5, "IP bloquées", bloquees, "#22c55e", "réponse du moteur")
st.markdown("")

if df.empty:
    st.info("🟢 Aucune menace détectée par l'IA. Lancez une attaque (ou `bash demo.sh`) "
            "pour voir le dashboard s'animer.")
    st.stop()

# Jauge + donut + chronologie
j, d1, d2 = st.columns([0.8, 1, 1.5])
with j:
    st.markdown('<div class="sect">Niveau de menace</div>', unsafe_allow_html=True)
    if HAS_PLOTLY:
        fig = go.Figure(go.Indicator(
            mode="gauge+number", value=round(score_max * 100),
            number={"suffix": "%", "font": {"color": "#f8fafc", "size": 34}},
            gauge={"axis": {"range": [0, 100], "tickcolor": "#475569"},
                   "bar": {"color": "#f43f5e"},
                   "bgcolor": "rgba(0,0,0,0)",
                   "steps": [{"range": [0, 65], "color": "#14532d"},
                             {"range": [65, 85], "color": "#78350f"},
                             {"range": [85, 100], "color": "#7f1d1d"}]}))
        fig.update_layout(template="plotly_dark", height=250,
                          margin=dict(t=10, b=0, l=20, r=20), paper_bgcolor=PLOT_BG)
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.metric("Score max", f"{score_max:.2f}")

with d1:
    st.markdown('<div class="sect">Répartition (verdicts IA)</div>', unsafe_allow_html=True)
    rep = df["classe"].value_counts().reset_index()
    rep.columns = ["classe", "nb"]
    if HAS_PLOTLY:
        fig = px.pie(rep, names="classe", values="nb", hole=0.62,
                     color="classe", color_discrete_map=COULEURS)
        fig.update_layout(template="plotly_dark", height=250, showlegend=True,
                          margin=dict(t=10, b=10, l=0, r=0), paper_bgcolor=PLOT_BG,
                          legend=dict(font=dict(size=11)))
        fig.update_traces(textinfo="percent")
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.bar_chart(rep.set_index("classe"))

with d2:
    st.markdown('<div class="sect">Chronologie des détections</div>', unsafe_allow_html=True)
    if "dt" in df.columns and df["dt"].notna().any():
        chrono = (df.dropna(subset=["dt"]).set_index("dt")
                  .groupby([pd.Grouper(freq="10s"), "classe"]).size().reset_index(name="nb"))
        if HAS_PLOTLY:
            fig = px.area(chrono, x="dt", y="nb", color="classe", color_discrete_map=COULEURS)
            fig.update_layout(template="plotly_dark", height=250, legend_title_text="",
                              margin=dict(t=10, b=0, l=0, r=0), paper_bgcolor=PLOT_BG,
                              xaxis_title="", yaxis_title="alertes")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.area_chart(chrono.pivot_table(index="dt", columns="classe", values="nb", fill_value=0))

# Top sources + MITRE
s1, s2 = st.columns(2)
with s1:
    st.markdown('<div class="sect">Top sources hostiles</div>', unsafe_allow_html=True)
    top = df["source"].value_counts().head(6).reset_index()
    top.columns = ["source", "nb"]
    if HAS_PLOTLY:
        fig = px.bar(top, x="nb", y="source", orientation="h", text="nb",
                     color_discrete_sequence=["#f59e0b"])
        fig.update_layout(template="plotly_dark", height=260, margin=dict(t=10, b=0, l=0, r=0),
                          paper_bgcolor=PLOT_BG, xaxis_title="", yaxis_title="",
                          yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.bar_chart(top.set_index("source"))
with s2:
    st.markdown('<div class="sect">Techniques MITRE ATT&CK</div>', unsafe_allow_html=True)
    mit = df["mitre"].value_counts().head(6).reset_index()
    mit.columns = ["technique", "nb"]
    if HAS_PLOTLY:
        fig = px.bar(mit, x="nb", y="technique", orientation="h", text="nb",
                     color_discrete_sequence=["#a855f7"])
        fig.update_layout(template="plotly_dark", height=260, margin=dict(t=10, b=0, l=0, r=0),
                          paper_bgcolor=PLOT_BG, xaxis_title="", yaxis_title="",
                          yaxis=dict(autorange="reversed"))
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.bar_chart(mit.set_index("technique"))

# Flux de menaces (threat feed) — 8 dernières alertes
st.markdown('<div class="sect">Flux de menaces en direct</div>', unsafe_allow_html=True)
cls_sev = {"Critique": "sev-c", "Élevée": "sev-e", "Moyenne": "sev-m"}
for a in alertes[-8:][::-1]:
    sv = severite(a["score_risque"])
    st.markdown(f"""
    <div class="feed-row">
      <div><span class="sev {cls_sev[sv]}">{sv}</span>
           &nbsp;<b style="color:{COULEURS.get(a['classe'],'#e2e8f0')}">{a['classe']}</b>
           &nbsp;<span class="mono">{a['source']} → {a['destination']}:{a['port']}</span></div>
      <div class="mono">conf {a['confiance']:.0%} · risque {a['score_risque']:.2f} · {a['mitre'].split(' ')[0]}</div>
    </div>""", unsafe_allow_html=True)

# Explication IA de la dernière alerte
st.markdown('<div class="sect">Décision de l\'IA — dernière alerte</div>', unsafe_allow_html=True)
derniere = alertes[-1]
proba = derniere.get("probabilites", {})
expl = derniere.get("explication", [])
if expl:
    lignes = "".join(
        f"<div style='display:flex;justify-content:space-between;font-size:0.85rem'>"
        f"<span class='mono'>{e['variable']}</span>"
        f"<span style='color:{'#f43f5e' if e['contribution'] >= 0 else '#22c55e'}'>"
        f"{e['contribution']:+.2f}</span></div>"
        for e in expl)
    expl_html = (f"<br><b style='color:#e2e8f0'>Pourquoi (SHAP · top-3)</b>"
                 f"<div style='margin-top:4px'>{lignes}</div>")
elif derniere["classe"] == "Anomalie":
    expl_html = ("<br><b style='color:#e2e8f0'>Pourquoi</b><br>"
                 "<span style='font-size:0.85rem'>Comportement atypique "
                 "(Isolation Forest, non supervisé)</span>")
else:
    expl_html = ""
if proba:
    e1, e2 = st.columns([1, 1.5])
    e1.markdown(f"<div class='card'><b style='color:#e2e8f0'>Flux analysé</b><br>"
                f"<span class='mono'>{derniere['source']} → port {derniere['port']}</span><br><br>"
                f"<b style='color:{COULEURS.get(derniere['classe'],'#fff')}'>Verdict IA : {derniere['classe']}</b> "
                f"({derniere['confiance']:.0%})<br>"
                f"<span class='mono'>{derniere['mitre']}</span>"
                f"{expl_html}</div>", unsafe_allow_html=True)
    pdf = (pd.DataFrame({"classe": list(proba.keys()), "proba": list(proba.values())})
           .sort_values("proba", ascending=False))
    if HAS_PLOTLY:
        fig = px.bar(pdf, x="proba", y="classe", orientation="h",
                     color="classe", color_discrete_map=COULEURS, text="proba")
        fig.update_traces(texttemplate="%{text:.0%}")
        fig.update_layout(template="plotly_dark", height=230, showlegend=False,
                          margin=dict(t=10, b=0, l=0, r=0), paper_bgcolor=PLOT_BG,
                          xaxis_title="probabilité", yaxis_title="", yaxis=dict(autorange="reversed"))
        e2.plotly_chart(fig, use_container_width=True)
    else:
        e2.bar_chart(pdf.set_index("classe"))

# Actions de prévention
st.markdown('<div class="sect">Actions de prévention (moteur d\'application)</div>', unsafe_allow_html=True)
if not act.empty:
    st.dataframe(act.iloc[::-1].head(30), use_container_width=True, height=240)
else:
    st.info("Aucune action de prévention pour l'instant.")

st.caption(f"AEGIS-ML SOC · IA ({modele}) · {nb_flux} flux analysés · "
           f"{total} alertes · {bloquees} IP bloquées · {limitees} IP limitées · "
           f"Suricata = capteur")
