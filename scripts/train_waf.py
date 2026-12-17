"""
AEGIS-ML — Entrainement du WAF NLP (TF-IDF + Linear SVM).

Classifie une requete HTTP (URL + parametres + corps) en 'normal' ou 'malveillant'
(SQLi / XSS / path traversal). Repond a l'exigence du cahier des charges :
"classifieur NLP (TF-IDF + modele lineaire) inspectant les requetes HTTP".

Deux sources possibles :
  --csic <fichier.csv>  : dataset CSIC 2010 (Kaggle). Detection robuste des colonnes.
  (defaut)              : jeu de secours synthetique integre (payloads realistes),
                         pour obtenir un modele fonctionnel immediatement.

Sortie : models/waf_model.joblib (+ metadonnees).
"""
from __future__ import annotations
import argparse, json, os, random, sys
import joblib
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.svm import LinearSVC
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report

RACINE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SORTIE = os.path.join(RACINE, "models", "waf_model.joblib")
META = os.path.join(RACINE, "models", "waf_metadata.json")


def jeu_synthetique(n=900):
    """Genere des requetes normales et malveillantes (SQLi, XSS, traversal)."""
    rng = random.Random(42)
    mots = ["produit", "chaise", "bureau", "livre", "ordinateur", "cafe", "stylo",
            "ecran", "clavier", "souris", "table", "lampe", "sac", "montre"]
    normaux = []
    for _ in range(n):
        t = rng.choice([
            f"q={rng.choice(mots)}{rng.randint(1,999)}",
            f"search={rng.choice(mots)}+{rng.choice(mots)}",
            f"username=user{rng.randint(1,500)}&password=motdepasse{rng.randint(1,99)}",
            f"page={rng.randint(1,50)}&tri=prix",
            f"id={rng.randint(1,10000)}",
            f"category={rng.choice(mots)}&limit={rng.randint(10,100)}",
            f"nom={rng.choice(['alice','bob','karim','sofia','yassine'])}&ville=tunis",
        ])
        normaux.append(t)

    sqli = ["' OR '1'='1", "admin'--", "' OR 1=1--", "1' UNION SELECT username,password FROM users--",
            "'; DROP TABLE users;--", "' OR 'x'='x", "1 OR 1=1", "') OR ('1'='1",
            "admin' #", "' UNION SELECT NULL,NULL--", "1; SELECT * FROM information_schema.tables",
            "' AND SLEEP(5)--", "%27%20OR%20%271%27%3D%271"]
    xss = ["<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "<svg onload=alert(1)>",
           "javascript:alert(document.cookie)", "<body onload=alert('xss')>",
           "<iframe src=javascript:alert(1)>", "\"><script>alert(String.fromCharCode(88))</script>",
           "<a href='javascript:void(0)' onclick='alert(1)'>", "<input onfocus=alert(1) autofocus>"]
    traversal = ["../../etc/passwd", "..%2f..%2fetc%2fpasswd", "....//....//etc/passwd",
                 "/var/www/../../etc/shadow"]
    bruts = sqli + xss + traversal
    champs = ["q", "search", "username", "id", "input", "data"]
    malveillants = []
    for _ in range(n):
        p = rng.choice(bruts)
        malveillants.append(f"{rng.choice(champs)}={p}")

    textes = normaux + malveillants
    labels = ["normal"] * len(normaux) + ["malveillant"] * len(malveillants)
    return textes, labels


def charger_csic(chemin):
    import pandas as pd
    df = pd.read_csv(chemin)
    cols = {c.lower(): c for c in df.columns}
    # colonne texte probable
    col_txt = next((cols[c] for c in cols if c in
                    ("payload", "request", "url", "uri", "content", "query")), None)
    col_lab = next((cols[c] for c in cols if c in
                    ("label", "classification", "class", "type", "target")), None)
    if col_txt is None or col_lab is None:
        sys.exit(f"CSIC : colonnes texte/label introuvables parmi {list(df.columns)}")
    textes = df[col_txt].astype(str).tolist()
    bruts = df[col_lab].astype(str).str.lower()
    labels = ["malveillant" if any(k in v for k in ("anom", "attack", "malic", "1"))
              else "normal" for v in bruts]
    return textes, labels


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--csic", help="chemin du CSV CSIC 2010 (sinon jeu synthetique)")
    args = ap.parse_args()

    if args.csic:
        textes, labels = charger_csic(args.csic)
        source = f"CSIC 2010 ({os.path.basename(args.csic)})"
    else:
        textes, labels = jeu_synthetique()
        source = "jeu synthetique integre"
    print(f"Source : {source} — {len(textes)} requetes")

    Xtr, Xte, ytr, yte = train_test_split(textes, labels, test_size=0.2,
                                          random_state=42, stratify=labels)
    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(analyzer="char_wb", ngram_range=(1, 4), min_df=1)),
        ("svm", LinearSVC(class_weight="balanced")),
    ])
    pipe.fit(Xtr, ytr)
    print(classification_report(yte, pipe.predict(Xte), zero_division=0))

    os.makedirs(os.path.dirname(SORTIE), exist_ok=True)
    joblib.dump(pipe, SORTIE)
    json.dump({"source": source, "n_requetes": len(textes),
               "classes": sorted(set(labels)), "modele": "TF-IDF(char) + LinearSVC"},
              open(META, "w"), indent=2, ensure_ascii=False)
    print(f"Modele WAF sauvegarde : {SORTIE}")


if __name__ == "__main__":
    main()
