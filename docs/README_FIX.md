# AEGIS-ML — Correctif performance du dashboard

Probleme : le dashboard reclassait les flux UN PAR UN a chaque rafraichissement,
ce qui le rendait tres lent (page blanche/figee) quand eve.json etait gros.

Correctif :
- `dashboard/ai_detector.py` : classification VECTORISEE (un seul appel au modele
  sur tout le lot) + limite aux 2000 derniers flux. ~5000 flux classes en < 1 s.
- `dashboard/dashboard.py` : mise en cache (ne recalcule que si eve.json a change).

Installation :
  unzip -o aegis-dashboard-fix.zip -d .
  docker compose up -d --build dashboard
