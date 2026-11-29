import numpy as np, pandas as pd
from sklearn.model_selection import GroupKFold
from sklearn.metrics import roc_auc_score, average_precision_score
from features import build_model_inputs, purl_without_version
from Train import make_model

raw = pd.read_csv("dataset.csv")
X = build_model_inputs(raw)
pkg = purl_without_version(raw["purl"])

for t in ["target_ghsa_low_count_90d","target_ghsa_moderate_count_90d", "target_ghsa_high_count_90d",
          "target_ghsa_critical_count_90d"]:
    y = raw[t].fillna(0).clip(lower=0).to_numpy()
    aucs, prs = [], []
    for fit, hold in GroupKFold(n_splits=5).split(X, y, groups=pkg):
        keep = (pkg.iloc[hold] != "pkg:npm/n8n").to_numpy()
        yb = (y[hold][keep] > 0).astype(int)
        if not 0 < yb.sum() < len(yb):
            continue
        m = make_model(max(y[fit].mean(), 1e-5)).fit(X.iloc[fit], y[fit])
        p = m.predict(X.iloc[hold])[keep]
        aucs.append(roc_auc_score(yb, p)); prs.append(average_precision_score(yb, p))
    print(t, "AUC per fold:", np.round(aucs, 2), "mean:", round(np.mean(aucs), 3),
          "| PR-AUC mean:", round(np.mean(prs), 3))