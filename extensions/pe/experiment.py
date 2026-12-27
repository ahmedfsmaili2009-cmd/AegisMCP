"""Precomputed numeric summaries only. Synthetic smoke test by default."""

import numpy as np
import pandas as pd
from sklearn.metrics import roc_auc_score
from sklearn.ensemble import IsolationForest, RandomForestClassifier

COLS = ["size_kib", "sections", "imports", "resources"]


def analyze(table=None):
    if table is None:
        rng = np.random.default_rng(42)
        x = rng.poisson([200, 5, 80, 9], size=(200, 4))
        d = pd.DataFrame(x, columns=COLS)
        d["label"] = rng.integers(0, 2, size=len(d))
        d["family"] = np.repeat(np.arange(10), 20)
        d.loc[d.label == 1, "resources"] += 2
    else:
        if (
            table.suffix.lower() != ".csv"
            or not table.is_file()
            or table.stat().st_size > 3_000_000
        ):
            raise ValueError("Only authorized feature CSV tables up to 3 MB")
        d = pd.read_csv(table)
    if (
        list(d.columns) != COLS + ["label", "family"]
        or d.isna().any().any()
        or not np.isfinite(d[COLS].to_numpy(float)).all()
        or (d[COLS] < 0).any().any()
        or set(d.label) != {0, 1}
        or d.family.nunique() < 4
    ):
        raise ValueError("Bad table schema or values")
    # Assign whole families to a frozen split independent of labels.
    ids = sorted(d.family.unique())
    held = set(ids[-max(1, len(ids) // 4) :])
    is_test = d.family.isin(held)
    train = d[~is_test]
    test = d[is_test]
    if min(train.label.nunique(), test.label.nunique()) != 2:
        raise ValueError("Both splits need both classes")
    rf = RandomForestClassifier(n_estimators=40, random_state=42, n_jobs=1).fit(
        train[COLS], train.label
    )
    normal = train.loc[train.label == 0, COLS]
    iso = IsolationForest(n_estimators=40, n_jobs=1, random_state=42).fit(normal)
    return dict(
        source="synthetic fixture"
        if table is None
        else "local authorized feature table",
        shared_families=len(set(test.family) & set(train.family)),
        train=len(train),
        test=len(test),
        normal_train=len(normal),
        RF_AUC=float(roc_auc_score(test.label, rf.predict_proba(test[COLS])[:, 1])),
        isolation_AUC=float(roc_auc_score(test.label, -iso.score_samples(test[COLS]))),
        limit="Anomaly is not evidence of zero-day activity.",
    )
