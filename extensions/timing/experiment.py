"""CMU public timing features only. Offline session separation. No input capture."""

import pandas as pd
import numpy as np
from io import BytesIO


def analyze(raw):
    d = pd.read_csv(BytesIO(raw))
    cols = list(d.columns[3:])
    if not np.isfinite(d[cols].values).all() or set(d.sessionIndex) != set(range(1, 9)):
        raise ValueError("Invalid timing table")
    # Historical within-subject distance only. No templates stored.
    total_a = total_b = fa = fr = 0
    for person, group in d.groupby("subject"):
        train = group[group.sessionIndex <= 4][cols].to_numpy()
        validation = group[group.sessionIndex.isin([5, 6])][cols].to_numpy()
        med = np.median(train, axis=0)
        scale = np.maximum(np.median(abs(train - med), axis=0), 0.01)

        def dist(x):
            return np.mean(abs(x - med) / scale, axis=1)

        limit = np.quantile(dist(validation), 0.95)
        held = d[d.sessionIndex > 6]
        selected = dist(held[cols].to_numpy()) <= limit
        own = (held.subject == person).to_numpy()
        fa += int(sum(selected & ~own))
        fr += int(sum(~selected & own))
        total_a += int(sum(~own))
        total_b += int(sum(own))
    return dict(
        task="CMU timing benchmark only",
        sessions="1-4 train, 5-6 threshold, 7-8 test",
        rows=len(d),
        participants=int(d.subject.nunique()),
        other_pairs=total_a,
        same_pairs=total_b,
        false_accept=fa,
        false_reject=fr,
        FAR=fa / total_a,
        FRR=fr / total_b,
    )
