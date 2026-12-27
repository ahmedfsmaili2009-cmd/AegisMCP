"""Three sequential IID clients on one CPU, common preprocessing fit once on pooled training data."""

import time
import numpy as np
from scipy.special import expit
from aegis.ingestion import load
from aegis.models import training, pipeline
from aegis.evaluation import evaluate


def simulate():
    start = time.perf_counter()
    data = load()
    train, y = training(data)
    prep = pipeline("LR")["features"].fit(train)

    def design(v):
        return np.column_stack([np.ones(len(v)), prep.transform(v)])

    x = design(train)
    test = {c: design(data[c][0]) for c in [21, 44]}
    all_ids = np.arange(len(x))
    parts = np.array_split(np.random.default_rng(42).permutation(len(x)), 3)

    def step(w, idx):
        for _ in range(2):
            a = x[idx]
            w = w - 0.15 * (a.T @ (expit(a @ w) - y[idx])) / len(idx)
        return w

    fed = np.zeros(x.shape[1])
    central = fed.copy()
    local = [fed.copy() for _ in parts]
    for _ in range(10):
        central = step(central, all_ids)
        local = [step(w, idx) for w, idx in zip(local, parts)]
        fed = sum(step(fed, idx) * len(idx) / len(x) for idx in parts)
    scores = {}
    for name, w in zip(
        ["central", "fedavg", "local1", "local2", "local3"], [central, fed, *local]
    ):
        scores[name] = {}
        for cid, xt in test.items():
            r = evaluate(expit(xt @ w), data[cid][1], cid, [20])[0][0]
            scores[name][str(cid)] = dict(hits=r["H"], auc=r["auc"])
    return dict(
        simulation="pooled preprocessing, IID CPU-only, no privacy guarantee",
        rounds=10,
        rows=[len(i) for i in parts],
        metrics=scores,
        seconds=round(time.perf_counter() - start, 4),
    )
