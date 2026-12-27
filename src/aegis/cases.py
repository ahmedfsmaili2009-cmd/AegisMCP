"""Use capture-local pseudonyms. Rank disagreements never use truth."""

import numpy as np
from .models import NAMES
from .features import MISSING, XCOLS


def token(cid, i):
    return f"C{cid}-{i + 1:04d}"


def select(cid, rank, y, k):
    matrix = np.stack([rank[m] for m in NAMES])
    candidates = np.flatnonzero(matrix.min(axis=0) <= k)
    # max rank spread, then earliest original row
    diff = int(candidates[np.ptp(matrix[:, candidates], axis=0).argmax()])
    missed = {}
    for m in NAMES:
        misses = np.flatnonzero((rank[m] > k) & (y == 1)) if y is not None else []
        missed[m] = (
            token(cid, int(misses[rank[m][misses].argmin()])) if len(misses) else None
        )
    return {"disagreement": token(cid, diff), "first_missed": missed}


def evidence(cid, x, rank, score):
    for i, row in enumerate(x.itertuples(index=False, name=None)):
        attrs = {c: None if v == MISSING or v != v else v for c, v in zip(XCOLS, row)}
        yield {
            "id": token(cid, i),
            "fields": attrs,
            "missing": [c for c, v in attrs.items() if v is None],
            "ranks": {m: int(rank[m][i]) for m in NAMES},
            "scores": {m: float(score[m][i]) for m in NAMES},
        }
