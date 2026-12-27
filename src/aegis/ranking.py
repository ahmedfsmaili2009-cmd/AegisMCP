"""Ranking deliberately accepts no labels."""

import numpy as np
from .ingestion import CFG


def order(scores, capture_id):
    s = np.asarray(scores, dtype=float)
    if s.ndim != 1 or not np.isfinite(s).all():
        raise ValueError("Expected finite score vector")
    tie = np.random.default_rng(CFG["tie_seed_offset"] + capture_id).permutation(len(s))
    return np.lexsort((tie, -s))


def ranks(indices):
    return np.argsort(indices) + 1
