"""Separate post-hoc exploratory comparison (NEVER modifies frozen study results or files).

Compares frozen LR/RF/MLP models against a simple categorical lookup baseline keyed on
(proto, service, conn_state) positive fractions learned from the training split ONLY.
All counts are computed dynamically with frozen ranking.order and features.patterns.
"""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from .features import patterns
from .ingestion import CFG, load
from .models import fit, training
from .ranking import order

DISCLAIMER = (
    "Post-hoc exploratory comparison only (48 combinations on two test captures with 40 total positives). "
    "This is NOT proof of novel attack detection, real-world generalization, or incident causality. "
    "Keep any future untouched validation capture strictly separate."
)


def _lookup_scores(
    x_train: pd.DataFrame,
    y_train: np.ndarray,
    x_test: pd.DataFrame,
    *,
    fallback: float,
) -> np.ndarray:
    df_tr = pd.DataFrame(
        {
            "proto": x_train["proto"].astype(str),
            "service": x_train["service"].astype(str),
            "conn_state": x_train["conn_state"].astype(str),
            "y": y_train.astype(float),
        }
    )
    table = df_tr.groupby(["proto", "service", "conn_state"])["y"].mean().to_dict()
    keys = zip(
        x_test["proto"].astype(str),
        x_test["service"].astype(str),
        x_test["conn_state"].astype(str),
        strict=True,
    )
    return np.array([float(table.get(k, fallback)) for k in keys], dtype=float)


def compute_posthoc_comparison(
    data: dict[int, tuple[pd.DataFrame, np.ndarray]] | None = None,
    *,
    cache: Any = None,
    k: int = 20,
) -> dict[str, Any]:
    """Compute seen-vs-unseen 8-feature pattern hit breakdown at budget K on captures 21 and 44."""
    ds = data if data is not None else load(False, cache) if cache is not None else load(False)
    x_tr, y_tr = training(ds)
    models, _ = fit(x_tr, y_tr)
    seen_train_patterns = set(patterns(x_tr))
    train_prior = float(y_tr.mean())

    captures_out: dict[str, Any] = {}
    for cid in CFG["test"]:
        x_te, y_te = ds[cid]
        te_patterns = patterns(x_te)
        is_unseen = np.array([pat not in seen_train_patterns for pat in te_patterns], dtype=bool)
        total_pos = int(y_te.sum())
        unseen_pos = int((y_te & is_unseen).sum())

        score_sources: dict[str, np.ndarray] = {
            name: mdl.predict_proba(x_te)[:, 1] for name, mdl in models.items()
        }
        score_sources["Lookup (prior fallback)"] = _lookup_scores(x_tr, y_tr, x_te, fallback=train_prior)
        score_sources["Lookup (zero fallback)"] = _lookup_scores(x_tr, y_tr, x_te, fallback=0.0)

        rows: list[dict[str, Any]] = []
        for label, scores in score_sources.items():
            idx = order(scores, 0)
            top = idx[: min(k, len(idx))]
            hits = int(y_te[top].sum())
            unseen_hits = int((y_te[top] & is_unseen[top]).sum())
            seen_hits = hits - unseen_hits
            rows.append(
                {
                    "model": label,
                    "hits": hits,
                    "seen_hits": seen_hits,
                    "unseen_hits": unseen_hits,
                    "K": min(k, len(idx)),
                    "total_positives": total_pos,
                    "unseen_positives": unseen_pos,
                }
            )
        captures_out[str(cid)] = {
            "capture": int(cid),
            "N": len(y_te),
            "total_positives": total_pos,
            "unseen_positives": unseen_pos,
            "seen_positives": total_pos - unseen_pos,
            "rows": rows,
        }

    return {
        "kind": "post_hoc_exploratory",
        "budget_k": int(k),
        "train_prior_fallback": round(train_prior, 6),
        "captures": captures_out,
        "disclaimer": DISCLAIMER,
    }
