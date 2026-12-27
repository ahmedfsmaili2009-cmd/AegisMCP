import numpy as np


def variants(features):
    masked = features.copy(deep=True)
    masked[["orig_bytes", "resp_bytes"]] = np.nan
    return {"original": features, "masked": masked}


def delta(rows):
    original = {
        (r["capture"], r["model"], r["budget"]): r
        for r in rows
        if r["variant"] == "original"
    }
    for row in rows:
        base = original[row["capture"], row["model"], row["budget"]]
        row["delta_hits"] = row["H"] - base["H"] if row["H"] is not None else None
