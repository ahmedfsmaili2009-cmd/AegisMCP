"""The explicit allowlist is the only model input."""

import numpy as np
import pandas as pd

NUM = ["duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts"]
CAT = ["proto", "service", "conn_state"]
XCOLS = NUM + CAT
MISSING = "__missing__"


def frame(records):
    x = pd.DataFrame(records, columns=XCOLS)
    for c in NUM:
        x[c] = pd.to_numeric(
            x[c].replace({"-": None, "(empty)": None}), errors="raise"
        ).astype(float)
        if (x[c] < 0).any() or np.isinf(x[c]).any():
            raise ValueError("Invalid numeric field")
    for c in CAT:
        x[c] = x[c].replace({"-": MISSING, "(empty)": MISSING}).fillna(MISSING)
    return x


def missing(x):
    return {
        c: int(x[c].isna().sum() if c in NUM else x[c].eq(MISSING).sum()) for c in XCOLS
    }


def patterns(x):
    return list(x.fillna(-1).itertuples(index=False, name=None))


def overlap(train, test):
    seen = set(patterns(train))
    cases = patterns(test)
    hits = sum(t in seen for t in cases)
    return {
        "exact_rows": hits,
        "rate": hits / len(cases),
        "distinct_test": len(set(cases)),
        "shared_distinct": len(set(cases) & seen),
    }
