"""Extra descriptive audit, never used for training or parameter selection."""

import csv
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from aegis.features import patterns
from aegis.ingestion import load
from aegis.models import training
import numpy as np


def audit():
    dataset = load()
    x, y = training(dataset)
    seen = set(patterns(x))
    out = csv.writer(sys.stdout)
    out.writerow(["capture", "exact_match_in_train", "rows", "positive", "negative"])
    for cid in (21, 44):
        xt, yt = dataset[cid]
        flags = np.array([r in seen for r in patterns(xt)])
        for flag in [True, False]:
            labels = yt[flags == flag]
            out.writerow(
                [
                    cid,
                    int(flag),
                    len(labels),
                    int(labels.sum()),
                    len(labels) - int(labels.sum()),
                ]
            )


if __name__ == "__main__":
    audit()
