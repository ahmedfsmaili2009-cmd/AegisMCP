import numpy as np
from sklearn.metrics import roc_auc_score, roc_curve
from .ranking import order
from .ingestion import CFG


def evaluate(scores, y, cid, budgets=None):
    s = np.asarray(scores)
    idx = order(s, cid)
    # Labels are first accessed after ranking has finished.
    truth = None if y is None else np.asarray(y)
    n = len(s)
    if truth is not None and (
        truth.shape != s.shape or not np.isin(truth, [0, 1]).all()
    ):
        raise ValueError("Invalid truth vector")
    P = int(truth.sum()) if truth is not None else None
    auc = None
    curve = []
    if P is not None and 0 < P < n:
        auc = float(roc_auc_score(truth, s))
        fpr, tpr, _ = roc_curve(truth, s)
        curve = np.column_stack([fpr, tpr]).round(8).tolist()
    rows = []
    for budget in CFG["budgets"] if budgets is None else budgets:
        if type(budget) is not int or budget < 1:
            raise ValueError("Invalid budget")
        k = min(n, budget)
        row = dict(
            budget=budget,
            N=n,
            P=P,
            K=k,
            H=None,
            precision=None,
            recall=None,
            f1=None,
            tp=None,
            fp=None,
            tn=None,
            fn=None,
            auc=auc,
            capacity=None,
            ranking=None,
            expected=None,
            tie_low=None,
            tie_high=None,
            tied=None,
            unavailable=None,
        )
        if P is None or n == 0:
            row["unavailable"] = "unlabelled" if P is None else "empty"
        else:
            h = int(truth[idx[:k]].sum())
            cap = max(P - k, 0)
            lost = min(P, k) - h
            if cap + lost != P - h:
                raise ArithmeticError("Miss decomposition")
            cut = s[idx[k - 1]]
            above = s > cut
            eq = s == cut
            fixed = int(truth[above].sum())
            seats = k - int(above.sum())
            pos = int(truth[eq].sum())
            total = int(eq.sum())
            row.update(
                H=h,
                precision=h / k,
                recall=h / P if P else None,
                f1=2 * h / (P + k),
                tp=h,
                fp=k - h,
                fn=P - h,
                tn=n - P - k + h,
                capacity=cap,
                ranking=lost,
                expected=k * P / n,
                tie_low=fixed + max(0, seats - total + pos),
                tie_high=fixed + min(pos, seats),
                tied=total,
                unavailable="auc,recall:no positives"
                if not P
                else ("auc:no negatives" if P == n else None),
            )
        rows.append(row)
    return rows, curve, idx
