from sklearn.inspection import permutation_importance
from .ingestion import CFG


def explain(model, x, y):
    if y is None or len(set(y)) < 2:
        return {"reason": "AUC undefined", "values": {}}
    r = permutation_importance(
        model,
        x,
        y,
        scoring="roc_auc",
        n_repeats=CFG["repeats"],
        random_state=CFG["permutation_seed"],
        n_jobs=1,
    )
    return {
        "values": {
            col: {"mean": float(mean), "std": float(std), "drops": drops.tolist()}
            for col, mean, std, drops in zip(
                x.columns, r.importances_mean, r.importances_std, r.importances
            )
        }
    }
