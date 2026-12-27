from . import ingestion as ing
from .common import now
from .preflight import versions
from .features import missing, overlap
from .ranking import ranks
from .models import training, fit
from .cases import evidence, select, token
from .explain import explain
from .evaluation import evaluate
from .robustness import variants, delta
from threadpoolctl import threadpool_limits


def study(run_id, data):
    with threadpool_limits(1):
        return _study(run_id, data)


def _study(run_id, data):
    x_train, y_train = training(data)
    models, fit_info = fit(x_train, y_train)
    info = {
        "run_id": run_id,
        "time_utc": now(),
        "packages": versions(),
        "models": fit_info,
        "settings": ing.CFG,
        "dataset_version": ing.MANIFEST["version"],
        "train_n": len(y_train),
        "train_p": int(y_train.sum()),
        "train_missing": missing(x_train),
        "overlap": {},
        "missing": {},
        "sha256": {c: v["sha256"] for c, v in ing.MANIFEST["captures"].items()},
    }
    result = {
        "meta": info,
        "rows": [],
        "roc": {},
        "importance": {},
        "evidence": {},
        "truth": {},
        "examples": {},
    }
    for cid in ing.CFG["test"]:
        x, y = data[cid]
        info["overlap"][str(cid)] = overlap(x_train, x)
        for variant, view in variants(x).items():
            key = f"{cid}/{variant}"
            info["missing"][key] = missing(view)
            score, rank = {}, {}
            for name, model in models.items():
                score[name] = model.predict_proba(view)[:, 1]
                rows, roc, idx = evaluate(score[name], y, cid)
                rank[name] = ranks(idx)
                for row in rows:
                    result["rows"].append(
                        dict(capture=cid, variant=variant, model=name, **row)
                    )
                result["roc"][key + "/" + name] = roc
                if variant == "original":
                    result["importance"][f"{cid}/{name}"] = explain(model, x, y)
            result["evidence"][key] = list(evidence(cid, view, rank, score))
            result["examples"][key] = {
                str(k): select(cid, rank, y, k) for k in ing.CFG["budgets"]
            }
        result["truth"].update({token(cid, i): int(v) for i, v in enumerate(y)})
    delta(result["rows"])
    return result
