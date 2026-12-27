"""Frozen study pipelines. No tuning on test captures."""

import warnings
import time
from .features import NUM, CAT, XCOLS
from .ingestion import CFG
import numpy as np
import pandas as pd
from sklearn.decomposition import PCA
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.linear_model import LogisticRegression
from sklearn.neural_network import MLPClassifier
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler
from threadpoolctl import threadpool_limits

NAMES = ("LR", "RF", "MLP")


def pipeline(name):
    seed = CFG["seed"]
    numeric = [("impute", SimpleImputer(strategy="median", keep_empty_features=True))]
    if name == "MLP":
        numeric.append(("log", FunctionTransformer(np.log1p)))
    numeric.append(("scale", StandardScaler()))
    transform = ColumnTransformer(
        [
            ("num", Pipeline(numeric), NUM),
            ("cat", OneHotEncoder(handle_unknown="ignore", sparse_output=False), CAT),
        ]
    )
    steps = [("features", transform)]
    if name == "LR":
        estimator = LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=seed
        )
    elif name == "RF":
        estimator = RandomForestClassifier(
            n_estimators=60,
            min_samples_leaf=3,
            class_weight="balanced",
            random_state=seed,
            n_jobs=1,
        )
    elif name == "MLP":
        steps.append(
            ("pca", PCA(n_components=0.95, svd_solver="full", random_state=seed))
        )
        estimator = MLPClassifier(
            hidden_layer_sizes=(24, 12),
            batch_size=128,
            max_iter=100,
            early_stopping=True,
            validation_fraction=0.15,
            random_state=seed,
        )
    else:
        raise ValueError("Unknown model")
    return Pipeline(steps + [("clf", estimator)])


def training(data):
    x = pd.concat([data[i][0][XCOLS] for i in CFG["train"]], ignore_index=True)
    y = np.concatenate([data[i][1] for i in CFG["train"]])
    return x, y


def fit(x, y):
    models, info = {}, {}
    with threadpool_limits(1):
        for name in NAMES:
            p = pipeline(name)
            with warnings.catch_warnings(record=True) as events:
                warnings.simplefilter("always")
                start = time.perf_counter()
                p.fit(x[XCOLS], y)
                duration = time.perf_counter() - start
            models[name] = p
            info[name] = dict(
                fit_seconds=round(duration, 5),
                warnings=[f"{w.category.__name__} {w.message}" for w in events],
                iterations=np.atleast_1d(p["clf"].n_iter_).tolist()
                if name != "RF"
                else None,
                pca_features=int(p["pca"].n_components_) if name == "MLP" else None,
            )
    return models, info
