"""UCI SMS Spam Collection. No message contents leave this process."""

from io import BytesIO
from zipfile import ZipFile
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.model_selection import GroupShuffleSplit
from sklearn.metrics import classification_report
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC


def analyze(raw):
    with ZipFile(BytesIO(raw)) as z:
        if z.getinfo("SMSSpamCollection").file_size > 3_000_000:
            raise ValueError("Size limit")
        lines = z.read("SMSSpamCollection").decode("utf-8").splitlines()
    items = [s.split("\t", 1) for s in lines]
    texts = np.array([s[1] for s in items])
    y = np.array([s[0] for s in items])
    if set(y) != {"ham", "spam"}:
        raise ValueError("Unexpected SMS target")
    groups = np.array([" ".join(t.casefold().split()) for t in texts])
    tr, te = next(
        GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42).split(
            texts, y, groups
        )
    )
    common = len(set(groups[tr]) & set(groups[te]))
    if common:
        raise ValueError("Duplicate group crosses splits")
    vec = TfidfVectorizer(sublinear_tf=True, min_df=2, max_features=12000)
    x = vec.fit_transform(texts[tr])
    xt = vec.transform(texts[te])
    results = {}
    for key, model in [
        ("NB", MultinomialNB()),
        ("SVM", LinearSVC(random_state=42, max_iter=2000)),
    ]:
        pred = model.fit(x, y[tr]).predict(xt)
        results[key] = classification_report(
            y[te], pred, output_dict=True, zero_division=0
        )
    return dict(
        task="SMS spam only",
        rows=len(lines),
        train=len(tr),
        test=len(te),
        shared_groups=common,
        metrics=results,
    )
