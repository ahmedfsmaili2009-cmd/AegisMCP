"""Immutable-by-design run snapshots and a separate append-only audit ledger."""

from contextlib import closing
import json
import sqlite3
from .common import dumps, now


def save(folder, study):
    path = folder / "study.sqlite"
    path.touch(exist_ok=False)
    meta = study["meta"]
    with closing(sqlite3.connect(path)) as db, db:
        db.executescript("""
        CREATE TABLE runs(run_id TEXT PRIMARY KEY, metadata TEXT NOT NULL);
        CREATE TABLE metrics(cid INTEGER, variant TEXT, model TEXT, budget INTEGER, payload TEXT NOT NULL,
                            PRIMARY KEY(cid,variant,model,budget));
        CREATE TABLE evidence(cid INTEGER,variant TEXT,eid TEXT,payload TEXT NOT NULL,
                             PRIMARY KEY(cid,variant,eid));
        CREATE TABLE labels(eid TEXT PRIMARY KEY, truth INTEGER CHECK(truth IN(0,1)));
        CREATE TABLE explanations(id TEXT PRIMARY KEY,payload TEXT);
        CREATE TABLE cases(id TEXT PRIMARY KEY, payload TEXT);
        """)
        db.execute("INSERT INTO runs VALUES (?,?)", (meta["run_id"], dumps(meta)))
        db.executemany(
            "INSERT INTO metrics VALUES (?,?,?,?,?)",
            (
                (r["capture"], r["variant"], r["model"], r["budget"], dumps(r))
                for r in study["rows"]
            ),
        )
        for key, rows in study["evidence"].items():
            cid, v = key.split("/")
            db.executemany(
                "INSERT INTO evidence VALUES (?,?,?,?)",
                ((int(cid), v, r["id"], dumps(r)) for r in rows),
            )
        db.executemany("INSERT INTO labels VALUES (?,?)", study["truth"].items())
        db.executemany(
            "INSERT INTO explanations VALUES (?,?)",
            ((k, dumps(v)) for k, v in study["importance"].items()),
        )
        for r in study["rows"]:
            cid, v, m, k = (r[k] for k in ("capture", "variant", "model", "budget"))
            key = f"{cid}/{v}"
            q = sorted(study["evidence"][key], key=lambda e: e["ranks"][m])[:k]
            row = dict(
                run_id=meta["run_id"],
                capture_id=cid,
                variant=v,
                model_id=m,
                budget=k,
                rank=list(range(1, len(q) + 1)),
                evidence_ids=[i["id"] for i in q],
                dataset_version=meta["dataset_version"],
                limitations="Historical flows only",
                recommendation="Review context manually",
                status="proposed",
                examples=study["examples"][key][str(k)],
            )
            db.execute("INSERT INTO cases VALUES (?,?)", (f"{key}/{m}/{k}", dumps(row)))
    with closing(sqlite3.connect(folder / "audit.sqlite")) as db, db:
        db.execute("CREATE TABLE calls(evidence_id TEXT, at_utc TEXT, success INTEGER)")
    return path


def readonly(path):
    db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    db.execute("PRAGMA query_only=ON")
    return db


def audit(folder, ref, ok):
    with closing(sqlite3.connect(folder / "audit.sqlite")) as db, db:
        db.execute("INSERT INTO calls VALUES (?,?,?)", (ref, now(), int(ok)))


def calls(folder):
    with closing(readonly(folder / "audit.sqlite")) as db:
        return [
            dict(zip(("ref", "time", "ok"), row))
            for row in db.execute("SELECT * FROM calls ORDER BY rowid")
        ]


def record(db, query, args):
    val = db.execute(query, args).fetchone()
    if val is None:
        raise ValueError("Unknown record")
    return json.loads(val[0])
