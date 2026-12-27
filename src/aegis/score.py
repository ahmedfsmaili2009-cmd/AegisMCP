"""A separate, explicitly unlabelled queue. No labels, raw values or inferred incident counts."""

import csv
import html
import re
import secrets

from .common import WORK
from .features import NUM, XCOLS, frame
from .ingestion import load
from .models import fit, training
from .ranking import order, ranks


def parse_unlabelled(path):
    if (
        path.suffix.lower() != ".csv"
        or not path.is_file()
        or path.stat().st_size > 2_500_000
    ):
        raise ValueError("Use a local CSV up to 2,500,000 bytes")
    with path.open(encoding="utf-8-sig", newline="") as f:
        reader = csv.reader(f, strict=True)
        if next(reader, None) != XCOLS:
            raise ValueError("Expected exact eight-column header")
        rows = []
        for row in reader:
            if len(row) != 8 or len(rows) >= 10000:
                raise ValueError("Unsupported row shape or more than 10,000 rows")
            for i, val in enumerate(row):
                if val == "-":
                    continue
                if i < len(NUM):
                    if not re.fullmatch(r"[0-9]{1,12}(?:\.[0-9]{1,12})?", val):
                        raise ValueError("Use nonnegative decimal fields or -")
                elif not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,31}", val):
                    raise ValueError("Use short categorical codes or -")
            rows.append(row)
    if not rows:
        raise ValueError("Empty table")
    return frame(rows)


def score_ranks(path, work=WORK):
    x = parse_unlabelled(path)
    models, _ = fit(*training(load(False, work / "data/cache")))
    rr = {m: ranks(order(p.predict_proba(x)[:, 1], 0)) for m, p in models.items()}
    return rr, len(x)


def write_unlabelled_html(rr, work=WORK):
    dest = work / "artifacts" / "local" / secrets.token_hex(8)
    dest.mkdir(parents=True, exist_ok=False)
    page = dest / "Unlabelled.html"
    blocks = []
    for i in rr["RF"].argsort()[:50]:
        cells = "".join(f"<td>{html.escape(str(int(r[i])))}</td>" for r in rr.values())
        blocks.append(f"<tr><td>{html.escape(f'U{i + 1:05}')}</td>{cells}</tr>")
    page.write_text(
        """<!doctype html><html lang="en" dir="ltr"><meta charset="utf-8">
    <meta name="viewport" content="width=device-width"><title>AegisMCP · Unlabelled</title>
    <style>body{font:16px/1.6 Arial,sans-serif;color:#102f35;background:#f4f6f4;margin:6% auto;width:min(90%,700px)}
    table{background:white;width:100%;text-align:center;border-collapse:collapse}th,td{padding:9px;border-bottom:1px solid #d7e2df}th{background:#006e5c;color:white}</style>
    <h1>Local Unlabelled Input</h1>
    <p>Unlabelled input · up to 50 flows by RF rank. Identifiers use 1-based input order. Human review only. No performance estimates are available without verified labels.</p>
    <table><tr><th>ID</th><th>LR</th><th>RF</th><th>MLP</th></tr>"""
        + "".join(blocks)
        + "</table></html>",
        encoding="utf-8",
    )
    return page


def score(path, work=WORK):
    rr, _ = score_ranks(path, work=work)
    return write_unlabelled_html(rr, work=work)
