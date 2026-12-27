"""Qt-free application service façade for GUI, CLI, and spawn workers."""

from __future__ import annotations

import asyncio
import csv
import hashlib
import json
import os
import secrets
import shutil
from collections.abc import Callable
from contextlib import closing
from pathlib import Path
from typing import Any

from . import ingestion as ing
from .common import WORK, now, read
from .store import readonly, record

INT_METRIC_COLS = (
    "capture",
    "budget",
    "N",
    "P",
    "K",
    "H",
    "tp",
    "fp",
    "tn",
    "fn",
    "capacity",
    "ranking",
    "tie_low",
    "tie_high",
    "tied",
    "delta_hits",
)
FLOAT_METRIC_COLS = ("precision", "recall", "f1", "auc", "expected")


def _extract_html_payload(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    marker = '<script id="data" type="application/json">'
    if marker not in text:
        raise ValueError("Missing embedded payload in report HTML")
    raw = text.split(marker, 1)[1].split("</script>", 1)[0]
    return json.loads(raw)


def _parse_typed_metrics(csv_path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with csv_path.open(encoding="utf-8-sig", newline="") as f:
        for raw in csv.DictReader(f):
            row: dict[str, Any] = {}
            for k, v in raw.items():
                if k in INT_METRIC_COLS:
                    row[k] = None if v == "" else int(v)
                elif k in FLOAT_METRIC_COLS:
                    row[k] = None if v == "" else float(v)
                else:
                    row[k] = v or None
            rows.append(row)
    return rows


_CACHE_HASH_MEMO: dict[tuple[str, int, int], bool] = {}


def cache_status(work: Path = WORK, *, force_rehash: bool = False) -> list[dict[str, Any]]:
    """Inspect cached IoT-23 captures and verify SHA-256 without network access.

    Memoizes verified hashes by (path, size, mtime_ns) so UI refreshes avoid repeated
    synchronous disk hashing unless the file changes or force_rehash=True.
    """
    cache_dir = Path(work) / "data" / "cache"
    limit = int(ing.CFG["max_download_bytes"])
    result: list[dict[str, Any]] = []
    for cid_str, meta in ing.MANIFEST["captures"].items():
        path = cache_dir / f"{cid_str}.log"
        present = path.is_file()
        size = 0
        verified = False
        if present:
            st = path.stat()
            size = st.st_size
            memo_key = (str(path.resolve()), size, st.st_mtime_ns)
            if not force_rehash and memo_key in _CACHE_HASH_MEMO:
                verified = _CACHE_HASH_MEMO[memo_key]
            elif size <= limit:
                digest = hashlib.sha256()
                with path.open("rb") as fh:
                    while chunk := fh.read(65536):
                        digest.update(chunk)
                verified = digest.hexdigest() == meta["sha256"]
                _CACHE_HASH_MEMO[memo_key] = verified
        result.append(
            {
                "cid": int(cid_str),
                "role": meta["role"],
                "expected_rows": meta["rows"],
                "present": present,
                "verified": verified,
                "size": size,
                "url": meta["url"],
            }
        )
    return result


def cache_ready(work: Path = WORK) -> bool:
    return all(item["verified"] for item in cache_status(work))


def list_runs(work: Path = WORK, workflow: str | None = None) -> list[dict[str, Any]]:
    """List run directories newest-first across Reference, Demo, and Custom Private workflows."""
    roots = [
        ("reference", "PUBLIC_REFERENCE", Path(work) / "artifacts" / "runs"),
        ("demo", "PUBLIC_SYNTHETIC", Path(work) / "artifacts" / "demo_runs"),
        ("custom_labelled", "PRIVATE", Path(work) / "artifacts" / "custom_runs"),
    ]
    entries: list[dict[str, Any]] = []
    for wf_name, default_origin, runs_dir in roots:
        if workflow and workflow != wf_name:
            continue
        if not runs_dir.is_dir():
            continue
        for folder in runs_dir.iterdir():
            if not folder.is_dir():
                continue
            complete_path = folder / "complete.json"
            failed_path = folder / "failed.json"
            mtime = folder.stat().st_mtime
            has_report = (folder / "Results.html").is_file() or (folder / "Results_Private.html").is_file()
            if complete_path.is_file() and has_report:
                info = read(complete_path)
                mtime = complete_path.stat().st_mtime
                entries.append(
                    {
                        "folder": str(folder),
                        "run_id": info.get("run_id", folder.name),
                        "state": "complete",
                        "workflow": info.get("workflow", wf_name),
                        "origin": info.get("origin", default_origin),
                        "mode": info.get("mode"),
                        "wall": info.get("wall_seconds"),
                        "peak": info.get("peak_rss_bytes"),
                        "rows": info.get("rows"),
                        "mtime": mtime,
                        "error": None,
                    }
                )
            elif failed_path.is_file():
                from .privacy import sanitize_error_message

                info = read(failed_path)
                mtime = failed_path.stat().st_mtime
                raw_err = f"{info.get('error', 'Error')}: {info.get('message', '')}".strip(": ")
                entries.append(
                    {
                        "folder": str(folder),
                        "run_id": info.get("run_id", folder.name),
                        "state": "failed",
                        "workflow": wf_name,
                        "origin": default_origin,
                        "mode": None,
                        "wall": None,
                        "peak": None,
                        "rows": None,
                        "mtime": mtime,
                        "error": sanitize_error_message(raw_err, max_len=240),
                    }
                )
            else:
                entries.append(
                    {
                        "folder": str(folder),
                        "run_id": folder.name,
                        "state": "incomplete",
                        "workflow": wf_name,
                        "origin": default_origin,
                        "mode": None,
                        "wall": None,
                        "peak": None,
                        "rows": None,
                        "mtime": mtime,
                        "error": None,
                    }
                )
    entries.sort(key=lambda e: e["mtime"], reverse=True)
    return entries


def workflow_scope_label(workflow: str, cid: object, lang: str = "en") -> str:
    """Return an honest, English workflow-aware display label for a capture/split identifier."""
    del lang
    wf = str(workflow or "reference").strip().lower()
    cid_s = str(cid) if cid is not None else "—"
    if wf == "custom_labelled":
        return "Custom Test Split"
    if wf == "demo":
        return f"Demo Capture {cid_s}"
    return f"Capture {cid_s}"


def load_run(folder: str | Path) -> dict[str, Any]:
    """Load typed metrics, ROC curves, importance, investigation, and metadata for a run."""
    run_dir = Path(folder)
    metrics_path = run_dir / "metrics.csv"
    if not metrics_path.is_file():
        raise FileNotFoundError(f"Missing metrics.csv in {run_dir}")
    data: dict[str, Any] = {
        "folder": str(run_dir),
        "rows": _parse_typed_metrics(metrics_path),
    }
    for key, filename in (
        ("importance", "importance.json"),
        ("investigation", "investigation.json"),
        ("complete", "complete.json"),
        ("metadata", "metadata.json"),
        ("examples", "examples.json"),
    ):
        p = run_dir / filename
        data[key] = read(p) if p.is_file() else None

    roc_path = run_dir / "roc.json"
    if roc_path.is_file():
        data["roc"] = read(roc_path)
    elif (run_dir / "Results.html").is_file():
        data["roc"] = _extract_html_payload(run_dir / "Results.html").get("roc", {})
    else:
        data["roc"] = {}

    inv_md = run_dir / "Investigation.md"
    data["investigation_md"] = inv_md.read_text(encoding="utf-8") if inv_md.is_file() else ""
    return data


def run_study(
    online: bool = False,
    use_mcp: bool = True,
    progress: Callable[..., Any] | None = None,
    work: Path = WORK,
    policy: Any = None,
) -> Path:
    from .cli import run

    return run(online=online, use_mcp=use_mcp, work=Path(work), progress=progress, policy=policy)


def investigate_scope(
    folder: str | Path,
    cid: int,
    budget: int,
    model: str,
    variant: str,
    use_mcp: bool = True,
    lang: str = "en",
) -> dict[str, Any]:
    from .investigator import investigate
    from .mcp_tools import Scope

    run_dir = Path(folder)
    scope = Scope(cid=int(cid), budget=int(budget), model=str(model), variant=str(variant))
    out_dir = run_dir / "investigations"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / f"{scope.cid}-{scope.variant}-{scope.model}-{scope.budget}-{lang}.md"
    report = asyncio.run(investigate(run_dir, scope=scope, use_mcp=use_mcp, out=out_path, lang=lang))
    return {
        "path": str(out_path),
        "text": out_path.read_text(encoding="utf-8"),
        "report": report,
    }


def blind_queue(
    folder: str | Path,
    cid: int,
    variant: str,
    model: str,
    budget: int,
) -> dict[str, Any]:
    """Return the top-K queued evidence rows read-only WITHOUT labels."""
    from .mcp_tools import Reader, Scope

    run_dir = Path(folder)
    scope = Scope(cid=int(cid), budget=int(budget), model=str(model), variant=str(variant))
    reader = Reader(run_dir, scope)
    try:
        plan = reader.query("review_plan", {"capture": scope.cid, "budget": scope.budget})
        metrics = reader.query("compare_models", {"capture": scope.cid, "budget": scope.budget})[scope.model]
        rows = [
            reader.query("evidence_row", {"evidence_id": eid})
            for eid in plan["evidence_ids"]
        ]
    finally:
        reader.db.close()
    for row in rows:
        if "truth" in row:
            raise RuntimeError("Label leaked before disclosure")
    return {
        "capture": scope.cid,
        "variant": scope.variant,
        "model": scope.model,
        "budget": scope.budget,
        "K": metrics["K"],
        "P": metrics["P"],
        "N": metrics["N"],
        "eids": list(plan["evidence_ids"]),
        "rows": rows,
    }


def reveal(
    folder: str | Path,
    decisions: dict[str, str],
    cid: int = 44,
    variant: str = "original",
    model: str = "RF",
    budget: int = 20,
) -> dict[str, Any]:
    """Reveal labels through the existing Scope guard ONLY after all queued rows are decided."""
    from .mcp_tools import Reader, Scope

    run_dir = Path(folder)
    queue = blind_queue(run_dir, cid, variant, model, budget)
    expected = set(queue["eids"])
    if not isinstance(decisions, dict):
        raise TypeError("Decisions must be a dict mapping evidence_id to decision")
    if set(decisions.keys()) != expected:
        raise ValueError("Record a decision for every queued item before revealing labels")
    for eid, choice in decisions.items():
        if choice not in ("review", "dismiss"):
            raise ValueError(f"Invalid decision for {eid}: {choice!r}")

    scope = Scope(
        cid=int(cid),
        budget=int(budget),
        model=str(model),
        variant=str(variant),
        revealed=frozenset(expected),
    )
    reader = Reader(run_dir, scope)
    try:
        items = [
            reader.query("evidence_row", {"evidence_id": eid})
            for eid in queue["eids"]
        ]
        # Verify aggregate metrics match directly from read-only DB.
        metrics = record(
            reader.db,
            "SELECT payload FROM metrics WHERE cid=? AND variant=? AND model=? AND budget=?",
            (scope.cid, scope.variant, scope.model, scope.budget),
        )
    finally:
        reader.db.close()

    labels = {item["id"]: int(item["truth"]) for item in items}
    hits = sum(labels.values())
    reviewed = sum(1 for eid in queue["eids"] if decisions[eid] == "review")
    reviewed_hits = sum(
        1 for eid in queue["eids"] if decisions[eid] == "review" and labels[eid] == 1
    )
    dismissed_pos = sum(
        1 for eid in queue["eids"] if decisions[eid] == "dismiss" and labels[eid] == 1
    )
    return {
        "labels": labels,
        "hits": hits,
        "K": metrics["K"],
        "P": metrics["P"],
        "reviewed": reviewed,
        "dismissed": len(queue["eids"]) - reviewed,
        "reviewed_hits": reviewed_hits,
        "dismissed_positives": dismissed_pos,
    }


def score_csv(path: str | Path, work: Path = WORK) -> dict[str, Any]:
    from .score import score_ranks, write_unlabelled_html

    csv_path = Path(path)
    ranks_map, n = score_ranks(csv_path, work=Path(work))
    html_path = write_unlabelled_html(ranks_map, work=Path(work))
    return {
        "html_path": str(html_path),
        "ranks": {m: [int(v) for v in vals] for m, vals in ranks_map.items()},
        "n": int(n),
    }


def readiness(work: Path = WORK) -> dict[str, Any]:
    from .preflight import check

    return check(Path(work))


def _is_link_or_junction(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junc = getattr(os.path, "isjunction", None)
    return bool(callable(is_junc) and is_junc(path))


def _validated_failed_marker(target: Path) -> bool:
    """Confirm target has a valid failed.json marker (never delete unmarked/incomplete runs)."""
    marker = target / "failed.json"
    if not marker.is_file() or _is_link_or_junction(marker):
        return False
    try:
        if marker.stat().st_size > 16_384:
            return False
        data = json.loads(marker.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, ValueError):
        return False
    return (
        isinstance(data, dict)
        and isinstance(data.get("run_id"), str)
        and bool(data["run_id"].strip())
        and isinstance(data.get("error"), str)
        and bool(data["error"].strip())
    )


def delete_failed_run(folder: str | Path, work: Path = WORK) -> None:
    """Safely remove a confirmed failed direct child with a validated failed.json marker."""
    allowed_parents = {
        (Path(work) / "artifacts" / "runs").resolve(),
        (Path(work) / "artifacts" / "demo_runs").resolve(),
        (Path(work) / "artifacts" / "custom_runs").resolve(),
    }
    raw = Path(folder)
    if _is_link_or_junction(raw):
        raise ValueError("Refusing to delete a symlink or junction")
    target = raw.resolve()
    if target.parent not in allowed_parents:
        raise ValueError("Refusing to delete directory that is not a direct child of an allowed runs directory")
    if _is_link_or_junction(target):
        raise ValueError("Refusing to delete a symlink or junction")
    if (target / "complete.json").is_file():
        raise ValueError("Refusing to delete a completed run")
    if not _validated_failed_marker(target):
        raise ValueError("Refusing to delete directory without a validated failed.json marker")
    if target.is_dir():
        shutil.rmtree(target)


def backup_cache(work: Path = WORK) -> Path | None:
    """Move WORK/data/cache to a collision-free timestamped backup sibling instead of deleting it."""
    cache_dir = Path(work) / "data" / "cache"
    if not cache_dir.is_dir():
        return None
    stamp = now().replace(":", "").replace("-", "").replace("+", "_")
    dest = Path(work) / "data" / f"cache_backup_{stamp}_{secrets.token_hex(3)}"
    while dest.exists():
        dest = Path(work) / "data" / f"cache_backup_{stamp}_{secrets.token_hex(3)}"
    cache_dir.rename(dest)
    return dest


def audit_calls(folder: str | Path) -> list[dict[str, Any]]:
    audit_db = Path(folder) / "audit.sqlite"
    if not audit_db.is_file():
        return []
    with closing(readonly(audit_db)) as db:
        return [
            dict(zip(("ref", "time", "ok"), row, strict=True))
            for row in db.execute("SELECT * FROM calls ORDER BY rowid")
        ]
