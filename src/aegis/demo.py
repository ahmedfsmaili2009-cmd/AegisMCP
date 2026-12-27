"""Bundled offline synthetic demo dataset and sample unlabelled CSV generator.

Completely independent of IoT-23 and user private data (DataOrigin.PUBLIC_SYNTHETIC).
Runs 100% offline on a clean computer with zero downloads, accounts, or API keys.
"""

from __future__ import annotations

import asyncio
import csv
import io
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

import numpy as np
import pandas as pd

from .common import WORK, now, write
from .features import XCOLS, frame
from .privacy import DataOrigin


def _synth_capture(seed: int, n_rows: int, pos_rate: float) -> tuple[pd.DataFrame, np.ndarray]:
    rng = np.random.default_rng(seed)
    n_pos = max(4, int(round(n_rows * pos_rate)))
    n_neg = n_rows - n_pos
    y = np.array([1] * n_pos + [0] * n_neg, dtype=np.int8)
    rng.shuffle(y)

    records: list[list[Any]] = []
    protos_pos = ("tcp", "tcp", "udp")
    protos_neg = ("tcp", "udp", "icmp")
    svcs_pos = ("-", "http", "-")
    svcs_neg = ("dns", "http", "ssl", "-")
    states_pos = ("S0", "REJ", "RSTO", "SF")
    states_neg = ("SF", "SF", "S0", "OTH")

    for label in y:
        if label == 1:
            dur = "-" if rng.random() < 0.25 else f"{rng.exponential(0.35):.6f}"
            ob = "-" if dur == "-" else str(int(rng.integers(0, 600)))
            rb = "-" if dur == "-" else str(int(rng.integers(0, 120)))
            op = str(int(rng.integers(1, 14)))
            rp = str(int(rng.integers(0, 3)))
            proto = protos_pos[int(rng.integers(0, len(protos_pos)))]
            svc = svcs_pos[int(rng.integers(0, len(svcs_pos)))]
            st = states_pos[int(rng.integers(0, len(states_pos)))]
        else:
            dur = "-" if rng.random() < 0.12 else f"{rng.exponential(2.4):.6f}"
            ob = "-" if dur == "-" else str(int(rng.integers(40, 4800)))
            rb = "-" if dur == "-" else str(int(rng.integers(40, 9600)))
            op = str(int(rng.integers(1, 35)))
            rp = str(int(rng.integers(1, 45)))
            proto = protos_neg[int(rng.integers(0, len(protos_neg)))]
            svc = svcs_neg[int(rng.integers(0, len(svcs_neg)))]
            st = states_neg[int(rng.integers(0, len(states_neg)))]
        records.append([dur, ob, rb, op, rp, proto, svc, st])
    return frame(records), y


def build_demo_dataset() -> dict[int, tuple[pd.DataFrame, np.ndarray]]:
    """Return synthetic captures keyed identically to the 4-capture study structure (8,20 train; 21,44 test)."""
    return {
        8: _synth_capture(202608, 300, 0.55),
        20: _synth_capture(202620, 180, 0.10),
        21: _synth_capture(202621, 160, 0.12),
        44: _synth_capture(202644, 120, 0.20),
    }


def sample_unlabelled_csv_text(n_rows: int = 25) -> str:
    """Generate a valid downloadable 8-column synthetic unlabelled CSV."""
    x, _ = _synth_capture(202699, n_rows, 0.25)
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(XCOLS)
    for row in x.itertuples(index=False, name=None):
        out = []
        for val in row:
            if val is None or val == "__missing__" or (isinstance(val, float) and np.isnan(val)):
                out.append("-")
            elif isinstance(val, float):
                out.append(f"{val:.4f}" if val % 1 else str(int(val)))
            else:
                out.append(str(val))
        writer.writerow(out)
    return buf.getvalue()


def run_demo_study(
    *,
    work: Path = WORK,
    use_mcp: bool = True,
    progress: Callable[..., Any] | None = None,
) -> Path:
    """Execute the full pipeline on the bundled synthetic demo dataset in an isolated demo_runs folder."""
    from .cli import peak
    from .export import export
    from .investigator import investigate
    from .logs import close_logging, setup_logging
    from .privacy import sanitize_error_message
    from .store import save
    from .study import study

    logger = setup_logging(work)
    start = time.monotonic()
    rid = "demo-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    folder = Path(work) / "artifacts" / "demo_runs" / rid
    folder.mkdir(parents=True, exist_ok=False)
    logger.info("demo start run_id=%s", rid)

    def emit(stage: int, msg: str) -> None:
        if progress is not None:
            progress(stage, msg)

    try:
        emit(1, "Generating bundled synthetic demo flows (offline)...")
        data = build_demo_dataset()
        emit(2, "Training LR/RF/MLP on synthetic demo captures...")
        s = study(rid, data)
        # The shared study initializes file hashes for IoT-23. This run generated its data.
        s["meta"].pop("sha256", None)
        s["meta"]["workflow"] = "demo"
        s["meta"]["origin"] = DataOrigin.PUBLIC_SYNTHETIC.value
        s["meta"]["dataset_version"] = "AegisMCP Bundled Synthetic Demo 1.2.1"
        emit(3, "Creating read-only SQLite & MCP investigation...")
        save(folder, s)
        report = asyncio.run(investigate(folder, use_mcp=use_mcp))
        emit(4, "Exporting offline demo reports...")
        export(folder, s, report)
        end = {
            "peak_rss_bytes": peak(),
            "wall_seconds": round(time.monotonic() - start, 4),
            "mode": report["mode"],
            "run_id": rid,
            "rows": len(s["rows"]),
            "workflow": "demo",
            "origin": DataOrigin.PUBLIC_SYNTHETIC.value,
            "time_utc": now(),
        }
        write(folder / "complete.json", end)
        logger.info("demo complete run_id=%s mode=%s wall=%.4f", rid, end["mode"], end["wall_seconds"])
        return folder
    except Exception as exc:
        logger.error("demo failed run_id=%s error=%s", rid, type(exc).__name__)
        try:
            write(
                folder / "failed.json",
                {"run_id": rid, "error": type(exc).__name__, "message": sanitize_error_message(exc, max_len=300)},
            )
        except OSError:
            pass
        raise
    finally:
        if Path(work).resolve() != Path(WORK).resolve():
            close_logging()
