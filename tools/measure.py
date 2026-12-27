"""Measure offline retrain (3x via spawn worker) and GUI startup/RSS (3x via --smoke-test)."""

from __future__ import annotations

import json
import multiprocessing
import platform
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))


def cpu_name() -> str:
    try:
        out = subprocess.check_output(
            ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor).Name"],
            text=True,
            encoding="utf-8",
            timeout=10,
        ).strip()
        if out:
            return out
    except Exception:
        pass
    return platform.processor() or platform.machine()


def run_worker_once(work: Path) -> dict:
    from aegis.worker import worker_main

    ctx = multiprocessing.get_context("spawn")
    q = ctx.Queue()
    t0 = time.perf_counter()
    p = ctx.Process(target=worker_main, args=("offline", {"work": str(work), "use_mcp": True}, q))
    p.start()
    terminal = None
    while True:
        msg = q.get(timeout=120)
        if msg.get("type") in ("done", "error"):
            terminal = msg
            break
    p.join(timeout=10)
    wall = time.perf_counter() - t0
    if not terminal or terminal.get("type") != "done":
        raise RuntimeError(f"Worker failed: {terminal}")
    res = terminal["result"]
    comp = res.get("complete", {})
    return {
        "wall_seconds": round(wall, 4),
        "internal_wall_seconds": comp.get("wall_seconds"),
        "peak_rss_bytes": res.get("peak_rss_bytes"),
        "mode": comp.get("mode"),
        "run_id": comp.get("run_id"),
    }


def run_gui_smoke(idx: int) -> dict:
    out_file = ROOT / "build_tests" / f"perf_smoke_{idx}.json"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "utf8", str(ROOT / "desktop.py"), "--smoke-test", str(out_file)],
        check=True,
        timeout=60,
    )
    _ = proc
    return json.loads(out_file.read_text(encoding="utf-8"))


def main() -> int:
    import psutil

    lines = [
        "AegisMCP Windows Performance Benchmark",
        f"CPU: {cpu_name()}",
        f"OS:  {platform.platform()}",
        f"RAM total GB:     {psutil.virtual_memory().total / (1024 ** 3):.2f}",
        f"RAM available GB: {psutil.virtual_memory().available / (1024 ** 3):.2f}",
        f"Python: {platform.python_version()} ({platform.machine()})",
        "",
        "Offline retrain (3x via spawn worker, MCP in-memory, 1 thread):",
    ]
    train_runs = []
    for i in range(1, 4):
        r = run_worker_once(ROOT)
        train_runs.append(r)
        lines.append(
            f"  Run {i}: wall={r['wall_seconds']:.3f}s (core={r['internal_wall_seconds']}s), "
            f"peak={r['peak_rss_bytes'] / (1024 ** 2):.1f} MB, mode={r['mode']}, id={r['run_id']}"
        )

    lines.append("")
    lines.append("GUI startup & idle RSS (3x via desktop.py --smoke-test):")
    gui_runs = []
    for i in range(1, 4):
        g = run_gui_smoke(i)
        gui_runs.append(g)
        lines.append(
            f"  Run {i}: total_startup={g.get('total_startup_ms', 0):.1f} ms, "
            f"page_sweep={g.get('startup_ms', 0):.1f} ms, "
            f"rss={g['rss_bytes'] / (1024 ** 2):.1f} MB, "
            f"pages={g['pages']}, buttons={g['buttons_checked']}, "
            f"sklearn_loaded={g['sklearn_loaded_in_gui']}"
        )

    avg_wall = sum(r["wall_seconds"] for r in train_runs) / len(train_runs)
    max_peak = max(r["peak_rss_bytes"] for r in train_runs) / (1024 ** 2)
    avg_start = sum(g.get("total_startup_ms", 0) for g in gui_runs) / len(gui_runs)
    max_rss = max(g["rss_bytes"] for g in gui_runs) / (1024 ** 2)
    lines.extend(
        [
            "",
            "Summary:",
            f"  Avg offline retrain wall: {avg_wall:.3f} s",
            f"  Max worker peak working set: {max_peak:.1f} MB",
            f"  Avg GUI startup: {avg_start:.1f} ms",
            f"  Max GUI idle RSS: {max_rss:.1f} MB",
            "",
        ]
    )
    report = "\n".join(lines)
    out = ROOT / "docs" / "windows_perf.txt"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(report, encoding="utf-8")
    print(report)
    return 0


if __name__ == "__main__":
    multiprocessing.freeze_support()
    raise SystemExit(main())
