"""Compare a Windows run's metrics.csv against the frozen root reference metrics.csv."""

from __future__ import annotations

import csv
import math
import sys
from pathlib import Path

OUTCOME_INT_COLS = (
    "capture", "budget", "N", "P", "K", "H", "tp", "fp", "tn", "fn",
    "capacity", "ranking", "tie_low", "tie_high", "delta_hits",
)
DIAGNOSTIC_INT_COLS = ("tied",)
FLOAT_COLS = ("precision", "recall", "f1", "auc", "expected")
STR_COLS = ("variant", "model", "unavailable")
FLOAT_TOL = 1e-12


def load_rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _display_rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return f"<external>/{path.name}"


def compare(ref_path: Path, run_path: Path) -> tuple[bool, str]:
    root = Path(__file__).resolve().parents[1]
    ref = load_rows(ref_path)
    cur = load_rows(run_path)
    lines = [
        f"Reference: {_display_rel(ref_path, root)}",
        f"Run:       {_display_rel(run_path, root)}",
        f"Rows:      ref={len(ref)} cur={len(cur)}",
    ]
    if len(ref) != len(cur):
        lines.append("FAIL: Row count mismatch")
        return False, "\n".join(lines) + "\n"

    outcome_mismatches = 0
    str_mismatches = 0
    float_exceeds = 0
    tie_diffs: list[str] = []
    max_float_diff = {c: 0.0 for c in FLOAT_COLS}
    float_diffs_detail: list[str] = []

    for i, (r, c) in enumerate(zip(ref, cur, strict=True)):
        label = f"Row {i} ({r['capture']}/{r['variant']}/{r['model']}/{r['budget']})"
        for col in STR_COLS:
            if r.get(col, "") != c.get(col, ""):
                str_mismatches += 1
                lines.append(f"{label} str mismatch {col}: ref={r.get(col)!r} cur={c.get(col)!r}")
        for col in OUTCOME_INT_COLS:
            rv, cv = r.get(col, ""), c.get(col, "")
            if rv != cv:
                outcome_mismatches += 1
                lines.append(f"{label} outcome mismatch {col}: ref={rv!r} cur={cv!r}")
        for col in DIAGNOSTIC_INT_COLS:
            rv, cv = r.get(col, ""), c.get(col, "")
            if rv != cv:
                tie_diffs.append(f"  {label} {col}: ref={rv!r} cur={cv!r}")
        for col in FLOAT_COLS:
            rv, cv = r.get(col, ""), c.get(col, "")
            if rv == "" and cv == "":
                continue
            if rv == "" or cv == "":
                outcome_mismatches += 1
                lines.append(f"{label} float nullness mismatch {col}: ref={rv!r} cur={cv!r}")
                continue
            diff = abs(float(rv) - float(cv))
            if not math.isfinite(diff):
                outcome_mismatches += 1
                lines.append(f"{label} non-finite float diff {col}")
                continue
            max_float_diff[col] = max(max_float_diff[col], diff)
            if diff > FLOAT_TOL:
                float_exceeds += 1
            if diff > 0.0:
                float_diffs_detail.append(f"  {label} {col}: diff={diff:.3e}")

    ok = (
        outcome_mismatches == 0
        and str_mismatches == 0
        and float_exceeds == 0
    )
    lines.append(f"Outcome int mismatches: {outcome_mismatches}")
    lines.append(f"String mismatches:      {str_mismatches}")
    lines.append(f"Float diffs > {FLOAT_TOL:.0e}:    {float_exceeds}")
    lines.append("Max abs float diff:")
    for col in FLOAT_COLS:
        lines.append(f"  {col}: {max_float_diff[col]:.3e}")
    if float_diffs_detail:
        lines.append("Float diff details (first 20):")
        lines.extend(float_diffs_detail[:20])
    if tie_diffs:
        lines.append("Platform float-equality diagnostics (not outcomes):")
        lines.extend(tie_diffs)
    if ok:
        lines.append(
            f"RESULT: PASS (outcomes exact; {len(tie_diffs)} tie-diagnostic differences from float ULP)"
        )
    else:
        lines.append("RESULT: FAIL")
    return ok, "\n".join(lines) + "\n"


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    ref = root / "metrics.csv"
    if len(sys.argv) < 2:
        runs = root / "artifacts" / "runs"
        good = [p.parent for p in runs.glob("*/complete.json") if (p.parent / "metrics.csv").is_file()]
        if not good:
            print("No completed run found.", file=sys.stderr)
            return 2
        run_dir = max(good, key=lambda p: (p / "complete.json").stat().st_mtime_ns)
        run_csv = run_dir / "metrics.csv"
    else:
        run_csv = Path(sys.argv[1])
    out_path = Path(sys.argv[2]) if len(sys.argv) >= 3 else root / "docs" / "windows_reference_compare.txt"
    ok, report = compare(ref, run_csv)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(report, encoding="utf-8")
    print(report)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
