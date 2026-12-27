"""Verify hygiene, privacy, English-only Preview_EN.html integrity, and write SHA256SUMS.txt."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from pathlib import Path

FORBIDDEN_PARTS = {"data/cache", "artifacts", ".git", "legacy"}
FORBIDDEN_ROOT_PARTS = {"tests"}
FORBIDDEN_NAMES = {"settings.json", ".env", "preview.html", "preview_ar.html", "readme_ar.txt", "readme_ar.md"}
FORBIDDEN_EXTS = {".sqlite", ".sqlite3", ".db", ".log"}
TEXT_EXTS = {".txt", ".md", ".json", ".csv", ".html", ".css", ".js", ".py", ".cfg", ".ini", ".toml"}
USER_PATH_RE = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]+[^\\/\"'<>]+", re.IGNORECASE)


def _runtime_needles() -> tuple[str, ...]:
    needles: list[str] = []
    up = os.environ.get("USERPROFILE", "").strip()
    if up:
        needles.append(up.lower())
        needles.append(up.replace("\\", "/").lower())
    un = os.environ.get("USERNAME", "").strip()
    if un and len(un) >= 4:
        needles.append(f"\\{un.lower()}\\")
        needles.append(f"/{un.lower()}/")
    return tuple(needles)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def check(dist_dir: Path, write_sums: bool = True) -> None:
    dist_dir = dist_dir.resolve()
    if not dist_dir.is_dir():
        raise FileNotFoundError(f"Not a directory: {dist_dir}")

    needles = _runtime_needles()
    sums: list[str] = []
    preview_found = None
    problems: list[str] = []

    for f in sorted(p for p in dist_dir.rglob("*") if p.is_file()):
        rel = f.relative_to(dist_dir).as_posix()
        if rel == "SHA256SUMS.txt":
            continue
        for bad in FORBIDDEN_PARTS:
            if rel.startswith(bad + "/") or f"/{bad}/" in rel:
                problems.append(f"Forbidden path in dist: {rel}")
        for bad in FORBIDDEN_ROOT_PARTS:
            if rel.startswith(bad + "/"):
                problems.append(f"Forbidden path in dist: {rel}")
        if f.name.lower() in FORBIDDEN_NAMES:
            problems.append(f"Forbidden file in dist: {rel}")
        if f.name.lower().startswith("preview_ar") or f.name.lower().startswith("readme_ar"):
            problems.append(f"Forbidden alternate-language file in dist: {rel}")
        if f.suffix.lower() in FORBIDDEN_EXTS:
            problems.append(f"Forbidden extension in dist: {rel}")
        if f.name == "Preview_EN.html":
            preview_found = f
        if f.suffix.lower() in TEXT_EXTS and f.stat().st_size <= 2_000_000:
            try:
                raw_txt = f.read_text(encoding="utf-8", errors="ignore")
                low = raw_txt.lower()
                if USER_PATH_RE.search(raw_txt) or any(n in low for n in needles):
                    problems.append(f"Developer path leak in: {rel}")
            except OSError:
                pass
        sums.append(f"{sha256_file(f)}  {rel}")

    if preview_found is None:
        problems.append("Missing Preview_EN.html in dist")
    else:
        raw = preview_found.read_text(encoding="utf-8")
        marker = '<script id="data" type="application/json">'
        if marker not in raw:
            problems.append("Preview_EN.html missing embedded payload")
        else:
            p = json.loads(raw.split(marker, 1)[1].split("</script>", 1)[0])
            if not p.get("public") or len(p.get("rows", [])) != 48 or (set(p) & {"evidence", "examples", "truth"}):
                problems.append("Preview_EN.html failed public/48-row/no-private check")

    if problems:
        raise RuntimeError("dist check failed:\n  - " + "\n  - ".join(problems))

    if write_sums:
        (dist_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    print(f"dist OK: {len(sums)} files verified, Preview_EN.html public 48 rows, zero forbidden files/leaks.")


def main() -> int:
    target = Path(sys.argv[1]) if len(sys.argv) >= 2 else Path(__file__).resolve().parents[1] / "dist" / "AegisMCP"
    check(target, write_sums=("--no-write" not in sys.argv))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
