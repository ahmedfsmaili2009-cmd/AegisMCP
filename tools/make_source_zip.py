"""Build a clean, reproducible AegisMCP source ZIP snapshot with SHA256SUMS.txt."""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

SKIP_PREFIXES = (
    "artifacts/",
    ".venv/",
    "data/cache/",
    "release/",
    "backup/",
    "dist/",
    "build/",
    "legacy/",
    "build_tests/",
)
SKIP_EXTS = (".log", ".db", ".sqlite", ".sqlite3", ".pyc")


def build_source_zip(root: Path, out_zip: Path) -> tuple[int, int, str]:
    root = root.resolve()
    out_zip = out_zip.resolve()
    out_zip.parent.mkdir(parents=True, exist_ok=True)
    files = subprocess.check_output(["git", "ls-files"], cwd=str(root), text=True).splitlines()
    entries: list[tuple[str, Path]] = []
    for f in sorted(set(files)):
        norm = f.replace("\\", "/")
        if norm == "SHA256SUMS.txt" or norm.startswith(SKIP_PREFIXES):
            continue
        if norm.lower().endswith(SKIP_EXTS):
            continue
        p = root / norm
        if p.is_file():
            entries.append((norm, p))
    sums_lines: list[str] = []
    with ZipFile(out_zip, "w", compression=ZIP_DEFLATED, compresslevel=6) as zf:
        for norm, p in entries:
            data = p.read_bytes()
            sums_lines.append(f"{hashlib.sha256(data).hexdigest()}  {norm}")
            zf.writestr(f"AegisMCP/{norm}", data)
        zf.writestr("AegisMCP/SHA256SUMS.txt", ("\n".join(sums_lines) + "\n").encode("utf-8"))
    digest = hashlib.sha256(out_zip.read_bytes()).hexdigest()
    return len(entries) + 1, out_zip.stat().st_size, digest


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    ver = sys.argv[1] if len(sys.argv) >= 2 else "1.3.2"
    out_zip = Path(sys.argv[2]) if len(sys.argv) >= 3 else root / "release" / f"AegisMCP-{ver}-source.zip"
    count, size, digest = build_source_zip(root, out_zip)
    print(f"SOURCE_ZIP={out_zip} files={count} bytes={size} sha256={digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
