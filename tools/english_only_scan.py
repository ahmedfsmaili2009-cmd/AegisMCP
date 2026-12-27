"""English-only product scanner for source trees, dist folders, and ZIP archives.

Scans app-authored files for Arabic-script characters and alternate-locale/RTL tokens.
Explicitly lists third-party / OS-owned exclusions (never modifies evidence or raw inputs).
"""

from __future__ import annotations

import argparse
import re
import zipfile
from pathlib import Path

ARABIC_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]")
FORBIDDEN_TOKENS = (
    'dir="rtl"',
    "RightToLeft",
    'lang="ar"',
    "lang_ar",
    ">Arabic<",
    "README_AR",
    "Preview_AR",
)
TEXT_EXTS = {
    ".py", ".js", ".html", ".htm", ".css", ".md", ".txt", ".cmd", ".bat",
    ".json", ".spec", ".ipynb", ".manifest", ".xml", ".csv", ".tsv", ".toml", ".cfg", ".ini",
}
THIRD_PARTY_EXCLUDES = (
    "_internal/PyQt6/Qt6/translations/",
    "PyQt6/Qt6/translations/",
    "LICENSES/",
    "packaging/LICENSES/",
    ".dist-info/",
    ".dll",
    ".pyd",
    ".exe",
    ".so",
    ".ico",
    ".png",
    ".jpg",
    ".jpeg",
    ".webp",
    ".ttf",
    ".woff",
    ".woff2",
    ".pyc",
)
SOURCE_ROOT_DIRS = ("src", "ui", "packaging", "docs")
SOURCE_ROOT_FILES = ("Start.cmd", "README.md", "HANDOFF.md", "TEST_REPORT.md", "LEGACY.md", "desktop.py", "run.py")


def _is_excluded_rel(rel: str) -> str | None:
    norm = rel.replace("\\", "/")
    low = norm.lower()
    if low.startswith("legacy/") or "/legacy/" in low:
        return "legacy_dir"
    if "licenses/" in low or low.startswith("licenses/"):
        return "third_party_license"
    if "pyqt6/qt6/translations/" in low:
        return "qt_translations"
    if ".dist-info/" in low:
        return "dist_info"
    if low.endswith((".dll", ".pyd", ".exe", ".so", ".ico", ".png", ".jpg", ".jpeg", ".webp", ".ttf", ".woff", ".woff2", ".pyc")):
        return "binary_asset"
    if norm.startswith("_internal/") and any(
        seg in low
        for seg in (
            "/numpy/", "/scipy/", "/pandas/", "/sklearn/", "/pydantic", "/mcp/",
            "/cryptography/", "/certifi/", "/idna/", "/dateutil/", "/pytz/", "/tzdata/",
            "/charset_normalizer/", "/httpx/", "/httpcore/", "/anyio/", "/click/",
            "/attrs/", "/jsonschema/", "/joblib/", "/threadpoolctl/", "/psutil/",
            "/jwt/", "/pyjwt/", "/multipart/", "/dotenv/", "/cffi/", "/pycparser/",
            "/pyqt6/", "/setuptools/", "/_pytest/", "/yaml/",
        )
    ):
        return "third_party_package"
    return None


def _scan_text(rel: str, text: str) -> list[str]:
    issues: list[str] = []
    # Check Arabic-script characters (skip regex definitions inside scanner itself).
    if rel.endswith("tools/english_only_scan.py"):
        return issues
    for i, line in enumerate(text.splitlines(), start=1):
        m = ARABIC_RE.search(line)
        if m:
            snippet = line.strip()[:120]
            issues.append(f"{rel}:{i}: arabic_char U+{ord(m.group(0)):04X} | {snippet}")
        for tok in FORBIDDEN_TOKENS:
            if tok in line:
                issues.append(f"{rel}:{i}: forbidden_token {tok!r} | {line.strip()[:120]}")
    return issues


def scan_source(root: Path) -> tuple[list[str], dict[str, int]]:
    issues: list[str] = []
    excluded: dict[str, int] = {}
    scanned = 0

    for fname in SOURCE_ROOT_FILES:
        p = root / fname
        if p.is_file():
            scanned += 1
            issues.extend(_scan_text(fname, p.read_text(encoding="utf-8", errors="replace")))

    for dname in SOURCE_ROOT_DIRS:
        base = root / dname
        if not base.is_dir():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            rel = p.relative_to(root).as_posix()
            reason = _is_excluded_rel(rel)
            if reason:
                excluded[reason] = excluded.get(reason, 0) + 1
                continue
            if p.suffix.lower() not in TEXT_EXTS:
                excluded["non_text"] = excluded.get("non_text", 0) + 1
                continue
            # Do not flag frozen baseline or reference files if ever placed under docs.
            scanned += 1
            issues.extend(_scan_text(rel, p.read_text(encoding="utf-8", errors="replace")))
    excluded["scanned_files"] = scanned
    return issues, excluded


def scan_dist(dist_dir: Path) -> tuple[list[str], dict[str, int]]:
    issues: list[str] = []
    excluded: dict[str, int] = {}
    scanned = 0
    for p in sorted(dist_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(dist_dir).as_posix()
        if rel in ("SHA256SUMS.txt",):
            continue
        name_low = p.name.lower()
        if name_low in ("preview_ar.html", "readme_ar.txt", "readme_ar.md"):
            issues.append(f"{rel}:1: forbidden_file {p.name}")
            continue
        reason = _is_excluded_rel(rel)
        if reason:
            excluded[reason] = excluded.get(reason, 0) + 1
            continue
        if p.suffix.lower() not in TEXT_EXTS:
            excluded["non_text"] = excluded.get("non_text", 0) + 1
            continue
        if p.stat().st_size > 3_000_000:
            excluded["oversized"] = excluded.get("oversized", 0) + 1
            continue
        scanned += 1
        issues.extend(_scan_text(rel, p.read_text(encoding="utf-8", errors="replace")))
    excluded["scanned_files"] = scanned
    return issues, excluded


def scan_zip(zip_path: Path) -> tuple[list[str], dict[str, int]]:
    issues: list[str] = []
    excluded: dict[str, int] = {}
    scanned = 0
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in sorted(zf.infolist(), key=lambda x: x.filename):
            if info.is_dir():
                continue
            rel = info.filename.replace("\\", "/")
            # Strip leading AegisMCP/ wrapper if present.
            rel_inner = rel.split("/", 1)[1] if rel.startswith("AegisMCP/") and "/" in rel else rel
            if rel_inner in ("SHA256SUMS.txt",):
                continue
            name_low = Path(rel_inner).name.lower()
            if name_low in ("preview_ar.html", "readme_ar.txt", "readme_ar.md"):
                issues.append(f"{rel_inner}:1: forbidden_file {Path(rel_inner).name}")
                continue
            if rel_inner == "Preview.html":
                # Allowed in source archive as frozen baseline; disallowed in win64 archive checked by caller.
                excluded["frozen_baseline_preview"] = excluded.get("frozen_baseline_preview", 0) + 1
                continue
            reason = _is_excluded_rel(rel_inner)
            if reason:
                excluded[reason] = excluded.get(reason, 0) + 1
                continue
            if Path(rel_inner).suffix.lower() not in TEXT_EXTS:
                excluded["non_text"] = excluded.get("non_text", 0) + 1
                continue
            if info.file_size > 3_000_000:
                excluded["oversized"] = excluded.get("oversized", 0) + 1
                continue
            scanned += 1
            text = zf.read(info.filename).decode("utf-8", errors="replace")
            issues.extend(_scan_text(rel_inner, text))
    excluded["scanned_files"] = scanned
    return issues, excluded


def main() -> int:
    parser = argparse.ArgumentParser(description="Scan AegisMCP source/dist/zip for English-only compliance.")
    parser.add_argument("mode", choices=("source", "dist", "zip"))
    parser.add_argument("target", nargs="?", default=".")
    args = parser.parse_args()
    target = Path(args.target)
    if args.mode == "source":
        issues, stats = scan_source(target)
    elif args.mode == "dist":
        issues, stats = scan_dist(target)
    else:
        issues, stats = scan_zip(target)
    print(f"ENGLISH_ONLY_SCAN mode={args.mode} target={target.name} stats={stats} issues={len(issues)}")
    for item in issues[:50]:
        print("  ISSUE:", item)
    if len(issues) > 50:
        print(f"  ... ({len(issues) - 50} more issues)")
    return 1 if issues else 0


if __name__ == "__main__":
    raise SystemExit(main())
