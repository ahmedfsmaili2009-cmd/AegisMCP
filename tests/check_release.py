"""Verify a fresh extraction before setup. The checksum list detects changes, not authorship."""

import hashlib
import json
from pathlib import Path
from zipfile import ZipFile
from tempfile import TemporaryDirectory
import sys


def check(folder):
    root = Path(folder)
    listed = {}
    for line in (root / "SHA256SUMS.txt").read_text(encoding="utf8").splitlines():
        digest, name = line.split("  ", 1)
        if name in listed:
            raise ValueError("Repeated checksum entry")
        listed[name] = digest
    actual = {
        f.relative_to(root).as_posix() for f in root.rglob("*") if f.is_file()
    } - {"SHA256SUMS.txt"}
    if actual != set(listed):
        raise ValueError("Use a new extraction. File set has changed.")
    for name in actual:
        if hashlib.sha256((root / name).read_bytes()).hexdigest() != listed[name]:
            raise ValueError("Checksum failed for " + name)
    if any(
        name.startswith(("artifacts/", ".venv/", "data/cache/"))
        or name.endswith((".log", ".db", ".sqlite", ".pyc"))
        for name in actual
    ):
        raise ValueError("Private run files present")
    page = (root / "Preview.html").read_text(encoding="utf8")
    p = json.loads(
        page.split('<script id="data" type="application/json">')[1].split("</script>")[
            0
        ]
    )
    if (
        not p["public"]
        or len(p["rows"]) != 48
        or set(p) & {"evidence", "examples", "truth"}
    ):
        raise ValueError("Wrong preview")
    print(len(listed), "checksums OK. 48 aggregate rows. No private evidence.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        check(Path(__file__).resolve().parents[1])
    else:
        with (
            TemporaryDirectory(prefix="Aegis اختبار ") as td,
            ZipFile(sys.argv[1]) as z,
        ):
            if z.testzip() is not None or len(z.namelist()) != len(set(z.namelist())):
                raise ValueError("Archive integrity failure")
            if not all(
                n.startswith("AegisMCP/")
                and ".." not in n.split("/")
                and chr(92) not in n
                for n in z.namelist()
            ):
                raise ValueError("Unexpected archive path")
            z.extractall(td)
            check(Path(td) / "AegisMCP")
