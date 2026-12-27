"""Optional experiments. No data is uploaded. No live sensors."""

from pathlib import Path
import argparse
import sys
import hashlib
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "extensions")]
from aegis.common import write, read, dumps
from aegis.ingestion import CACHE, RejectRedirect
import secrets

SOURCES = {
    "sms": (
        "https://archive.ics.uci.edu/static/public/228/sms+spam+collection.zip",
        "1587ea43e58e82b14ff1f5425c88e17f8496bfcdb67a583dbff9eefaf9963ce3",
    ),
    "timing": (
        "https://www.cs.cmu.edu/~keystroke/DSL-StrongPasswordData.csv",
        "b11d23538b1865fa6ecf4e8b78567caa312e9c1027604bb022fcc6ad7eaa7a33",
    ),
}


def cached(key, online):
    url, digest = SOURCES[key]
    f = CACHE / ("lab-" + key)
    if f.is_file():
        with f.open("rb") as handle:
            blob = handle.read(6500001)
    elif online:
        with urllib.request.build_opener(RejectRedirect).open(
            url, timeout=45
        ) as stream:
            blob = stream.read(6500001)
    else:
        raise FileNotFoundError("Missing public dataset. Use --online once.")
    if hashlib.sha256(blob).hexdigest() != digest:
        raise ValueError("Public file does not match the pinned hash")
    if not f.exists():
        CACHE.mkdir(parents=True, exist_ok=True)
        f.write_bytes(blob)
    return blob


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("lab", choices=["sms", "timing", "pe", "federated", "case"])
    parser.add_argument("--online", action="store_true")
    parser.add_argument("--table", type=Path)
    args = parser.parse_args()
    if args.lab == "sms":
        from sms.experiment import analyze

        out = analyze(cached("sms", args.online))
    elif args.lab == "timing":
        from timing.experiment import analyze

        out = analyze(cached("timing", args.online))
    elif args.lab == "pe":
        from pe.experiment import analyze

        out = analyze(args.table)
    elif args.lab == "federated":
        from study2.federated import simulate

        out = simulate()
    else:
        records = {}
        for key in ["sms", "pe", "timing", "federated"]:
            files = list((ROOT / "artifacts/labs").glob(key + "-*.json"))
            if files:
                p = max(files, key=lambda f: f.stat().st_mtime_ns)
                records[key] = {
                    "artifact": p.name,
                    "sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                }
        out = dict(
            id="COURSE-01",
            network_reference=read(ROOT / "docs/complete.json")["run_id"],
            linkage="Hypothetical educational grouping only. No shared incident, subject or device.",
            links=records,
        )
    dest = ROOT / "artifacts/labs" / (args.lab + "-" + secrets.token_hex(6) + ".json")
    dest.parent.mkdir(exist_ok=True, parents=True)
    write(dest, out)
    print(dumps(out))


if __name__ == "__main__":
    main()
