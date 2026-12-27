import json
import os
from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if getattr(sys, "frozen", False):
    ROOT = Path(getattr(sys, "_MEIPASS", ROOT))


def resolve_work() -> Path:
    env_home = os.environ.get("AEGIS_HOME", "").strip()
    if env_home:
        path = Path(env_home).expanduser().resolve()
    elif getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        portable = (
            os.environ.get("AEGIS_PORTABLE", "").strip() == "1"
            or (exe_dir / "portable.flag").is_file()
        )
        if portable:
            path = (exe_dir / "portable_data").resolve()
        else:
            local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            path = (Path(local_app) / "AegisMCP").resolve()
    else:
        path = ROOT
    path.mkdir(parents=True, exist_ok=True)
    return path


WORK = resolve_work()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def dumps(obj):
    return json.dumps(obj, allow_nan=False, ensure_ascii=False, separators=(",", ":"))


def write(path, obj):
    path.write_text(
        json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
        encoding="utf-8",
    )


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))
