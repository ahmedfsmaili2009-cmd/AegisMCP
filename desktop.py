"""Desktop executable entrypoint for AegisMCP (PyQt6). freeze_support() MUST run first."""

import multiprocessing
import sys
from pathlib import Path

if __name__ == "__main__":
    multiprocessing.freeze_support()
    if not getattr(sys, "frozen", False):
        sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
    from aegis_app.main import main

    raise SystemExit(main())
