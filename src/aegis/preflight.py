import importlib.metadata as md
import platform
import sys
import shutil
import struct
import tempfile
from .common import WORK, now, write


def versions():
    result = {"python": platform.python_version()}
    for package in (
        "numpy",
        "pandas",
        "scipy",
        "scikit-learn",
        "joblib",
        "threadpoolctl",
        "psutil",
        "mcp",
    ):
        try:
            result[package] = md.version(package)
        except md.PackageNotFoundError:
            result[package] = None
    return result


def check(root=WORK):
    import numpy as np
    import pandas as pd
    import psutil
    from sklearn.linear_model import LogisticRegression
    from threadpoolctl import threadpool_info, threadpool_limits

    if struct.calcsize("P") != 8 or not (3, 12) <= sys.version_info[:2] <= (3, 14):
        raise RuntimeError("Select Python x64 3.12–3.14")
    with tempfile.TemporaryFile(dir=root) as temp:
        temp.write(b"ok")
        temp.seek(0)
        if temp.read() != b"ok":
            raise OSError("Workspace is not writable")
    with threadpool_limits(1):
        x = pd.DataFrame({"test": [0, 1, 5, 6]})
        model = LogisticRegression().fit(x, np.array([0, 0, 1, 1]))
        if model.score(x, [0, 0, 1, 1]) != 1:
            raise RuntimeError("Synthetic check failed")
        return dict(
            time_utc=now(),
            system=platform.system(),
            machine=platform.machine(),
            bits=64,
            available_ram_bytes=psutil.virtual_memory().available,
            disk_free_bytes=shutil.disk_usage(root).free,
            packages=versions(),
            native_threads=[x["num_threads"] for x in threadpool_info()],
            readiness="PASS synthetic only",
            writable=True,
        )


if __name__ == "__main__":
    result = check()
    write(WORK / "preflight.json", result)
    print(result)
