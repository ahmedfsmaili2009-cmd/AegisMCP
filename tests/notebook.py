"""Execute the shipped notebook code, without a Jupyter server."""

import json
from pathlib import Path

doc = json.loads(Path("notebooks/AegisMCP_Study.ipynb").read_text(encoding="utf8"))
scope = {}
for cell in doc["cells"]:
    if cell["cell_type"] == "code":
        exec(compile("".join(cell["source"]), cell["id"], "exec"), scope)
print("Notebook code cells OK")
