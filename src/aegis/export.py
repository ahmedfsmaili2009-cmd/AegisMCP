"""Offline web outputs built from allowlisted aggregates. No templated network calls."""

import csv
import json
from pathlib import Path

from .common import ROOT, dumps, write


def metrics(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)


def payload(study, report, public):
    meta = dict(study["meta"])
    meta.setdefault("default_lang", "en")
    meta.setdefault("workflow", "reference")
    result = {"meta": meta, "rows": study["rows"], "importance": study["importance"], "roc": study["roc"]}
    result["report"] = report
    result["public"] = public
    if not public:
        result.update({k: study[k] for k in ["examples", "truth", "evidence"]})
    return result


def html(study, report, public):
    ui = ROOT / "ui"
    raw = (
        dumps(payload(study, report, public))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )
    return (
        (ui / "index.html")
        .read_text(encoding="utf-8")
        .replace("/*STYLE*/", (ui / "style.css").read_text(encoding="utf-8"))
        .replace("/*APP*/", (ui / "app.js").read_text(encoding="utf-8"))
        .replace("/*PAYLOAD*/", raw)
    )


def _render_preview_from_frozen(dest_path: Path) -> Path:
    """Render an English-only LTR public preview from the frozen baseline payload."""
    src = ROOT / "Preview.html"
    text = src.read_text(encoding="utf-8")
    marker = '<script id="data" type="application/json">'
    if marker not in text:
        raise ValueError("Missing embedded payload in Preview.html")
    raw_json = text.split(marker, 1)[1].split("</script>", 1)[0]
    obj = json.loads(raw_json)
    meta = dict(obj.get("meta") or {})
    meta["default_lang"] = "en"
    meta.setdefault("workflow", "reference")
    obj["meta"] = meta
    obj["public"] = True
    ui = ROOT / "ui"
    raw = dumps(obj).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    rendered = (
        (ui / "index.html")
        .read_text(encoding="utf-8")
        .replace("/*STYLE*/", (ui / "style.css").read_text(encoding="utf-8"))
        .replace("/*APP*/", (ui / "app.js").read_text(encoding="utf-8"))
        .replace("/*PAYLOAD*/", raw)
    )
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_text(rendered, encoding="utf-8")
    return dest_path


def generate_english_preview(dest_path=None):
    """Generate a separate English-only public preview WITHOUT touching frozen Preview.html."""
    target = Path(dest_path) if dest_path is not None else (ROOT / "docs" / "Preview_EN.html")
    return _render_preview_from_frozen(target)


def export(folder, study, report):
    metrics(folder / "metrics.csv", study["rows"])
    write(folder / "metadata.json", study["meta"])
    write(folder / "investigation.json", report)
    write(folder / "importance.json", study["importance"])
    write(folder / "roc.json", study["roc"])
    write(folder / "examples.json", study["examples"])
    for public, name in [(True, "AegisMCP_Public.html"), (False, "Results.html")]:
        (folder / name).write_text(html(study, report, public), encoding="utf-8")
