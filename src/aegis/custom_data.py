"""Custom labelled (CSV / Zeek conn.log) and offline unlabelled scoring workflows.

All imported user datasets inherit DataOrigin.PRIVATE.
- Enforces bounded file and folder parsing, duplicate-header rejection, finite numerics,
  required column mappings, nonempty ID/group checks, and direct split-leakage rejection.
- Reports coincident feature patterns separately from leakage.
- Fits preprocessing and models on training data ONLY; withholds test labels until evaluation.
- Keeps heavy ML imports lazy so the Qt GUI never loads numpy/pandas/sklearn on startup.
- Never silently downloads IoT-23, never deserializes untrusted model files, and never
  invents accuracy metrics for unlabelled inputs.
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import html
import math
import secrets
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .common import WORK, now, write
from .ingestion import CFG
from .privacy import DataOrigin, sanitize_error_message

MAX_CUSTOM_FILE_BYTES = 10_000_000
MAX_FOLDER_BYTES = 25_000_000
MAX_CUSTOM_ROWS = 50_000
MAX_DENSE_MATRIX_BYTES = 64_000_000
LABEL_CANDIDATES = ("label", "class", "y", "target", "truth")
ID_CANDIDATES = ("uid", "id", "flow_id")
GROUP_CANDIDATES = (
    "session",
    "session_id",
    "group",
    "group_id",
    "capture",
    "capture_id",
    "host",
    "src_host",
    "device",
)
MALICIOUS_TOKENS = frozenset({"malicious", "1", "true", "attack", "positive", "bad"})
BENIGN_TOKENS = frozenset({"benign", "0", "false", "normal", "negative", "good"})
_XCOLS = (
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "proto",
    "service",
    "conn_state",
)
_NUM = ("duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts")
_CAT = ("proto", "service", "conn_state")


class CustomDataError(ValueError):
    """Actionable validation error for custom labelled or unlabelled datasets."""


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
    return h.hexdigest()


def _parse_label(val: str) -> int:
    low = str(val).strip().lower()
    if low in MALICIOUS_TOKENS:
        return 1
    if low in BENIGN_TOKENS:
        return 0
    raise CustomDataError(
        f"Unsupported class label {val!r}. Expected binary Benign/Malicious or 0/1."
    )


def _check_headers_unique(headers: list[str], source_name: str) -> None:
    cleaned = [h.strip() for h in headers]
    if any(not h for h in cleaned):
        raise CustomDataError(f"Empty column header found in {source_name}")
    seen: dict[str, str] = {}
    for h in cleaned:
        low = h.lower()
        if low in seen:
            raise CustomDataError(
                f"Duplicate or ambiguous column header {h!r} (conflicts with {seen[low]!r}) in {source_name}"
            )
        seen[low] = h


def _validate_numeric_cell(raw_val: str, col_name: str, line_no: int, source_name: str) -> str:
    v = raw_val.strip()
    if v in ("", "-"):
        return "-"
    try:
        num = float(v)
    except ValueError as exc:
        raise CustomDataError(
            f"Invalid number {v!r} in numeric column {col_name!r} at line {line_no} of {source_name}"
        ) from exc
    if not math.isfinite(num) or num < 0:
        raise CustomDataError(
            f"Non-finite or negative value {v!r} in column {col_name!r} at line {line_no} of {source_name}"
        )
    return v


def _is_zeek_log(path: Path) -> bool:
    with path.open("rb") as fh:
        head = fh.read(4096).decode("utf-8", errors="replace")
    return "#separator" in head or "#fields" in head


def _collect_files(path: Path) -> list[Path]:
    if path.is_file():
        sz = path.stat().st_size
        if sz > MAX_CUSTOM_FILE_BYTES:
            raise CustomDataError(f"File exceeds {MAX_CUSTOM_FILE_BYTES:,} byte limit: {path.name}")
        return [path]
    if path.is_dir():
        files = sorted(
            p for p in path.iterdir()
            if p.is_file() and p.suffix.lower() in (".csv", ".log", ".labeled", ".tsv")
        )
        if not files:
            raise CustomDataError(f"No supported CSV or Zeek log files found in folder: {path.name}")
        total = 0
        for f in files:
            sz = f.stat().st_size
            if sz > MAX_CUSTOM_FILE_BYTES:
                raise CustomDataError(f"File exceeds {MAX_CUSTOM_FILE_BYTES:,} byte limit: {f.name}")
            total += sz
            if total > MAX_FOLDER_BYTES:
                raise CustomDataError(
                    f"Folder total size ({total:,} B) exceeds the {MAX_FOLDER_BYTES:,}-byte safety limit."
                )
        return files
    raise FileNotFoundError(f"Input path does not exist: {path}")


def _estimate_dense_bytes(x_df: Any) -> int:
    n_rows = len(x_df)
    n_cat_cols = 0
    for col in _CAT:
        n_cat_cols += max(1, int(x_df[col].nunique(dropna=False)))
    total_cols = len(_NUM) + n_cat_cols
    return n_rows * total_cols * 8


def preview_file(path: str | Path, max_rows: int = 10) -> dict[str, Any]:
    """Return bounded header, detected format, row preview, suggested ID/group/label cols, and SHA-256."""
    p = Path(path)
    files = _collect_files(p)
    first = files[0]
    zeek = _is_zeek_log(first)
    columns: list[str] = []
    sample_rows: list[list[str]] = []
    if zeek:
        with first.open("r", encoding="utf-8", errors="strict") as fh:
            for line in fh:
                if line.startswith("#fields"):
                    if columns:
                        raise CustomDataError(f"Multiple #fields headers found in Zeek log: {first.name}")
                    columns = line.split()[1:]
                elif line.startswith("#"):
                    continue
                else:
                    cols = line.rstrip("\r\n").split("\t")
                    if columns and len(cols) < len(columns):
                        cols = cols[:-1] + cols[-1].split()
                    sample_rows.append(cols[: len(columns)] if columns else cols)
                    if len(sample_rows) >= max_rows:
                        break
    else:
        with first.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.reader(fh)
            columns = [c.strip() for c in next(reader, [])]
            for row in reader:
                sample_rows.append(row)
                if len(sample_rows) >= max_rows:
                    break
    if columns:
        _check_headers_unique(columns, first.name)
    detected_label = next((c for c in columns if c.lower() in LABEL_CANDIDATES), "")
    detected_id = next((c for c in columns if c.lower() in ID_CANDIDATES), "")
    detected_group_cols = [c for c in columns if c.lower() in GROUP_CANDIDATES]
    detected_group = detected_group_cols[0] if detected_group_cols else ""
    return {
        "format": "zeek" if zeek else "csv",
        "files": [f.name for f in files],
        "sha256": {f.name: _sha256_file(f) for f in files},
        "columns": columns,
        "sample_rows": sample_rows,
        "detected_label": detected_label,
        "detected_id": detected_id,
        "detected_group": detected_group,
        "detected_group_cols": detected_group_cols,
        "origin": DataOrigin.PRIVATE.value,
    }


def _check_reserved_not_in_features(
    cmap: dict[str, str],
    lbl_name: str,
    id_name: str,
    grp_name: str,
) -> None:
    reserved = {c for c in (lbl_name, id_name, grp_name) if c}
    for feat in _XCOLS:
        src = cmap.get(feat, feat)
        if src in reserved:
            raise CustomDataError(
                f"Column {src!r} is assigned as label/ID/group and cannot also be used as model feature {feat!r}."
            )


def _parse_single_labelled(
    path: Path,
    *,
    column_map: dict[str, str] | None = None,
    label_col: str | None = None,
    group_col: str | None = None,
    id_col: str | None = None,
) -> tuple[Any, Any, list[str], list[str], bool, bool, str]:
    import numpy as np

    from .features import frame

    digest = _sha256_file(path)
    cmap = {k: str(v).strip() for k, v in (column_map or {}).items() if v}
    zeek = _is_zeek_log(path)
    records: list[list[str]] = []
    labels: list[int] = []
    row_ids: list[str] = []
    groups: list[str] = []
    has_explicit_id = False
    has_explicit_group = False

    if zeek:
        cols_hdr: list[str] = []
        lbl_name = ""
        eff_id = ""
        eff_grp = ""
        with path.open("r", encoding="utf-8", errors="strict") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                line = raw_line.rstrip("\r\n")
                if line.startswith("#fields"):
                    if cols_hdr:
                        raise CustomDataError(f"Multiple #fields headers found in Zeek log: {path.name}")
                    cols_hdr = line.split()[1:]
                    _check_headers_unique(cols_hdr, path.name)
                    if label_col:
                        if label_col not in cols_hdr:
                            raise CustomDataError(f"Requested label column {label_col!r} missing in {path.name}")
                        lbl_name = label_col
                    else:
                        lbl_name = "label" if "label" in cols_hdr else ""
                    if not lbl_name:
                        raise CustomDataError(f"Zeek log {path.name} missing required 'label' column")
                    if id_col:
                        if id_col not in cols_hdr:
                            raise CustomDataError(f"Requested ID column {id_col!r} missing in {path.name}")
                        eff_id = id_col
                        has_explicit_id = True
                    elif "uid" in cols_hdr:
                        eff_id = "uid"
                        has_explicit_id = True
                    if group_col:
                        if group_col not in cols_hdr:
                            raise CustomDataError(f"Requested group column {group_col!r} missing in {path.name}")
                        eff_grp = group_col
                        has_explicit_group = True
                    for feat in _XCOLS:
                        src = cmap.get(feat, feat)
                        if src not in cols_hdr:
                            raise CustomDataError(
                                f"Missing required feature {feat!r} (mapped to {src!r}). Available: {cols_hdr}"
                            )
                    _check_reserved_not_in_features(cmap, lbl_name, eff_id, eff_grp)
                    continue
                if line.startswith("#") or not line:
                    continue
                if not cols_hdr:
                    raise CustomDataError(f"Missing #fields header in Zeek log: {path.name}")
                parts = line.split("\t")
                if len(parts) < len(cols_hdr):
                    parts = parts[:-1] + parts[-1].split()
                if len(parts) != len(cols_hdr):
                    raise CustomDataError(f"Malformed Zeek row at line {line_no} in {path.name}")
                if len(records) >= MAX_CUSTOM_ROWS:
                    raise CustomDataError(f"Row count exceeds limit ({MAX_CUSTOM_ROWS:,})")
                row_dict = dict(zip(cols_hdr, parts, strict=True))
                labels.append(_parse_label(row_dict[lbl_name]))
                rec = []
                for idx_f, feat in enumerate(_XCOLS):
                    src = cmap.get(feat, feat)
                    val = row_dict[src]
                    if idx_f < len(_NUM):
                        val = _validate_numeric_cell(val, src, line_no, path.name)
                    rec.append(val)
                records.append(rec)
                if eff_id:
                    iv = row_dict[eff_id].strip()
                    if not iv or iv == "-":
                        raise CustomDataError(f"Empty ID value in column {eff_id!r} at line {line_no} of {path.name}")
                    row_ids.append(iv)
                else:
                    row_ids.append(f"{path.name}:{line_no}")
                if eff_grp:
                    gv = row_dict[eff_grp].strip()
                    if not gv or gv == "-":
                        raise CustomDataError(f"Empty group value in column {eff_grp!r} at line {line_no} of {path.name}")
                    groups.append(gv)
                else:
                    groups.append(path.name)
    else:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.reader(fh)
            raw_header = next(reader, None)
            if not raw_header:
                raise CustomDataError(f"Empty CSV file: {path.name}")
            header = [h.strip() for h in raw_header]
            _check_headers_unique(header, path.name)
            if set(header) >= {"capture", "variant", "model", "budget", "precision", "recall"}:
                raise CustomDataError(
                    "metrics.csv is an evaluation summary table, not raw network flow features.\n"
                    f"Expected feature columns: {', '.join(_XCOLS)} + label\n"
                    f"Received columns: {', '.join(header)}"
                )
            if label_col:
                if label_col not in header:
                    raise CustomDataError(
                        f"Requested label column {label_col!r} not found in {path.name}. Columns: {', '.join(header)}"
                    )
                lbl_name = label_col
            else:
                lbl_name = next((c for c in LABEL_CANDIDATES if c in header), "")
            if not lbl_name:
                raise CustomDataError(
                    f"Missing label column in {path.name}. Expected one of {LABEL_CANDIDATES}. "
                    f"Received columns: {', '.join(header)}"
                )

            feat_indices: list[int] = []
            for feat in _XCOLS:
                src = cmap.get(feat, feat)
                if src not in header:
                    raise CustomDataError(
                        f"Missing required column {feat!r} (mapped to {src!r}).\n"
                        f"Expected: {', '.join(_XCOLS)}\n"
                        f"Received: {', '.join(header)}"
                    )
                feat_indices.append(header.index(src))

            lbl_idx = header.index(lbl_name)
            eff_id = ""
            if id_col:
                if id_col not in header:
                    raise CustomDataError(
                        f"Requested ID column {id_col!r} not found in {path.name}. Columns: {', '.join(header)}"
                    )
                eff_id = id_col
                has_explicit_id = True
            else:
                for cand in ID_CANDIDATES:
                    if cand in header:
                        eff_id = cand
                        has_explicit_id = True
                        break
            eff_grp = ""
            if group_col:
                if group_col not in header:
                    raise CustomDataError(
                        f"Requested group column {group_col!r} not found in {path.name}. Columns: {', '.join(header)}"
                    )
                eff_grp = group_col
                has_explicit_group = True

            _check_reserved_not_in_features(cmap, lbl_name, eff_id, eff_grp)
            id_idx = header.index(eff_id) if eff_id else -1
            grp_idx = header.index(eff_grp) if eff_grp else -1

            for line_no, row in enumerate(reader, start=2):
                if not row:
                    continue
                if len(row) != len(header):
                    raise CustomDataError(f"Row {line_no} has {len(row)} columns; expected {len(header)}")
                if len(records) >= MAX_CUSTOM_ROWS:
                    raise CustomDataError(f"Row count exceeds limit ({MAX_CUSTOM_ROWS:,})")
                labels.append(_parse_label(row[lbl_idx]))
                rec = []
                for idx_f, col_i in enumerate(feat_indices):
                    val = row[col_i].strip() or "-"
                    if idx_f < len(_NUM):
                        val = _validate_numeric_cell(val, header[col_i], line_no, path.name)
                    rec.append(val)
                records.append(rec)
                if id_idx >= 0:
                    iv = row[id_idx].strip()
                    if not iv or iv == "-":
                        raise CustomDataError(f"Empty ID value in column {eff_id!r} at line {line_no} of {path.name}")
                    row_ids.append(iv)
                else:
                    row_ids.append(f"{path.name}:{line_no}")
                if grp_idx >= 0:
                    gv = row[grp_idx].strip()
                    if not gv or gv == "-":
                        raise CustomDataError(f"Empty group value in column {eff_grp!r} at line {line_no} of {path.name}")
                    groups.append(gv)
                else:
                    groups.append(path.name)

    if not records:
        raise CustomDataError(f"No data rows found in {path.name}")
    try:
        x = frame(records)
    except ValueError as exc:
        raise CustomDataError(f"Invalid feature value in {path.name}: {exc}") from exc
    return x, np.array(labels, dtype=np.int8), row_ids, groups, has_explicit_id, has_explicit_group, digest


def _read_group_column_values(path: Path, col_name: str) -> list[str]:
    """Read raw values for a single detected group column (reporting only, never splits)."""
    vals: list[str] = []
    if _is_zeek_log(path):
        hdr: list[str] = []
        with path.open("r", encoding="utf-8", errors="strict") as fh:
            for line in fh:
                s = line.rstrip("\r\n")
                if s.startswith("#fields"):
                    hdr = s.split()[1:]
                    if col_name not in hdr:
                        return []
                    continue
                if s.startswith("#") or not s or not hdr:
                    continue
                parts = s.split("\t")
                if len(parts) < len(hdr):
                    parts = parts[:-1] + parts[-1].split()
                if len(parts) == len(hdr):
                    vals.append(parts[hdr.index(col_name)].strip())
    else:
        with path.open("r", encoding="utf-8-sig", newline="") as fh:
            reader = csv.reader(fh)
            hdr = [h.strip() for h in next(reader, [])]
            if col_name not in hdr:
                return []
            idx = hdr.index(col_name)
            for row in reader:
                if row and len(row) == len(hdr):
                    vals.append(row[idx].strip())
    return vals


def load_custom_labelled(
    train_path: str | Path,
    test_path: str | Path | None = None,
    *,
    column_map: dict[str, str] | None = None,
    label_col: str | None = None,
    group_col: str | None = None,
    id_col: str | None = None,
) -> dict[str, Any]:
    """Load custom labelled dataset(s), enforce disjoint splits, and reject direct leakage."""
    import numpy as np
    import pandas as pd

    from .features import overlap

    train_files = _collect_files(Path(train_path))
    prev_tr = preview_file(train_files[0], max_rows=1)
    detected_group_cols = list(prev_tr.get("detected_group_cols") or [])
    applied_group_col = group_col.strip() if group_col and group_col.strip() else None
    x_tr_parts, y_tr_parts, id_tr, grp_tr, hashes_tr = [], [], [], [], {}
    any_id_tr = False
    any_grp_tr = False
    for f in train_files:
        xf, yf, idf, grpf, hid, hgrp, dig = _parse_single_labelled(
            f, column_map=column_map, label_col=label_col, group_col=applied_group_col, id_col=id_col
        )
        x_tr_parts.append(xf)
        y_tr_parts.append(yf)
        id_tr.extend(idf)
        grp_tr.extend(grpf)
        any_id_tr = any_id_tr or hid
        any_grp_tr = any_grp_tr or hgrp
        hashes_tr[f.name] = dig

    x_all_tr = pd.concat(x_tr_parts, ignore_index=True)
    y_all_tr = np.concatenate(y_tr_parts)
    group_overlap: dict[str, Any] = {
        "column": applied_group_col,
        "shared_groups": None,
        "total_groups": None,
        "status": "unknown",
        "recommendation": "Prefer disjoint session/group/capture splits when records are correlated.",
    }

    if test_path is not None and str(test_path).strip():
        test_files = _collect_files(Path(test_path))
        x_te_parts, y_te_parts, id_te, grp_te, hashes_te = [], [], [], [], {}
        any_id_te = False
        for f in test_files:
            xf, yf, idf, grpf, hid, _hgrp, dig = _parse_single_labelled(
                f, column_map=column_map, label_col=label_col, group_col=applied_group_col, id_col=id_col
            )
            x_te_parts.append(xf)
            y_te_parts.append(yf)
            id_te.extend(idf)
            grp_te.extend(grpf)
            any_id_te = any_id_te or hid
            hashes_te[f.name] = dig

        shared_hashes = set(hashes_tr.values()) & set(hashes_te.values())
        if shared_hashes:
            raise CustomDataError("Direct split leakage detected: train and test contain identical file content (SHA-256 match).")
        if id_col or (any_id_tr and any_id_te):
            shared_ids = set(id_tr) & set(id_te)
            if shared_ids:
                raise CustomDataError(
                    f"Direct split leakage detected: {len(shared_ids)} shared record IDs between train and test."
                )
        if applied_group_col or any_grp_tr:
            shared_groups = set(grp_tr) & set(grp_te)
            if shared_groups:
                raise CustomDataError(
                    f"Direct group leakage detected: {len(shared_groups)} shared groups in column {applied_group_col!r}."
                )
            all_g = set(grp_tr) | set(grp_te)
            group_overlap = {
                "column": applied_group_col,
                "shared_groups": 0,
                "total_groups": len(all_g),
                "status": "disjoint",
            }
        elif detected_group_cols:
            probe_col = detected_group_cols[0]
            tr_vals = [v for f in train_files for v in _read_group_column_values(f, probe_col)]
            te_vals = [v for f in test_files for v in _read_group_column_values(f, probe_col)]
            if tr_vals and te_vals:
                shared_g = set(tr_vals) & set(te_vals)
                all_g = set(tr_vals) | set(te_vals)
                group_overlap = {
                    "column": probe_col,
                    "shared_groups": len(shared_g),
                    "total_groups": len(all_g),
                    "status": "overlapping" if shared_g else "disjoint",
                }
        x_train, y_train = x_all_tr, y_all_tr
        x_test = pd.concat(x_te_parts, ignore_index=True)
        y_test = np.concatenate(y_te_parts)
        split_mode = "explicit_disjoint_files"
        fingerprints = {"train": hashes_tr, "test": hashes_te}
    else:
        if len(y_all_tr) < 12:
            raise CustomDataError(f"Insufficient data ({len(y_all_tr)} rows). Provide at least 12 rows or separate train/test files.")
        if applied_group_col or any_grp_tr:
            uniq_groups = list(dict.fromkeys(grp_tr))
            if len(uniq_groups) < 2:
                raise CustomDataError(f"Group column {applied_group_col!r} has fewer than 2 distinct groups.")
            cut = max(1, round(len(uniq_groups) * 0.7))
            tr_set = set(uniq_groups[:cut])
            tr_mask = np.array([g in tr_set for g in grp_tr], dtype=bool)
            te_mask = ~tr_mask
            split_mode = f"disjoint_group:{applied_group_col}"
            group_overlap = {
                "column": applied_group_col,
                "shared_groups": 0,
                "total_groups": len(uniq_groups),
                "status": "disjoint",
            }
        else:
            rng = np.random.default_rng(CFG["seed"])
            pos_idx = np.flatnonzero(y_all_tr == 1)
            neg_idx = np.flatnonzero(y_all_tr == 0)
            rng.shuffle(pos_idx)
            rng.shuffle(neg_idx)
            p_cut = max(1, round(len(pos_idx) * 0.7)) if len(pos_idx) > 1 else len(pos_idx)
            n_cut = max(1, round(len(neg_idx) * 0.7)) if len(neg_idx) > 1 else len(neg_idx)
            tr_idx = np.concatenate([pos_idx[:p_cut], neg_idx[:n_cut]])
            te_idx = np.concatenate([pos_idx[p_cut:], neg_idx[n_cut:]])
            if len(te_idx) == 0:
                raise CustomDataError("Insufficient class diversity to create a non-empty test split.")
            tr_mask = np.zeros(len(y_all_tr), dtype=bool)
            tr_mask[tr_idx] = True
            te_mask = ~tr_mask
            split_mode = "stratified_70_30_single_file"
            # Report actual overlap for the first detected group column without silently splitting by it.
            if detected_group_cols:
                probe_col = detected_group_cols[0]
                probe_vals = [v for f in train_files for v in _read_group_column_values(f, probe_col)]
                if len(probe_vals) == len(y_all_tr):
                    tr_g = {probe_vals[i] for i in np.flatnonzero(tr_mask)}
                    te_g = {probe_vals[i] for i in np.flatnonzero(te_mask)}
                    shared_g = tr_g & te_g
                    all_g = tr_g | te_g
                    group_overlap = {
                        "column": probe_col,
                        "shared_groups": len(shared_g),
                        "total_groups": len(all_g),
                        "status": "overlapping" if shared_g else "disjoint",
                    }

        # Check automatic split does not leak shared explicit IDs or groups.
        if id_col or any_id_tr:
            tr_ids = {id_tr[i] for i in np.flatnonzero(tr_mask)}
            te_ids = {id_tr[i] for i in np.flatnonzero(te_mask)}
            shared_ids = tr_ids & te_ids
            if shared_ids:
                raise CustomDataError(
                    f"Direct split leakage detected in automatic split: {len(shared_ids)} shared record IDs. "
                    "Provide a group column or disjoint train/test files."
                )
        if applied_group_col or any_grp_tr:
            tr_grps = {grp_tr[i] for i in np.flatnonzero(tr_mask)}
            te_grps = {grp_tr[i] for i in np.flatnonzero(te_mask)}
            if tr_grps & te_grps:
                raise CustomDataError("Direct group leakage detected in automatic split.")

        x_train = x_all_tr.loc[tr_mask].reset_index(drop=True)
        y_train = y_all_tr[tr_mask]
        x_test = x_all_tr.loc[te_mask].reset_index(drop=True)
        y_test = y_all_tr[te_mask]
        fingerprints = {"source": hashes_tr}

    if len({int(v) for v in y_train}) < 2:
        raise CustomDataError("Training split contains only one class; binary classification requires both Benign (0) and Malicious (1).")
    if len(x_test) == 0:
        raise CustomDataError("Test split is empty.")
    est_bytes = _estimate_dense_bytes(x_train)
    if est_bytes > MAX_DENSE_MATRIX_BYTES:
        raise CustomDataError(
            f"Estimated dense feature matrix ({est_bytes:,} bytes) exceeds the {MAX_DENSE_MATRIX_BYTES:,}-byte CPU RAM limit. "
            "Reduce categorical cardinality or row count."
        )

    coincident = overlap(x_train, x_test)
    return {
        "x_train": x_train,
        "y_train": y_train,
        "x_test": x_test,
        "y_test": y_test,
        "split_mode": split_mode,
        "detected_group_cols": detected_group_cols,
        "applied_group_col": applied_group_col,
        "group_overlap": group_overlap,
        "fingerprints": fingerprints,
        "coincident_feature_patterns": coincident,
        "estimated_dense_bytes": est_bytes,
        "origin": DataOrigin.PRIVATE.value,
    }


def run_custom_study(
    train_path: str | Path,
    test_path: str | Path | None = None,
    *,
    work: Path = WORK,
    use_mcp: bool = True,
    column_map: dict[str, str] | None = None,
    label_col: str | None = None,
    group_col: str | None = None,
    id_col: str | None = None,
    progress: Callable[..., Any] | None = None,
) -> Path:
    """Train on custom labelled data, evaluate with withheld test labels, and save in isolated custom_runs."""
    from threadpoolctl import threadpool_limits

    from .cases import evidence, select, token
    from .cli import peak
    from .evaluation import evaluate
    from .explain import explain
    from .export import html as render_html
    from .export import metrics as write_metrics
    from .features import missing
    from .investigator import investigate
    from .logs import close_logging, setup_logging
    from .mcp_tools import Scope
    from .models import fit
    from .preflight import versions
    from .ranking import ranks
    from .robustness import delta, variants
    from .store import save

    logger = setup_logging(work)
    start = time.monotonic()
    rid = "custom-" + datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
    folder = Path(work) / "artifacts" / "custom_runs" / rid
    folder.mkdir(parents=True, exist_ok=False)
    logger.info("custom_study start run_id=%s", rid)

    def emit(stage: int, msg: str) -> None:
        if progress is not None:
            progress(stage, msg)

    try:
        emit(1, "Validating custom labelled files and split integrity...")
        ds = load_custom_labelled(
            train_path,
            test_path,
            column_map=column_map,
            label_col=label_col,
            group_col=group_col,
            id_col=id_col,
        )
        x_train, y_train = ds["x_train"], ds["y_train"]
        x_test, y_test = ds["x_test"], ds["y_test"]

        emit(2, "Fitting LR/RF/MLP on training split only (test labels withheld)...")
        with threadpool_limits(1):
            models, fit_info = fit(x_train, y_train)
            # Capture slot 44 keeps compatibility with built-in Scope & SQLite schema.
            cid = 44
            info = {
                "run_id": rid,
                "time_utc": now(),
                "workflow": "custom_labelled",
                "default_lang": "en",
                "origin": DataOrigin.PRIVATE.value,
                "split_mode": ds["split_mode"],
                "detected_group_cols": ds["detected_group_cols"],
                "applied_group_col": ds["applied_group_col"],
                "group_overlap": ds["group_overlap"],
                "fingerprints": ds["fingerprints"],
                "packages": versions(),
                "models": fit_info,
                "settings": CFG,
                "dataset_version": "User Custom Private Dataset",
                "train_n": len(y_train),
                "train_p": int(y_train.sum()),
                "test_n": len(y_test),
                "test_p": int(y_test.sum()),
                "train_missing": missing(x_train),
                "overlap": {str(cid): ds["coincident_feature_patterns"]},
                "missing": {},
                "sha256": ds["fingerprints"],
                "estimated_dense_bytes": ds["estimated_dense_bytes"],
            }
            result: dict[str, Any] = {
                "meta": info,
                "rows": [],
                "roc": {},
                "importance": {},
                "evidence": {},
                "truth": {},
                "examples": {},
            }
            for variant, view in variants(x_test).items():
                key = f"{cid}/{variant}"
                info["missing"][key] = missing(view)
                score_map, rank_map = {}, {}
                for name, model in models.items():
                    score_map[name] = model.predict_proba(view)[:, 1]
                    rows, roc_pts, idx = evaluate(score_map[name], y_test, cid)
                    rank_map[name] = ranks(idx)
                    for row in rows:
                        result["rows"].append(dict(capture=cid, variant=variant, model=name, **row))
                    result["roc"][f"{key}/{name}"] = roc_pts
                    if variant == "original":
                        result["importance"][f"{cid}/{name}"] = explain(model, x_test, y_test)
                result["evidence"][key] = list(evidence(cid, view, rank_map, score_map))
                result["examples"][key] = {str(k): select(cid, rank_map, y_test, k) for k in CFG["budgets"]}
            result["truth"].update({token(cid, i): int(v) for i, v in enumerate(y_test)})
            delta(result["rows"])

        emit(3, "Creating private read-only SQLite & built-in MCP investigation...")
        save(folder, result)
        report = asyncio.run(investigate(folder, scope=Scope(cid=44, budget=20, model="RF", variant="original"), use_mcp=use_mcp))

        emit(4, "Exporting PRIVATE local reports only (no public export)...")
        write_metrics(folder / "metrics.csv", result["rows"])
        write(folder / "metadata.json", result["meta"])
        write(folder / "investigation.json", report)
        write(folder / "importance.json", result["importance"])
        write(folder / "roc.json", result["roc"])
        write(folder / "examples.json", result["examples"])
        # Private workspace NEVER generates AegisMCP_Public.html!
        private_html = render_html(result, report, public=False).replace(
            "<title>",
            "<title>[PRIVATE - LOCAL ONLY] ",
            1,
        )
        (folder / "Results_Private.html").write_text(private_html, encoding="utf-8")

        end = {
            "peak_rss_bytes": peak(),
            "wall_seconds": round(time.monotonic() - start, 4),
            "mode": report["mode"],
            "run_id": rid,
            "rows": len(result["rows"]),
            "workflow": "custom_labelled",
            "origin": DataOrigin.PRIVATE.value,
            "coincident_feature_patterns": ds["coincident_feature_patterns"],
        }
        write(folder / "complete.json", end)
        logger.info("custom_study complete run_id=%s rows=%d", rid, len(result["rows"]))
        return folder
    except Exception as exc:
        logger.error("custom_study failed run_id=%s error=%s", rid, type(exc).__name__)
        try:
            write(
                folder / "failed.json",
                {"run_id": rid, "error": type(exc).__name__, "message": sanitize_error_message(exc, max_len=300)},
            )
        except OSError:
            pass
        raise
    finally:
        if Path(work).resolve() != Path(WORK).resolve():
            close_logging()


def parse_unlabelled_actionable(path: str | Path) -> tuple[Any, list[str]]:
    """Parse an unlabelled 8-column CSV with actionable column-diff errors and ID preservation."""
    from .features import frame

    p = Path(path)
    if p.suffix.lower() != ".csv" or not p.is_file():
        raise CustomDataError("Select an existing local .csv file.")
    if p.stat().st_size > 2_500_000:
        raise CustomDataError("Unlabelled CSV exceeds the 2,500,000-byte safety limit.")
    with p.open("r", encoding="utf-8-sig", newline="") as fh:
        reader = csv.reader(fh, strict=True)
        raw_header = next(reader, None)
        if not raw_header:
            raise CustomDataError("CSV file is empty.")
        header = [h.strip() for h in raw_header]
        _check_headers_unique(header, p.name)
        if set(header) >= {"capture", "variant", "model", "budget", "precision", "recall"}:
            raise CustomDataError(
                "metrics.csv is an evaluation summary table and cannot be scored as flow telemetry.\n"
                f"Expected exact 8 feature columns: {', '.join(_XCOLS)}\n"
                f"Received columns: {', '.join(header)}"
            )
        has_id = len(header) == 9 and header[0].lower() in ("id", "uid", "flow_id") and header[1:] == list(_XCOLS)
        if not has_id and header != list(_XCOLS):
            raise CustomDataError(
                "Column mismatch in unlabelled CSV.\n"
                f"Expected: {', '.join(_XCOLS)} (or optional leading 'id' + those 8 columns)\n"
                f"Received: {', '.join(header)}"
            )
        rows: list[list[str]] = []
        ids: list[str] = []
        offset = 1 if has_id else 0
        for line_no, row in enumerate(reader, start=2):
            if not row:
                continue
            if len(row) != len(header) or len(rows) >= 10_000:
                raise CustomDataError(f"Unsupported row shape at line {line_no} or > 10,000 rows.")
            vals = row[offset:]
            for i, val in enumerate(vals):
                v = val.strip()
                if v in ("", "-"):
                    vals[i] = "-"
                    continue
                if i < len(_NUM):
                    vals[i] = _validate_numeric_cell(v, _XCOLS[i], line_no, p.name)
            rows.append(vals)
            ids.append(row[0].strip() if has_id and row[0].strip() else f"U{len(rows):05d}")
    if not rows:
        raise CustomDataError("CSV contains a header but zero data rows.")
    return frame(rows), ids


def resolve_unlabelled_source(
    *,
    source: str = "auto",
    custom_train_path: str | Path | None = None,
    work: Path = WORK,
) -> dict[str, str]:
    """Resolve and describe which offline training source will be used for unlabelled scoring."""
    from .service import cache_ready

    chosen = source
    if chosen == "auto":
        if cache_ready(work):
            chosen = "reference"
        elif custom_train_path:
            chosen = "custom"
        else:
            chosen = "demo"

    if chosen == "reference":
        ready = cache_ready(work)
        return {
            "source": "reference",
            "label": "Verified IoT-23 Reference Cache (offline)" if ready else "Reference cache missing (unavailable offline)",
            "ready": "true" if ready else "false",
        }
    if chosen == "custom":
        ok = bool(custom_train_path and Path(custom_train_path).exists())
        name = Path(custom_train_path).name if custom_train_path else "(not selected)"
        return {
            "source": "custom",
            "label": f"Local Custom Labelled Training ({name})",
            "ready": "true" if ok else "false",
        }
    if chosen == "demo":
        return {
            "source": "demo",
            "label": "Bundled Synthetic Demo (offline)",
            "ready": "true",
        }
    raise CustomDataError(f"Unknown training source: {chosen!r}")


def score_unlabelled_offline(
    unlabelled_csv: str | Path,
    *,
    source: str = "auto",
    custom_train_path: str | Path | None = None,
    column_map: dict[str, str] | None = None,
    label_col: str | None = None,
    group_col: str | None = None,
    id_col: str | None = None,
    work: Path = WORK,
) -> dict[str, Any]:
    """Score an unlabelled CSV 100% offline using reference cache, custom labelled training, or bundled demo.

    Never downloads data, never deserializes untrusted model files, and never reports accuracy.
    """
    from .demo import build_demo_dataset
    from .ingestion import load as load_reference
    from .models import fit, training
    from .ranking import order, ranks

    x, ids = parse_unlabelled_actionable(unlabelled_csv)
    resolved = resolve_unlabelled_source(source=source, custom_train_path=custom_train_path, work=work)
    chosen = resolved["source"]
    source_label = resolved["label"]

    if chosen == "reference":
        if resolved["ready"] != "true":
            raise CustomDataError(
                "IoT-23 reference cache is not present. Choose 'Bundled Demo' or 'Custom Labelled Training' "
                "to score offline without downloading IoT-23."
            )
        x_tr, y_tr = training(load_reference(False, Path(work) / "data" / "cache"))
    elif chosen == "custom":
        if not custom_train_path:
            raise CustomDataError("Select a local labelled CSV/Zeek training file to train the scoring models.")
        ds = load_custom_labelled(
            custom_train_path,
            column_map=column_map,
            label_col=label_col,
            group_col=group_col,
            id_col=id_col,
        )
        x_tr, y_tr = ds["x_train"], ds["y_train"]
    elif chosen == "demo":
        x_tr, y_tr = training(build_demo_dataset())
    else:
        raise CustomDataError(f"Unknown training source: {chosen!r}")

    est_bytes = _estimate_dense_bytes(x_tr)
    if est_bytes > MAX_DENSE_MATRIX_BYTES:
        raise CustomDataError(
            f"Estimated training matrix ({est_bytes:,} bytes) exceeds CPU memory limit ({MAX_DENSE_MATRIX_BYTES:,} bytes)."
        )

    models, _ = fit(x_tr, y_tr)
    rr = {m: ranks(order(p.predict_proba(x)[:, 1], 0)) for m, p in models.items()}

    dest = Path(work) / "artifacts" / "local" / secrets.token_hex(8)
    dest.mkdir(parents=True, exist_ok=False)
    page = dest / "Unlabelled.html"
    top_idx = rr["RF"].argsort()[:50]
    blocks = []
    for i in top_idx:
        rid_str = html.escape(ids[int(i)])
        cells = "".join(f"<td>{html.escape(str(int(rr[m][int(i)])))}</td>" for m in ("LR", "RF", "MLP"))
        blocks.append(f"<tr><td>{rid_str}</td>{cells}</tr>")

    page.write_text(
        f"""<!doctype html><html lang="en" dir="ltr"><meta charset="utf-8">
<meta name="viewport" content="width=device-width"><title>AegisMCP · Unlabelled Triage Queue (Private Local)</title>
<style>body{{font:15px/1.6 'Segoe UI',Arial,sans-serif;color:#0f172a;background:#f8fafc;margin:4% auto;width:min(92%,760px)}}
table{{background:#fff;width:100%;border-collapse:collapse;text-align:center}}th,td{{padding:9px;border-bottom:1px solid #cbd5e1}}th{{background:#0369a1;color:#fff}}
.note{{background:#fffbeb;border:1px solid #d97706;padding:10px 14px;border-radius:8px;margin-bottom:16px}}</style>
<h1>Unlabelled Local Triage Queue</h1>
<div class="note"><strong>Private Local Output — No Ground Truth:</strong> Relative priority ranks only (top {len(top_idx)} of {len(x)} flows by RF rank). Accuracy, precision, recall, and AUC are unavailable without verified labels.<br>Training source: {html.escape(source_label)}</div>
<table><tr><th>ID</th><th>LR Rank</th><th>RF Rank</th><th>MLP Rank</th></tr>{''.join(blocks)}</table></html>""",
        encoding="utf-8",
    )
    return {
        "html_path": str(page),
        "ids": ids,
        "ranks": {m: [int(v) for v in vals] for m, vals in rr.items()},
        "n": len(x),
        "source": chosen,
        "source_label": source_label,
        "origin": DataOrigin.PRIVATE.value,
    }
