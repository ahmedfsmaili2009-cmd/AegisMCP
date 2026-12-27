"""Local read-only behavioral visibility and independent sensor reliability module (v1.3.0).

Strictly offline and isolated from the frozen v1.0.0 8-feature model pipeline:
- Never executes log contents or modifies source files.
- Replaces raw network identifiers (id.orig_h / id.resp_h) with per-session random aliases.
- Never writes raw IPs or hostnames into results, timelines, logs, audit, or public exports.
- Separates exploratory Behavior Priority from Evidence Quality.
- Missing telemetry is NEVER converted into a low-risk or clean conclusion.
- A post-import checksum cannot prove pre-import completeness.
"""

from __future__ import annotations

import csv
import hashlib
import math
import os
import secrets
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 25 * 1024 * 1024
MAX_LINE_BYTES = 16_384
MAX_EVENTS = 50_000
MAX_SEEN_FINGERPRINTS = 50_000
MAX_ALIASES = 20_000
COMPLETENESS_NOTE = "A post-import checksum cannot prove pre-import completeness."
NON_INFERENCE_NOTE = (
    "Exploratory behavioral signals are separate from frozen LR/RF/MLP rankings. "
    "They never infer a backdoor, compromise, or clean system alone, require corroboration "
    "before escalation, and never trigger automatic blocking."
)
ALTERNATE_EXPLANATIONS = ("loss", "NAT", "filtering", "maintenance")
VALID_SOURCE_MODES = frozenset({"Static", "Live File", "Replay"})
REQUIRED_ZEEK_TIMING_FIELDS = frozenset({"ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto"})


class SessionAliasMap:
    """Maps raw network identifiers to per-session random aliases (in-memory only)."""

    def __init__(
        self,
        devices: dict[str, str] | None = None,
        peers: dict[str, str] | None = None,
    ) -> None:
        self._devices: dict[str, str] = dict(devices) if devices else {}
        self._peers: dict[str, str] = dict(peers) if peers else {}

    def device(self, raw_id: str) -> str:
        key = str(raw_id or "")
        if not key or key == "MISSING_ORIG":
            return "MISSING_ENDPOINT"
        if key not in self._devices:
            alias = f"DEV-{secrets.token_hex(3).upper()}"
            while alias in self._devices.values():
                alias = f"DEV-{secrets.token_hex(3).upper()}"
            if len(self._devices) < MAX_ALIASES:
                self._devices[key] = alias
            else:
                return alias
        return self._devices[key]

    def peer(self, raw_id: str) -> str:
        key = str(raw_id or "")
        if not key or key == "MISSING_RESP":
            return "MISSING_ENDPOINT"
        if key not in self._peers:
            alias = f"PEER-{secrets.token_hex(3).upper()}"
            while alias in self._peers.values():
                alias = f"PEER-{secrets.token_hex(3).upper()}"
            if len(self._peers) < MAX_ALIASES:
                self._peers[key] = alias
            else:
                return alias
        return self._peers[key]

    def to_dict(self) -> dict[str, dict[str, str]]:
        return {
            "devices": dict(list(self._devices.items())[-MAX_ALIASES:]),
            "peers": dict(list(self._peers.items())[-MAX_ALIASES:]),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> SessionAliasMap:
        if not isinstance(data, dict):
            return cls()
        d = data.get("devices") if isinstance(data.get("devices"), dict) else {}
        p = data.get("peers") if isinstance(data.get("peers"), dict) else {}
        return cls({str(k): str(v) for k, v in d.items()}, {str(k): str(v) for k, v in p.items()})


@dataclass
class LiveFileState:
    """Bounded cursor, schema, dedup, alias & observation state for incremental Live File tailing."""

    offset: int = 0
    inode: int | None = None
    head_hash: str = ""
    partial_tail: bytes = b""
    fields: list[str] = field(default_factory=list)
    sep: str = "\t"
    unset: str = "-"
    rotation_count: int = 0
    interruption_count: int = 0
    seen_fingerprints: set[str] = field(default_factory=set)
    seen_order: list[str] = field(default_factory=list)
    aliases_devices: dict[str, str] = field(default_factory=dict)
    aliases_peers: dict[str, str] = field(default_factory=dict)
    history_events: list[dict[str, Any]] = field(default_factory=list)

    def reset_for_rotation(self) -> None:
        self.offset = 0
        self.partial_tail = b""
        self.fields = []
        self.sep = "\t"
        self.unset = "-"
        self.seen_fingerprints.clear()
        self.seen_order.clear()
        self.aliases_devices.clear()
        self.aliases_peers.clear()
        self.history_events.clear()

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "inode": self.inode,
            "head_hash": self.head_hash,
            "partial_tail_hex": self.partial_tail.hex(),
            "fields": list(self.fields),
            "sep": self.sep,
            "unset": self.unset,
            "rotation_count": self.rotation_count,
            "interruption_count": self.interruption_count,
            "seen_order": self.seen_order[-MAX_SEEN_FINGERPRINTS:],
            "aliases_devices": dict(list(self.aliases_devices.items())[-MAX_ALIASES:]),
            "aliases_peers": dict(list(self.aliases_peers.items())[-MAX_ALIASES:]),
            "history_events": self.history_events[-MAX_EVENTS:],
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> LiveFileState:
        seen_list = [str(x) for x in (raw.get("seen_order") or [])][-MAX_SEEN_FINGERPRINTS:]
        pt_hex = str(raw.get("partial_tail_hex") or "")
        try:
            pt = bytes.fromhex(pt_hex)[:MAX_LINE_BYTES]
        except ValueError:
            pt = b""
        return cls(
            offset=max(0, int(raw.get("offset") or 0)),
            inode=int(raw["inode"]) if raw.get("inode") is not None else None,
            head_hash=str(raw.get("head_hash") or ""),
            partial_tail=pt,
            fields=[str(x) for x in (raw.get("fields") or [])],
            sep=str(raw.get("sep") or "\t"),
            unset=str(raw.get("unset") or "-"),
            rotation_count=max(0, int(raw.get("rotation_count") or 0)),
            interruption_count=max(0, int(raw.get("interruption_count") or 0)),
            seen_fingerprints=set(seen_list),
            seen_order=seen_list,
            aliases_devices={str(k): str(v) for k, v in (raw.get("aliases_devices") or {}).items()},
            aliases_peers={str(k): str(v) for k, v in (raw.get("aliases_peers") or {}).items()},
            history_events=list(raw.get("history_events") or [])[-MAX_EVENTS:],
        )


@dataclass(frozen=True)
class BehaviorEvent:
    ts: float | None
    ts_utc: str
    clock_uncertain: bool
    device_alias: str
    peer_alias: str
    service: str
    resp_port: int | None
    proto: str
    orig_bytes: float | None
    resp_bytes: float | None
    duration: float | None
    orig_pkts: float | None
    resp_pkts: float | None
    conn_state: str
    source_health: str
    endpoint_missing: bool = False


def _parse_ts(raw: str, unset: str) -> tuple[float | None, bool]:
    """Parse Zeek epoch float or ISO-8601 timestamp into UTC epoch seconds.

    Returns (epoch_seconds_or_None, clock_uncertain).
    """
    val = (raw or "").strip()
    if not val or val == unset or val == "-":
        return None, True
    try:
        num = float(val)
        if not math.isfinite(num) or num <= 0:
            return None, True
        return num, False
    except ValueError:
        pass
    try:
        norm = val.replace("Z", "+00:00")
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC).timestamp(), True
        return dt.astimezone(UTC).timestamp(), False
    except ValueError:
        return None, True


def _parse_float(raw: str, unset: str) -> float | None:
    val = (raw or "").strip()
    if not val or val == unset or val == "-":
        return None
    try:
        num = float(val)
        return num if math.isfinite(num) and num >= 0 else None
    except ValueError:
        return None


def _parse_int(raw: str, unset: str) -> int | None:
    num = _parse_float(raw, unset)
    if num is None:
        return None
    return int(num)


def _fmt_utc(ts: float | None) -> str:
    if ts is None:
        return "MISSING_TS"
    try:
        return datetime.fromtimestamp(ts, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OSError, OverflowError, ValueError):
        return "INVALID_TS"


def _decode_separator(raw: str) -> str:
    token = raw.strip()
    if token.startswith("\\x") and len(token) == 4:
        try:
            return bytes.fromhex(token[2:]).decode("latin-1")
        except ValueError:
            return "\t"
    return token or "\t"


def _event_fingerprint(fields_map: dict[str, str]) -> str:
    parts = (
        fields_map.get("ts", ""),
        fields_map.get("uid", ""),
        fields_map.get("id.orig_h", ""),
        fields_map.get("id.orig_p", ""),
        fields_map.get("id.resp_h", ""),
        fields_map.get("id.resp_p", ""),
        fields_map.get("proto", ""),
        fields_map.get("orig_bytes", ""),
        fields_map.get("resp_bytes", ""),
    )
    return hashlib.sha256("|".join(parts).encode("utf-8", errors="ignore")).hexdigest()[:24]


def _service_key(service: str, resp_port: int | None, proto: str) -> str:
    s = (service or "").strip().lower()
    p = (proto or "unknown").strip().lower()
    if s and s != "-":
        return f"{s}/{p}"
    if resp_port is not None:
        return f"{resp_port}/{p}"
    return f"unknown/{p}"


def _read_lines_bounded(
    path: Path,
    *,
    source_mode: str,
    live_state: LiveFileState | None = None,
) -> tuple[list[str], dict[str, Any]]:
    stats: dict[str, Any] = {
        "rotation_detected": False,
        "source_interruption": False,
        "partial_lines": 0,
        "file_bytes_read": 0,
        "truncated_by_limit": False,
    }
    if not path.is_file():
        stats["source_interruption"] = True
        return [], stats
    st = path.stat()
    size = int(st.st_size)
    if size > MAX_FILE_BYTES and source_mode != "Live File":
        stats["truncated_by_limit"] = True

    raw_bytes = b""
    if source_mode == "Live File" and live_state is not None:
        cur_inode = getattr(st, "st_ino", None)
        with path.open("rb") as fh:
            head = fh.read(min(256, size))
            head_hash = hashlib.sha256(head).hexdigest()[:16]
            if (
                (live_state.inode is not None and cur_inode != live_state.inode)
                or size < live_state.offset
                or (live_state.head_hash and live_state.offset > 0 and head_hash != live_state.head_hash)
            ):
                stats["rotation_detected"] = True
                live_state.rotation_count += 1
                live_state.reset_for_rotation()
            live_state.inode = cur_inode
            live_state.head_hash = head_hash
            if size - live_state.offset > MAX_FILE_BYTES:
                live_state.offset = max(0, size - MAX_FILE_BYTES)
                stats["truncated_by_limit"] = True
            fh.seek(live_state.offset)
            chunk = fh.read(MAX_FILE_BYTES)
            live_state.offset += len(chunk)
        combined = live_state.partial_tail + chunk
        stats["file_bytes_read"] = len(chunk)
        if combined and not combined.endswith((b"\n", b"\r")):
            last_nl = combined.rfind(b"\n")
            if last_nl >= 0:
                live_state.partial_tail = combined[last_nl + 1 :][:MAX_LINE_BYTES]
                raw_bytes = combined[: last_nl + 1]
            else:
                live_state.partial_tail = combined[:MAX_LINE_BYTES]
                raw_bytes = b""
            stats["partial_lines"] += 1
        else:
            live_state.partial_tail = b""
            raw_bytes = combined
    else:
        with path.open("rb") as fh:
            raw_bytes = fh.read(MAX_FILE_BYTES)
        stats["file_bytes_read"] = len(raw_bytes)
        if raw_bytes and not raw_bytes.endswith((b"\n", b"\r")):
            # Treat final unterminated fragment as partial line safely (still inspected if complete columns).
            stats["partial_lines"] += 1

    text = raw_bytes.decode("utf-8", errors="replace")
    return text.splitlines(), stats


def parse_zeek_lines(
    lines: list[str],
    aliases: SessionAliasMap,
    *,
    seen_fingerprints: set[str] | None = None,
    seen_order: list[str] | None = None,
    initial_fields: list[str] | None = None,
    initial_sep: str = "\t",
    initial_unset: str = "-",
    max_events: int = MAX_EVENTS,
) -> tuple[list[BehaviorEvent], dict[str, Any]]:
    """Parse Zeek conn.log TSV lines into aliased BehaviorEvent objects."""
    sep = initial_sep or "\t"
    unset = initial_unset or "-"
    fields: list[str] = list(initial_fields) if initial_fields else []
    seen = seen_fingerprints if seen_fingerprints is not None else set()
    events: list[BehaviorEvent] = []
    missing_fields: dict[str, int] = defaultdict(int)
    duplicate_records = 0
    out_of_order_records = 0
    malformed_lines = 0
    clock_uncertainty_count = 0
    truncated_events = False
    last_ts: float | None = None

    for line in lines:
        if not line or line.startswith("\x00"):
            continue
        if len(line.encode("utf-8", errors="ignore")) > MAX_LINE_BYTES:
            malformed_lines += 1
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                sep = _decode_separator(line[len("#separator") :])
            elif line.startswith("#unset_field"):
                unset = line[len("#unset_field") :].strip() or "-"
            elif line.startswith("#fields"):
                raw_fields = line[len("#fields") :].lstrip()
                fields = [f.strip() for f in raw_fields.split(sep) if f.strip()]
            continue
        if not fields:
            malformed_lines += 1
            continue
        parts = line.split(sep)
        if len(parts) != len(fields):
            malformed_lines += 1
            continue
        if len(events) >= max_events:
            truncated_events = True
            break
        row = dict(zip(fields, parts, strict=False))
        fp = _event_fingerprint(row)
        if fp in seen:
            duplicate_records += 1
            continue
        if len(seen) < MAX_SEEN_FINGERPRINTS:
            seen.add(fp)
            if seen_order is not None:
                seen_order.append(fp)

        ts, ts_uncertain = _parse_ts(row.get("ts", ""), unset)
        if ts_uncertain:
            clock_uncertainty_count += 1
        if ts is not None:
            if last_ts is not None and ts < last_ts:
                out_of_order_records += 1
            else:
                last_ts = ts

        orig_h = row.get("id.orig_h", "").strip()
        resp_h = row.get("id.resp_h", "").strip()
        endpoint_missing = False
        if not orig_h or orig_h == unset:
            missing_fields["id.orig_h"] += 1
            orig_h = "MISSING_ORIG"
            endpoint_missing = True
        if not resp_h or resp_h == unset:
            missing_fields["id.resp_h"] += 1
            resp_h = "MISSING_RESP"
            endpoint_missing = True

        proto = row.get("proto", "").strip()
        if not proto or proto == unset:
            missing_fields["proto"] += 1
            proto = "unknown"
        service = row.get("service", "").strip()
        if not service or service == unset:
            missing_fields["service"] += 1
            service = ""
        resp_port = _parse_int(row.get("id.resp_p", ""), unset)
        if resp_port is None:
            missing_fields["id.resp_p"] += 1
        orig_bytes = _parse_float(row.get("orig_bytes", ""), unset)
        if orig_bytes is None:
            missing_fields["orig_bytes"] += 1
        resp_bytes = _parse_float(row.get("resp_bytes", ""), unset)
        if resp_bytes is None:
            missing_fields["resp_bytes"] += 1
        duration = _parse_float(row.get("duration", ""), unset)
        orig_pkts = _parse_float(row.get("orig_pkts", ""), unset)
        resp_pkts = _parse_float(row.get("resp_pkts", ""), unset)
        conn_state = row.get("conn_state", "").strip()
        if conn_state == unset:
            conn_state = ""

        health = (
            "degraded"
            if (ts_uncertain or endpoint_missing)
            else ("partial" if (orig_bytes is None or resp_bytes is None) else "ok")
        )
        events.append(
            BehaviorEvent(
                ts=ts,
                ts_utc=_fmt_utc(ts),
                clock_uncertain=ts_uncertain,
                device_alias=aliases.device(orig_h),
                peer_alias=aliases.peer(resp_h),
                service=_service_key(service, resp_port, proto),
                resp_port=resp_port,
                proto=proto.lower(),
                orig_bytes=orig_bytes,
                resp_bytes=resp_bytes,
                duration=duration,
                orig_pkts=orig_pkts,
                resp_pkts=resp_pkts,
                conn_state=conn_state,
                source_health=health,
                endpoint_missing=endpoint_missing,
            )
        )

    has_timing_cols = bool(fields) and REQUIRED_ZEEK_TIMING_FIELDS.issubset(set(fields))
    return events, {
        "fields": fields,
        "sep": sep,
        "unset": unset,
        "has_timing_cols": has_timing_cols,
        "missing_fields": dict(missing_fields),
        "duplicate_records": duplicate_records,
        "out_of_order_records": out_of_order_records,
        "malformed_lines": malformed_lines,
        "clock_uncertainty_count": clock_uncertainty_count,
        "truncated_events": truncated_events,
    }


def parse_capture_loss_log(path: Path) -> dict[str, Any]:
    """Read-only parser for Zeek capture_loss.log TSV."""
    if not path.is_file():
        return {"available": False, "reason": "file_missing"}
    if path.stat().st_size > MAX_FILE_BYTES:
        return {"available": False, "reason": "file_too_large"}
    sep = "\t"
    unset = "-"
    fields: list[str] = []
    pct_values: list[float] = []
    total_gaps = 0
    total_acks = 0
    ts_values: list[float] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#separator"):
                sep = _decode_separator(line[len("#separator") :])
            elif line.startswith("#unset_field"):
                unset = line[len("#unset_field") :].strip() or "-"
            elif line.startswith("#fields"):
                fields = [f.strip() for f in line[len("#fields") :].lstrip().split(sep) if f.strip()]
            continue
        if not fields:
            continue
        parts = line.split(sep)
        if len(parts) != len(fields):
            continue
        row = dict(zip(fields, parts, strict=False))
        ts, unc = _parse_ts(row.get("ts", ""), unset)
        if ts is not None and not unc:
            ts_values.append(ts)
        pct = _parse_float(row.get("percent_lost", ""), unset)
        if pct is not None:
            pct_values.append(pct)
        gaps = _parse_int(row.get("gaps", ""), unset)
        acks = _parse_int(row.get("acks", ""), unset)
        if gaps is not None:
            total_gaps += gaps
        if acks is not None:
            total_acks += acks
    return {
        "available": True,
        "kind": "zeek_capture_loss",
        "records": len(pct_values),
        "max_percent_lost": max(pct_values) if pct_values else None,
        "mean_percent_lost": (sum(pct_values) / len(pct_values)) if pct_values else None,
        "total_gaps": total_gaps,
        "total_acks": total_acks,
        "window_start": min(ts_values) if ts_values else None,
        "window_end": max(ts_values) if ts_values else None,
        "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
    }


def parse_firewall_export(path: Path) -> dict[str, Any]:
    """Read-only parser for an authorized secondary firewall CSV/TSV export."""
    if not path.is_file():
        return {"available": False, "reason": "file_missing"}
    if path.stat().st_size > MAX_FILE_BYTES:
        return {"available": False, "reason": "file_too_large"}
    text = path.read_text(encoding="utf-8", errors="replace")
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    delim = "\t" if "\t" in first else ","
    reader = csv.DictReader((ln for ln in text.splitlines() if ln.strip()), delimiter=delim)
    rows = 0
    ts_values: list[float] = []
    vantages: set[str] = set()
    clock_uncertain = 0
    for row in reader:
        if rows >= MAX_EVENTS:
            break
        rows += 1
        ts, unc = _parse_ts(str(row.get("ts") or row.get("timestamp") or ""), "-")
        if unc:
            clock_uncertain += 1
        if ts is not None:
            ts_values.append(ts)
        v = str(row.get("vantage") or row.get("sensor") or "").strip()
        if v:
            vantages.add(v.lower())
    return {
        "available": True,
        "kind": "firewall_export",
        "records": rows,
        "window_start": min(ts_values) if ts_values else None,
        "window_end": max(ts_values) if ts_values else None,
        "clock_uncertain": clock_uncertain,
        "vantages": sorted(vantages),
        "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
    }


def evaluate_corroboration(
    conn_start: float | None,
    conn_end: float | None,
    conn_vantage: str,
    secondary: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compare secondary telemetry ONLY over overlapping coverage, compatible clocks, and vantage."""
    if not secondary or not secondary.get("available"):
        return {
            "status": "unavailable",
            "reason": "no_secondary_source",
            "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
        }
    if secondary.get("kind") == "zeek_capture_loss":
        s_start = secondary.get("window_start")
        s_end = secondary.get("window_end")
        if (
            conn_start is not None
            and conn_end is not None
            and s_start is not None
            and s_end is not None
            and (s_end < conn_start or s_start > conn_end)
        ):
            return {
                "status": "unavailable",
                "reason": "mismatched_clock_or_no_overlap",
                "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
            }
        max_loss = secondary.get("max_percent_lost")
        degraded = max_loss is not None and max_loss > 1.0
        return {
            "status": "degraded_capture_loss" if degraded else "coverage_checked",
            "reason": f"max_percent_lost={max_loss:.2f}%" if max_loss is not None else "no_loss_pct",
            "max_percent_lost": max_loss,
            "total_gaps": secondary.get("total_gaps", 0),
            "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
        }

    # Secondary firewall export: require overlapping window, compatible clock, and vantage match.
    s_start = secondary.get("window_start")
    s_end = secondary.get("window_end")
    if conn_start is None or conn_end is None or s_start is None or s_end is None:
        return {
            "status": "unavailable",
            "reason": "missing_timestamps_for_overlap",
            "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
        }
    overlap_start = max(conn_start, s_start)
    overlap_end = min(conn_end, s_end)
    if overlap_end < overlap_start:
        return {
            "status": "unavailable",
            "reason": "no_time_overlap_or_clock_mismatch",
            "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
        }
    vantages = set(secondary.get("vantages") or [])
    if vantages and conn_vantage and conn_vantage.lower() not in vantages:
        return {
            "status": "unavailable",
            "reason": "incompatible_vantage_point",
            "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
        }
    return {
        "status": "overlapping_coverage",
        "reason": f"overlap={overlap_end - overlap_start:.0f}s records={secondary.get('records', 0)}",
        "overlap_seconds": overlap_end - overlap_start,
        "secondary_records": secondary.get("records", 0),
        "alternate_explanations": list(ALTERNATE_EXPLANATIONS),
    }


def _regularity_metrics(timestamps: list[float]) -> dict[str, Any]:
    ordered = sorted(timestamps)
    if len(ordered) < 3:
        return {
            "gap_count": max(0, len(ordered) - 1),
            "min_gap_s": None,
            "max_gap_s": None,
            "gap_range_s": None,
            "mean_gap_s": None,
            "std_gap_s": None,
            "cv": None,
            "cv_definition": "population_std / mean",
            "regularity": None,
        }
    gaps = [ordered[i + 1] - ordered[i] for i in range(len(ordered) - 1) if ordered[i + 1] >= ordered[i]]
    if len(gaps) < 2:
        return {
            "gap_count": len(gaps),
            "min_gap_s": None,
            "max_gap_s": None,
            "gap_range_s": None,
            "mean_gap_s": None,
            "std_gap_s": None,
            "cv": None,
            "cv_definition": "population_std / mean",
            "regularity": None,
        }
    mean_g = sum(gaps) / len(gaps)
    min_g = min(gaps)
    max_g = max(gaps)
    range_g = max_g - min_g
    if mean_g <= 0:
        return {
            "gap_count": len(gaps),
            "min_gap_s": round(min_g, 3),
            "max_gap_s": round(max_g, 3),
            "gap_range_s": round(range_g, 3),
            "mean_gap_s": 0.0,
            "std_gap_s": 0.0,
            "cv": 0.0,
            "cv_definition": "population_std / mean",
            "regularity": 1.0,
        }
    var = sum((g - mean_g) ** 2 for g in gaps) / len(gaps)
    std_g = math.sqrt(var)
    cv = std_g / mean_g
    regularity = 1.0 / (1.0 + cv)
    return {
        "gap_count": len(gaps),
        "min_gap_s": round(min_g, 3),
        "max_gap_s": round(max_g, 3),
        "gap_range_s": round(range_g, 3),
        "mean_gap_s": round(mean_g, 3),
        "std_gap_s": round(std_g, 4),
        "cv": round(cv, 4),
        "cv_definition": "population_std / mean",
        "regularity": round(regularity, 4),
    }


def analyze_behavior_events(
    events: list[BehaviorEvent],
    *,
    source_mode: str,
    parse_stats: dict[str, Any],
    read_stats: dict[str, Any] | None = None,
    secondary_source: dict[str, Any] | None = None,
    conn_vantage: str = "lan_sensor",
    baseline_fraction: float = 0.5,
) -> dict[str, Any]:
    """Group aliased events and compare strictly against prior trusted windows only."""
    t0 = time.perf_counter()
    mode = source_mode if source_mode in VALID_SOURCE_MODES else "Static"
    rstats = read_stats or {}
    has_timing = bool(parse_stats.get("has_timing_cols", False))

    if not has_timing:
        return {
            "source_mode": mode,
            "timing_check": "unavailable",
            "unseen_peer_check": "unavailable",
            "behavior_priority": "unavailable",
            "evidence_quality": "insufficient",
            "score_type": "exploratory_separate_from_frozen_models",
            "requires_corroboration": True,
            "auto_block": False,
            "completeness_note": COMPLETENESS_NOTE,
            "disclaimer": NON_INFERENCE_NOTE,
            "event_count": len(events),
            "events_per_sec": 0.0,
            "findings": [],
            "timeline": [],
            "sensor_health": {
                "missing_fields": parse_stats.get("missing_fields", {}),
                "duplicate_records": parse_stats.get("duplicate_records", 0),
                "out_of_order_records": parse_stats.get("out_of_order_records", 0),
                "malformed_lines": parse_stats.get("malformed_lines", 0),
                "partial_lines": rstats.get("partial_lines", 0),
                "rotation_detected": bool(rstats.get("rotation_detected", False)),
                "source_interruption": bool(rstats.get("source_interruption", False)),
                "clock_uncertainty_count": parse_stats.get("clock_uncertainty_count", 0),
                "truncated_events": bool(parse_stats.get("truncated_events", False)),
            },
            "corroboration": evaluate_corroboration(None, None, conn_vantage, secondary_source),
        }

    timed = [e for e in events if e.ts is not None]
    timed.sort(key=lambda e: e.ts or 0.0)
    conn_start = timed[0].ts if timed else None
    conn_end = timed[-1].ts if timed else None
    split_ts: float | None = None
    if conn_start is not None and conn_end is not None and conn_end > conn_start:
        split_ts = conn_start + (conn_end - conn_start) * max(0.2, min(0.8, baseline_fraction))

    # Build prior trusted baseline strictly from events with ts <= split_ts.
    prior_peers_by_dev: dict[str, set[str]] = defaultdict(set)
    prior_bytes_by_group: dict[tuple[str, str, str], list[float]] = defaultdict(list)
    for ev in timed:
        assert ev.ts is not None
        if split_ts is not None and ev.ts <= split_ts:
            prior_peers_by_dev[ev.device_alias].add(ev.peer_alias)
            if ev.orig_bytes is not None:
                prior_bytes_by_group[(ev.device_alias, ev.peer_alias, ev.service)].append(ev.orig_bytes)

    groups: dict[tuple[str, str, str], list[BehaviorEvent]] = defaultdict(list)
    for ev in events:
        groups[(ev.device_alias, ev.peer_alias, ev.service)].append(ev)

    findings: list[dict[str, Any]] = []
    timeline: list[dict[str, Any]] = []
    corroboration = evaluate_corroboration(conn_start, conn_end, conn_vantage, secondary_source)

    max_priority_rank = 0
    rank_names = {0: "informational", 1: "review_low", 2: "review_medium"}

    for (dev, peer, svc), items in sorted(groups.items()):
        ts_list = [e.ts for e in items if e.ts is not None]
        reg = _regularity_metrics(ts_list)
        is_missing_ep = any(e.endpoint_missing for e in items) or dev == "MISSING_ENDPOINT" or peer == "MISSING_ENDPOINT"
        post_ob = [
            e.orig_bytes
            for e in items
            if e.orig_bytes is not None and e.ts is not None and split_ts is not None and e.ts > split_ts
        ]
        post_mean_ob = (sum(post_ob) / len(post_ob)) if post_ob else None

        # Compare strictly against prior trusted window only.
        unseen_peer = False
        if not is_missing_ep and split_ts is not None and any((e.ts or 0.0) > split_ts for e in items):
            unseen_peer = peer not in prior_peers_by_dev.get(dev, set())

        prior_ob = prior_bytes_by_group.get((dev, peer, svc), [])
        volume_elevated = False
        baseline_desc = "unavailable"
        if prior_ob and post_mean_ob is not None:
            p_mean = sum(prior_ob) / len(prior_ob)
            baseline_desc = f"prior_n={len(prior_ob)} mean_orig_bytes={p_mean:.1f}"
            if p_mean > 0 and post_mean_ob >= p_mean * 3.0 and (post_mean_ob - p_mean) >= 1000.0:
                volume_elevated = True
        elif split_ts is not None and prior_peers_by_dev.get(dev):
            baseline_desc = f"prior_peers_for_device={len(prior_peers_by_dev.get(dev, set()))}"

        category = "no_signal"
        reasons: list[str] = []
        benign_controls = [
            "Scheduled system/application heartbeat or telemetry check-in",
            "Regular NTP, DNS, update polling, or automated backup job",
        ]
        next_step = "No signal exceeded thresholds; confirm baseline coverage and routine logs before closing."
        p_rank = 0

        if is_missing_ep:
            reasons.append("Missing endpoint identifier (excluded from periodic/peer grouping)")
            category = "telemetry_degradation"
            next_step = "Inspect source telemetry exporter for missing id.orig_h / id.resp_h fields."
        else:
            if reg["regularity"] is not None and reg["regularity"] >= 0.85 and len(ts_list) >= 4:
                reasons.append(
                    f"High timing regularity ({reg['regularity']:.3f}, CV={reg['cv']:.4f} [pop std/mean], "
                    f"gap range={reg['min_gap_s']:.0f}-{reg['max_gap_s']:.0f}s, mean={reg['mean_gap_s']:.1f}s)"
                )
                p_rank = max(p_rank, 1)
                category = "periodic_recurrence"
                next_step = "Verify peer ownership and scheduled process on the local device for this periodic interval."
            if unseen_peer:
                reasons.append("Peer not observed in prior trusted window for this device")
                benign_controls.append("New CDN endpoint, software update mirror, or newly used cloud service")
                next_step = "Confirm whether this device legitimately initiated access to the new peer in local DNS/process logs."
                p_rank = max(p_rank, 1)
                category = "unseen_peer"
            if volume_elevated:
                reasons.append(
                    f"Post-cutoff outbound volume elevated vs. prior window ({post_mean_ob:.1f} vs. baseline {baseline_desc})"
                )
                benign_controls.append("Legitimate backup upload, file sync, or software crash/telemetry dump")
                next_step = "Check outbound transfer authorization and process attribution before escalation."
                p_rank = max(p_rank, 2)
                category = "outbound_volume"
            if not reasons:
                reasons.append("Observed group without elevated timing regularity, unseen-peer, or volume signal")

        max_priority_rank = max(max_priority_rank, p_rank)
        win_str = (
            f"{_fmt_utc(min(ts_list))} -> {_fmt_utc(max(ts_list))}"
            if ts_list
            else "MISSING_TIMESTAMPS"
        )
        finding = {
            "category": category,
            "device_alias": dev,
            "peer_alias": peer,
            "service": svc,
            "sample_size": len(items),
            "observation_window": win_str,
            "baseline_summary": baseline_desc,
            "baseline_rule": "prior_window_only (ts <= split_ts, no future events)",
            "regularity": reg["regularity"],
            "gap_cv": reg["cv"],
            "cv_definition": reg["cv_definition"],
            "min_gap_s": reg["min_gap_s"],
            "max_gap_s": reg["max_gap_s"],
            "gap_range_s": reg["gap_range_s"],
            "std_gap_s": reg["std_gap_s"],
            "mean_gap_s": reg["mean_gap_s"],
            "unseen_peer_vs_prior": unseen_peer,
            "volume_elevated_vs_prior": volume_elevated,
            "supporting_events": [
                {"ts_utc": e.ts_utc, "orig_bytes": e.orig_bytes, "resp_bytes": e.resp_bytes, "health": e.source_health}
                for e in items[:12]
            ],
            "signal_summary": "; ".join(reasons),
            "plausible_benign_reasons": benign_controls,
            "next_verification_step": next_step,
            "priority": rank_names[p_rank],
            "requires_corroboration": True,
            "auto_block": False,
            "score_type": "exploratory_separate_from_frozen_models",
        }
        findings.append(finding)
        timeline.append(
            {
                "ts_utc": _fmt_utc(min(ts_list)) if ts_list else "MISSING_TS",
                "source_health": "degraded" if any(e.clock_uncertain for e in items) else "ok",
                "device_alias": dev,
                "peer_alias": peer,
                "service": svc,
                "reason": finding["signal_summary"],
                "next_check": next_step,
                "category": category,
            }
        )

    # Assess Evidence Quality independently from Behavior Priority.
    missing_ts = int(parse_stats.get("clock_uncertainty_count", 0))
    malformed = int(parse_stats.get("malformed_lines", 0))
    miss_fields_map = parse_stats.get("missing_fields") or {}
    any_missing_fields = any(int(v) > 0 for v in miss_fields_map.values())
    loss_degraded = corroboration.get("status") == "degraded_capture_loss"
    rotated = bool(rstats.get("rotation_detected", False))
    interrupted = bool(rstats.get("source_interruption", False))
    truncated = bool(parse_stats.get("truncated_events", False)) or bool(rstats.get("truncated_by_limit", False))
    if not events or missing_ts == len(events):
        eq = "insufficient"
    elif (
        missing_ts > 0
        or malformed > 0
        or any_missing_fields
        or loss_degraded
        or rotated
        or interrupted
        or truncated
        or rstats.get("partial_lines", 0) > 0
    ):
        eq = "degraded"
    else:
        eq = "good"

    elapsed = max(1e-6, time.perf_counter() - t0)
    analysis_eps = round(len(events) / elapsed, 1)
    return {
        "source_mode": mode,
        "timing_check": "available" if len(timed) >= 3 else "insufficient_timestamps",
        "unseen_peer_check": "available" if split_ts is not None else "insufficient_window",
        "behavior_priority": rank_names[max_priority_rank] if eq != "insufficient" else "unavailable",
        "evidence_quality": eq,
        "score_type": "exploratory_separate_from_frozen_models",
        "requires_corroboration": True,
        "auto_block": False,
        "completeness_note": COMPLETENESS_NOTE,
        "disclaimer": NON_INFERENCE_NOTE,
        "event_count": len(events),
        "elapsed_seconds": round(elapsed, 4),
        "analysis_only_seconds": round(elapsed, 4),
        "analysis_only_events_per_sec": analysis_eps,
        "events_per_sec": analysis_eps,
        "findings": findings,
        "timeline": timeline,
        "sensor_health": {
            "missing_fields": parse_stats.get("missing_fields", {}),
            "duplicate_records": parse_stats.get("duplicate_records", 0),
            "out_of_order_records": parse_stats.get("out_of_order_records", 0),
            "malformed_lines": malformed,
            "partial_lines": rstats.get("partial_lines", 0),
            "rotation_detected": rotated,
            "source_interruption": interrupted,
            "clock_uncertainty_count": missing_ts,
            "truncated_events": bool(parse_stats.get("truncated_events", False)),
            "truncated_by_limit": bool(rstats.get("truncated_by_limit", False)),
        },
        "corroboration": corroboration,
    }


def analyze_behavior_sources(
    conn_log_path: str | Path | None = None,
    *,
    source_mode: str = "Static",
    secondary_path: str | Path | None = None,
    secondary_kind: str = "auto",
    conn_vantage: str = "lan_sensor",
    live_state: LiveFileState | None = None,
) -> dict[str, Any]:
    """Run read-only offline behavior & reliability analysis (safe for worker processes)."""
    t_total_0 = time.perf_counter()
    if source_mode == "Live File" and live_state is not None:
        aliases = SessionAliasMap(live_state.aliases_devices, live_state.aliases_peers)
    else:
        aliases = SessionAliasMap()
    if source_mode == "Replay":
        reg_text, _ = build_paired_timing_fixtures()
        lines = reg_text.splitlines()
        rstats: dict[str, Any] = {"rotation_detected": False, "source_interruption": False, "partial_lines": 0}
        events, pstats = parse_zeek_lines(lines, aliases)
    else:
        if not conn_log_path:
            raise ValueError("Select a Zeek conn.log file (or switch source mode to Replay).")
        p = Path(conn_log_path)
        lines, rstats = _read_lines_bounded(p, source_mode=source_mode, live_state=live_state)
        if source_mode == "Live File" and live_state is not None:
            if rstats.get("rotation_detected"):
                aliases = SessionAliasMap()
            events, pstats = parse_zeek_lines(
                lines,
                aliases,
                seen_fingerprints=live_state.seen_fingerprints,
                seen_order=live_state.seen_order,
                initial_fields=live_state.fields,
                initial_sep=live_state.sep,
                initial_unset=live_state.unset,
            )
            if pstats.get("fields"):
                live_state.fields = list(pstats["fields"])
                live_state.sep = str(pstats.get("sep") or "\t")
                live_state.unset = str(pstats.get("unset") or "-")
            alias_d = aliases.to_dict()
            live_state.aliases_devices = alias_d["devices"]
            live_state.aliases_peers = alias_d["peers"]
        else:
            events, pstats = parse_zeek_lines(lines, aliases)

    new_event_count = len(events)
    if source_mode == "Live File" and live_state is not None:
        # Preserve prior in-session aliased history without replaying raw counts.
        if events:
            for e in events:
                live_state.history_events.append(
                    {
                        "ts": e.ts,
                        "ts_utc": e.ts_utc,
                        "clock_uncertain": e.clock_uncertain,
                        "device_alias": e.device_alias,
                        "peer_alias": e.peer_alias,
                        "service": e.service,
                        "resp_port": e.resp_port,
                        "proto": e.proto,
                        "orig_bytes": e.orig_bytes,
                        "resp_bytes": e.resp_bytes,
                        "duration": e.duration,
                        "orig_pkts": e.orig_pkts,
                        "resp_pkts": e.resp_pkts,
                        "conn_state": e.conn_state,
                        "source_health": e.source_health,
                        "endpoint_missing": e.endpoint_missing,
                    }
                )
            live_state.history_events = live_state.history_events[-MAX_EVENTS:]
        all_events = [BehaviorEvent(**d) for d in live_state.history_events]
        if live_state.fields:
            pstats["has_timing_cols"] = REQUIRED_ZEEK_TIMING_FIELDS.issubset(set(live_state.fields))
    else:
        all_events = events

    secondary_info: dict[str, Any] | None = None
    if secondary_path:
        sp = Path(secondary_path)
        kind = secondary_kind
        if kind == "auto":
            kind = "capture_loss" if "capture_loss" in sp.name.lower() else "firewall"
        secondary_info = parse_capture_loss_log(sp) if kind == "capture_loss" else parse_firewall_export(sp)

    res = analyze_behavior_events(
        all_events,
        source_mode=source_mode,
        parse_stats=pstats,
        read_stats=rstats,
        secondary_source=secondary_info,
        conn_vantage=conn_vantage,
    )
    total_elapsed = max(1e-6, time.perf_counter() - t_total_0)
    res["new_event_count"] = new_event_count
    res["parse_plus_analysis_seconds"] = round(total_elapsed, 4)
    res["parse_plus_analysis_events_per_sec"] = round(new_event_count / total_elapsed, 1)
    return res


def sample_zeek_conn_log() -> str:
    """Return a valid synthetic Zeek conn.log TSV sample for the How to Get Logs guide."""
    header = [
        "#separator \\x09",
        "#unset_field\t-",
        "#empty_field\t(empty)",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts",
    ]
    rows = []
    base = 1766750000.0
    for i in range(6):
        ts = base + i * 60.0
        rows.append(
            f"{ts:.3f}\tCSYN{i:04d}\t192.0.2.10\t{49152 + i}\t198.51.100.20\t443\ttcp\tssl\t0.240\t330\t512\tSF\t6\t5"
        )
    return "\n".join(header + rows) + "\n"


def build_paired_timing_fixtures() -> tuple[str, str]:
    """Build two 12-event Zeek conn.log TSVs over 660 s with identical 8 features and peer.

    Fixture 1: 11 equal gaps of 60 s.
    Fixture 2: 11 irregular gaps [15,88,45,103,17,94,79,32,97,50,40] (sum = 660 s).
    Synthetic timing test only — NOT real intrusion detection.
    """
    header = [
        "#separator \\x09",
        "#unset_field\t-",
        "#empty_field\t(empty)",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts",
    ]
    base = 1766750000.0
    reg_gaps = [60] * 11
    irr_gaps = [15, 88, 45, 103, 17, 94, 79, 32, 97, 50, 40]

    def _render(gaps: list[int], prefix: str) -> str:
        t = base
        lines = list(header)
        for i in range(12):
            lines.append(
                f"{t:.3f}\t{prefix}{i:03d}\t192.0.2.10\t50000\t198.51.100.20\t443\ttcp\tssl\t0.250\t320\t512\tSF\t6\t4"
            )
            if i < len(gaps):
                t += float(gaps[i])
        return "\n".join(lines) + "\n"

    return _render(reg_gaps, "CREG"), _render(irr_gaps, "CIRR")


def build_v131_timing_fixture() -> tuple[str, str]:
    """Build two 12-event Zeek conn.log TSVs over 660 s with identical 8 features & peer.

    Fixture 1: 11 equal gaps of 60 s (mean=60.0 s, population CV=0.0).
    Fixture 2: [9,114,9,28,85,15,139,16,130,40,75] (sum=660 s, mean=60.0 s, population CV~=0.8024).
    Synthetic timing regression fixture only — NOT real intrusion detection.
    """
    header = [
        "#separator \\x09",
        "#unset_field\t-",
        "#empty_field\t(empty)",
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts",
    ]
    base = 1766750000.0
    reg_gaps = [60] * 11
    irr_gaps = [9, 114, 9, 28, 85, 15, 139, 16, 130, 40, 75]

    def _render(gaps: list[int], prefix: str) -> str:
        t = base
        lines = list(header)
        for i in range(12):
            lines.append(
                f"{t:.3f}\t{prefix}{i:03d}\t192.0.2.10\t50000\t198.51.100.20\t443\ttcp\tssl\t0.250\t320\t512\tSF\t6\t4"
            )
            if i < len(gaps):
                t += float(gaps[i])
        return "\n".join(lines) + "\n"

    return _render(reg_gaps, "VREG"), _render(irr_gaps, "VIRR")


def how_to_get_logs_guide(lang: str = "en") -> str:
    """Concise English read-only guide explaining how to export authorized Zeek conn.log files."""
    del lang
    return (
        "How to Get Authorized Zeek conn.log Files (Read-Only Local Import):\n"
        "1. From an authorized PCAP using Zeek:\n"
        "   zeek -r authorized_capture.pcap\n"
        "2. Select the generated conn.log TSV (must include the #fields header).\n"
        "3. Optionally attach capture_loss.log or an independent firewall CSV/TSV export for coverage checks.\n"
        "4. Logs stay local on this machine; AegisMCP replaces raw IPs with per-session random aliases in memory.\n"
        "5. Note: A post-import checksum cannot prove pre-import completeness."
    )


def ensure_no_raw_ip(payload: str, raw_ips: list[str]) -> bool:
    """Utility used by tests and self-checks to verify raw identifiers never leaked."""
    return all(ip not in payload for ip in raw_ips if ip)


def is_valid_pid_safe() -> int:
    return os.getpid()
