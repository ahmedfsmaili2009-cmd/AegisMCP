"""Versioned Public Analyst Checklists for Separate PUBLIC_HELP mode (v1.3.0).

Core guarantees:
- Built strictly from a fixed public catalog of safe check IDs and synthetic examples.
- ONE fixed public exercise covers ALL generic categories together (never derived from private activity).
- Strictly capped at max_tokens = 200.
- Strict JSON-only validator rejects extra keys, prose, URLs, code, duplicates, or unknown IDs.
- Local cache stores ONLY validated public recommendations keyed by (catalog_version, provider_id, model_id).
- Never modifies detection scores, evidence, labels, privacy policy, or exports.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .common import WORK, now
from .privacy import DataOrigin

CHECKLIST_CATALOG_VERSION = "1.3.0-public-v1"
MAX_CHECKLIST_OUTPUT_TOKENS = 200
MAX_IDS_PER_CATEGORY = 4

CATEGORIES: tuple[str, ...] = (
    "periodic_recurrence",
    "unseen_peer",
    "outbound_volume",
    "telemetry_degradation",
)

LOCAL_EXTRA_CHECKLISTS: dict[str, list[str]] = {
    "no_signal": ["chk_confirm_baseline", "chk_check_loss", "chk_verify_clock"],
}

SAFE_CHECK_IDS: dict[str, dict[str, str]] = {
    "chk_verify_process": {
        "en": "Confirm the owning local process or scheduled task on the device.",
    },
    "chk_check_heartbeat": {
        "en": "Check whether regular intervals match a known heartbeat, NTP, or update service.",
    },
    "chk_confirm_dns": {
        "en": "Inspect local DNS resolution history for the destination service context.",
    },
    "chk_peer_ownership": {
        "en": "Verify peer ownership against approved vendor/cloud/CDN documentation.",
    },
    "chk_corroborate_fw": {
        "en": "Cross-check against a second independent firewall or proxy export over overlapping time.",
    },
    "chk_verify_backup": {
        "en": "Check whether elevated outbound volume aligns with an authorized backup or sync window.",
    },
    "chk_check_loss": {
        "en": "Inspect capture_loss.log, NAT changes, filtering rules, and maintenance records.",
    },
    "chk_verify_clock": {
        "en": "Confirm sensor clock synchronization (NTP/timezone) before comparing timelines.",
    },
    "chk_confirm_baseline": {
        "en": "Confirm sufficient prior baseline history and routine observation coverage before dismissing.",
    },
}

OFFLINE_DEFAULT_CHECKLISTS: dict[str, list[str]] = {
    "periodic_recurrence": ["chk_check_heartbeat", "chk_verify_process", "chk_confirm_dns"],
    "unseen_peer": ["chk_peer_ownership", "chk_confirm_dns", "chk_corroborate_fw"],
    "outbound_volume": ["chk_verify_backup", "chk_verify_process", "chk_corroborate_fw"],
    "telemetry_degradation": ["chk_check_loss", "chk_verify_clock", "chk_corroborate_fw"],
}

_URL_RE = re.compile(r"(?i)(https?://|www\.)")
_CODE_RE = re.compile(r"(```|import\s+|def\s+|class\s+|subprocess|os\.system|<script|curl\s+|powershell)", re.IGNORECASE)


def _cache_path(work: Path) -> Path:
    p = Path(work) / "cache" / "public_checklists.json"
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


def build_checklist_exercise_prompt(lang: str = "en") -> dict[str, Any]:
    """Build ONE fixed public exercise covering ALL generic categories (zero private context)."""
    ids_list = sorted(SAFE_CHECK_IDS.keys())
    prompt = (
        f"Public synthetic analyst exercise ({CHECKLIST_CATALOG_VERSION}). "
        f"Allowed check IDs: {', '.join(ids_list)}. "
        f"Categories: {', '.join(CATEGORIES)}. "
        "For each category, return a small ordered JSON list of 1 to 4 unique allowed check IDs for human review. "
        "Output ONLY a single JSON object with those exact 4 keys and arrays of ID strings. "
        "No prose, URLs, code, or extra keys."
    )
    return {
        "catalog_version": CHECKLIST_CATALOG_VERSION,
        "origin": DataOrigin.PUBLIC_SYNTHETIC.value,
        "max_tokens": MAX_CHECKLIST_OUTPUT_TOKENS,
        "prompt": prompt,
        "notice": (
            "One fixed public synthetic exercise covering all generic categories together. "
            "No private alerts, timing, counts, hashes, pseudonyms, or case topics are included. "
            "Remote providers can see connection metadata and this fixed public prompt."
        ),
        "lang": lang,
    }


def validate_checklist_response(raw_text: str) -> dict[str, list[str]]:
    """Strictly validate remote JSON output against fixed categories and SAFE_CHECK_IDS."""
    if not isinstance(raw_text, str):
        raise TypeError("Checklist response must be text")
    stripped = raw_text.strip()
    if not stripped or len(stripped) > 2048:
        raise ValueError("Checklist response empty or exceeds length limit")
    if _URL_RE.search(stripped):
        raise ValueError("Checklist response rejected: URLs are prohibited")
    if _CODE_RE.search(stripped):
        raise ValueError("Checklist response rejected: code or instructions are prohibited")
    if not (stripped.startswith("{") and stripped.endswith("}")):
        raise ValueError("Checklist response rejected: must be a strict JSON object with no extra prose")
    try:
        parsed = json.loads(stripped)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Checklist response invalid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise TypeError("Checklist response must be a JSON object")
    expected_keys = set(CATEGORIES)
    if set(parsed.keys()) != expected_keys:
        raise ValueError(f"Checklist response keys mismatch (expected {sorted(expected_keys)})")

    validated: dict[str, list[str]] = {}
    allowed_ids = set(SAFE_CHECK_IDS.keys())
    for cat in CATEGORIES:
        arr = parsed[cat]
        if not isinstance(arr, list) or not (1 <= len(arr) <= MAX_IDS_PER_CATEGORY):
            raise ValueError(f"Category {cat!r} must contain 1..{MAX_IDS_PER_CATEGORY} check IDs")
        seen: set[str] = set()
        clean: list[str] = []
        for item in arr:
            if not isinstance(item, str) or item not in allowed_ids:
                raise ValueError(f"Unknown or invalid check ID {item!r} in {cat!r}")
            if item in seen:
                raise ValueError(f"Duplicate check ID {item!r} in {cat!r}")
            seen.add(item)
            clean.append(item)
        validated[cat] = clean
    return validated


def format_checklist_items(category: str, check_ids: list[str], lang: str = "en") -> list[str]:
    del category, lang
    out: list[str] = []
    for cid in check_ids:
        entry = SAFE_CHECK_IDS.get(cid)
        if entry:
            out.append(f"[{cid}] {entry['en']}")
    return out


def save_cached_checklists(
    work: Path,
    *,
    provider_id: str,
    model_id: str,
    checklists: dict[str, list[str]],
) -> dict[str, Any]:
    validated = validate_checklist_response(json.dumps(checklists))
    record = {
        "catalog_version": CHECKLIST_CATALOG_VERSION,
        "provider_id": str(provider_id),
        "model_id": str(model_id),
        "updated_utc": now(),
        "checklists": validated,
    }
    _cache_path(work).write_text(json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return record


def load_cached_checklists(work: Path = WORK) -> dict[str, Any] | None:
    path = _cache_path(work)
    if not path.is_file():
        return None
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        if raw.get("catalog_version") != CHECKLIST_CATALOG_VERSION:
            return None
        validated = validate_checklist_response(json.dumps(raw.get("checklists", {})))
        return {
            "catalog_version": CHECKLIST_CATALOG_VERSION,
            "provider_id": str(raw.get("provider_id", "")),
            "model_id": str(raw.get("model_id", "")),
            "updated_utc": str(raw.get("updated_utc", "")),
            "checklists": validated,
        }
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        return None


def reset_cached_checklists(work: Path = WORK) -> None:
    path = _cache_path(work)
    if path.is_file():
        path.unlink()


def active_checklist_for_category(category: str, work: Path = WORK) -> tuple[list[str], str]:
    if category in LOCAL_EXTRA_CHECKLISTS:
        return list(LOCAL_EXTRA_CHECKLISTS[category]), "offline_builtin_no_signal"
    cat = category if category in OFFLINE_DEFAULT_CHECKLISTS else "periodic_recurrence"
    cached = load_cached_checklists(work)
    if cached is not None:
        return list(cached["checklists"].get(cat, OFFLINE_DEFAULT_CHECKLISTS[cat])), (
            f"cached_public:{cached['provider_id']}/{cached['model_id']}"
        )
    return list(OFFLINE_DEFAULT_CHECKLISTS[cat]), "offline_builtin"


def compare_checklist_against_offline(cached_record: dict[str, Any] | None) -> dict[str, Any]:
    """Compare cached public checklist ordering against the built-in offline checklist."""
    if not cached_record:
        return {"has_cache": False, "same_as_offline": True, "categories": {}}
    cats: dict[str, Any] = {}
    all_same = True
    for cat in CATEGORIES:
        off = OFFLINE_DEFAULT_CHECKLISTS[cat]
        rem = list((cached_record.get("checklists") or {}).get(cat, []))
        same = off == rem
        if not same:
            all_same = False
        cats[cat] = {"offline": off, "cached": rem, "same": same}
    return {
        "has_cache": True,
        "provider_id": cached_record.get("provider_id", ""),
        "model_id": cached_record.get("model_id", ""),
        "same_as_offline": all_same,
        "categories": cats,
        "note": "No accuracy gain is claimed without independent evaluation evidence.",
    }
