"""Validated persistent settings stored in WORK/settings.json (English LTR only)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from aegis.common import WORK

VALID_LANGS = ("en",)
VALID_THEMES = ("light", "dark", "system")
VALID_PROVIDERS = ("ollama", "lmstudio", "openai_compatible", "openai", "gemini", "anthropic")


@dataclass
class ProviderConfig:
    provider: str = "ollama"
    enabled: bool = False
    model_id: str = ""
    endpoint: str = "http://127.0.0.1:11434"
    timeout_seconds: int = 30
    max_tokens: int = 512


@dataclass
class McpConnectionConfig:
    conn_id: str = ""
    name: str = ""
    url: str = ""
    enabled: bool = False
    timeout_seconds: int = 20
    approved_tools: list[str] = field(default_factory=list)


@dataclass
class AppSettings:
    language: str = "en"
    theme: str = "light"
    use_mcp: bool = True
    retention_days: int = 30
    reduced_motion: bool = False
    providers: dict[str, dict[str, Any]] = field(default_factory=dict)
    mcp_connections: list[dict[str, Any]] = field(default_factory=list)


def settings_path(work: Path = WORK) -> Path:
    return Path(work) / "settings.json"


def _strict_bool(value: Any, default: bool = False) -> bool:
    """Only true boolean True enables a setting; strings like 'false'/'0' never coerce to True."""
    if type(value) is bool:
        return value
    return default


def _safe_int(value: Any, default: int, lo: int, hi: int) -> int:
    """Parse bounded integer safely without crashing on None, bool, or non-numeric strings."""
    if value is None or type(value) is bool:
        return default
    try:
        num = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, num))


def _validate_providers(raw: object) -> dict[str, dict[str, Any]]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise TypeError("providers must be a dict")
    clean: dict[str, dict[str, Any]] = {}
    for key, val in raw.items():
        if key not in VALID_PROVIDERS or not isinstance(val, dict):
            continue
        clean[key] = {
            "provider": key,
            "enabled": _strict_bool(val.get("enabled", False), False),
            "model_id": str(val.get("model_id") or "")[:128],
            "endpoint": str(val.get("endpoint") or "")[:256],
            "timeout_seconds": _safe_int(val.get("timeout_seconds"), 30, 5, 120),
            "max_tokens": _safe_int(val.get("max_tokens"), 512, 32, 4096),
        }
    return clean


def _validate_mcp_connections(raw: object) -> list[dict[str, Any]]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise TypeError("mcp_connections must be a list")
    out: list[dict[str, Any]] = []
    for item in raw[:20]:
        if not isinstance(item, dict):
            continue
        cid = str(item.get("conn_id") or "").strip()[:64]
        name = str(item.get("name") or "").strip()[:80]
        url = str(item.get("url") or "").strip()[:256]
        if not cid or not name or not url:
            continue
        tools_raw = item.get("approved_tools")
        tools = [str(t)[:80] for t in tools_raw if isinstance(t, str)][:32] if isinstance(tools_raw, list) else []
        out.append(
            {
                "conn_id": cid,
                "name": name,
                "url": url,
                "enabled": _strict_bool(item.get("enabled", False), False),
                "timeout_seconds": _safe_int(item.get("timeout_seconds"), 20, 5, 60),
                "approved_tools": tools,
            }
        )
    return out


def _validate(raw: object) -> AppSettings:
    if not isinstance(raw, dict):
        raise TypeError("Settings root must be an object")
    raw_lang = raw.get("language", "en")
    # Migrate legacy language preferences (including "ar") to English without resetting options.
    lang = "en" if raw_lang != "en" else raw_lang
    theme = raw.get("theme", "light")
    use_mcp = raw.get("use_mcp", True)
    retention = raw.get("retention_days", 30)
    reduced_motion = raw.get("reduced_motion", False)
    if theme not in VALID_THEMES:
        raise ValueError("Invalid theme")
    if type(use_mcp) is not bool:
        raise ValueError("use_mcp must be boolean")
    if type(retention) is not int or not (1 <= retention <= 365):
        raise ValueError("Invalid retention_days")
    return AppSettings(
        language=lang,
        theme=theme,
        use_mcp=use_mcp,
        retention_days=retention,
        reduced_motion=_strict_bool(reduced_motion, False),
        providers=_validate_providers(raw.get("providers")),
        mcp_connections=_validate_mcp_connections(raw.get("mcp_connections")),
    )


def load_settings(work: Path = WORK) -> AppSettings:
    path = settings_path(work)
    if not path.is_file():
        return AppSettings()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        return _validate(raw)
    except (OSError, ValueError, json.JSONDecodeError):
        bad = path.with_suffix(".json.bad")
        try:
            if bad.exists():
                bad.unlink()
            path.rename(bad)
        except OSError:
            pass
        return AppSettings()


def save_settings(cfg: AppSettings, work: Path = WORK) -> Path:
    import os
    import tempfile

    path = settings_path(work)
    path.parent.mkdir(parents=True, exist_ok=True)
    # Force English-only preference on save and never persist secrets in settings.json.
    cfg.language = "en"
    data = asdict(cfg)
    payload = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".settings-", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
        os.replace(tmp_name, path)
    except OSError:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise
    return path
