"""Optional Model Provider adapters strictly bound to PUBLIC_HELP and NetworkPolicy.

Supports Ollama, LM Studio, OpenAI-compatible, OpenAI, Gemini, and Anthropic.
All providers are OFF by default. No automatic downloads, calls, or billing.
Every request passes through NetworkPolicy.safe_request() with closed public topics only.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from . import credentials
from .checklists import (
    MAX_CHECKLIST_OUTPUT_TOKENS,
    build_checklist_exercise_prompt,
    validate_checklist_response,
)
from .privacy import DataOrigin, NetworkPolicy, PrivacyError, TransportOutcomeError
from .public_help import build_public_prompt


@dataclass(frozen=True)
class ProviderSpec:
    provider_id: str
    display_name: str
    default_endpoint: str
    local_only: bool
    requires_api_key: bool
    may_incur_fees: bool
    supports_discovery: bool


PROVIDER_SPECS: dict[str, ProviderSpec] = {
    "ollama": ProviderSpec("ollama", "Ollama (Local)", "http://127.0.0.1:11434", True, False, False, True),
    "lmstudio": ProviderSpec("lmstudio", "LM Studio (Local)", "http://127.0.0.1:1234", True, False, False, True),
    "openai_compatible": ProviderSpec("openai_compatible", "OpenAI-Compatible", "https://api.example.com/v1", False, True, True, True),
    "openai": ProviderSpec("openai", "OpenAI", "https://api.openai.com/v1", False, True, True, True),
    "gemini": ProviderSpec("gemini", "Google Gemini", "https://generativelanguage.googleapis.com/v1beta", False, True, True, True),
    "anthropic": ProviderSpec("anthropic", "Anthropic", "https://api.anthropic.com/v1", False, True, True, False),
}


def _spec(provider_id: str) -> ProviderSpec:
    if provider_id not in PROVIDER_SPECS:
        raise ValueError(f"Unsupported provider: {provider_id!r}")
    return PROVIDER_SPECS[provider_id]


def _get_key(provider_id: str, endpoint: str, api_key_override: str | None = None) -> str | None:
    if api_key_override is not None:
        return api_key_override
    return credentials.get_secret_for_endpoint(f"provider_{provider_id}", endpoint)


def _auth_headers(provider_id: str, key: str | None) -> dict[str, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if not key:
        return headers
    if provider_id == "anthropic":
        headers["x-api-key"] = key
        headers["anthropic-version"] = "2023-06-01"
    elif provider_id == "gemini":
        headers["x-goog-api-key"] = key
    else:
        headers["Authorization"] = f"Bearer {key}"
    return headers


def discover_models_with_receipt(
    provider_id: str,
    endpoint: str,
    policy: NetworkPolicy,
    *,
    timeout: int = 15,
    api_key_override: str | None = None,
) -> dict[str, Any]:
    """Discover available model IDs and return both models and the transport receipt."""
    spec = _spec(provider_id)
    if not spec.supports_discovery:
        return {"models": [], "receipt": {"scope": "provider_discover", "decision": "LOCAL_ONLY", "destination": "none", "transport_outcome": "not_supported", "bytes_sent": 0, "bytes_received": 0}}
    base = (endpoint or spec.default_endpoint).rstrip("/")
    url = f"{base}/api/tags" if provider_id == "ollama" else f"{base}/models"

    # Validate policy BEFORE touching Credential Manager or opening any transport.
    policy.validate_request(
        url=url,
        method="GET",
        purpose="provider_discover",
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        timeout=timeout,
    )
    key = _get_key(provider_id, base, api_key_override)
    if spec.requires_api_key and not key:
        raise ValueError(f"No credential stored for {spec.display_name}")

    resp = policy.safe_request(
        url=url,
        method="GET",
        purpose="provider_discover",
        headers=_auth_headers(provider_id, key),
        timeout=timeout,
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
    )
    if resp.status >= 400:
        raise TransportOutcomeError(f"Model discovery failed with HTTP {resp.status}", receipt=resp.receipt)
    data = json.loads(resp.body.decode("utf-8", errors="strict"))
    if provider_id == "ollama":
        models = [str(m["name"]) for m in data.get("models", []) if isinstance(m, dict) and "name" in m]
    elif provider_id == "gemini":
        models = [str(m["name"]).removeprefix("models/") for m in data.get("models", []) if isinstance(m, dict) and "name" in m]
    else:
        models = [str(m["id"]) for m in data.get("data", []) if isinstance(m, dict) and "id" in m]
    return {"models": models, "receipt": resp.receipt}


def discover_models(
    provider_id: str,
    endpoint: str,
    policy: NetworkPolicy,
    *,
    timeout: int = 15,
    api_key_override: str | None = None,
) -> list[str]:
    """Discover available model IDs on supported providers within PUBLIC_HELP policy."""
    return list(
        discover_models_with_receipt(
            provider_id,
            endpoint,
            policy,
            timeout=timeout,
            api_key_override=api_key_override,
        )["models"]
    )


def test_connection(
    provider_id: str,
    endpoint: str,
    policy: NetworkPolicy,
    *,
    timeout: int = 15,
    api_key_override: str | None = None,
) -> dict[str, Any]:
    """Run a minimal read-only connectivity check (never sends user data)."""
    spec = _spec(provider_id)
    base = (endpoint or spec.default_endpoint).rstrip("/")
    url = f"{base}/api/tags" if provider_id == "ollama" else f"{base}/models"

    # Validate policy BEFORE touching Credential Manager or opening any transport.
    policy.validate_request(
        url=url,
        method="GET",
        purpose="provider_test",
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        timeout=timeout,
    )
    key = _get_key(provider_id, base, api_key_override)
    if spec.requires_api_key and not key:
        return {"ok": False, "status": 0, "message": f"Missing API key in Credential Manager for {spec.display_name}"}

    resp = policy.safe_request(
        url=url,
        method="GET",
        purpose="provider_test",
        headers=_auth_headers(provider_id, key),
        timeout=timeout,
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
    )
    ok = 200 <= resp.status < 300
    return {
        "ok": ok,
        "status": resp.status,
        "message": "Connected" if ok else f"HTTP {resp.status}",
        "receipt": resp.receipt,
    }


def preview_public_request(
    provider_id: str,
    endpoint: str,
    model_id: str,
    topic_id: str,
    lang: str = "en",
    max_tokens: int = 512,
) -> dict[str, Any]:
    """Build an exact, secret-free preview of the destination URL and closed-catalog payload."""
    spec = _spec(provider_id)
    base = (endpoint or spec.default_endpoint).rstrip("/")
    topic = build_public_prompt(topic_id, lang=lang)
    prompt = topic["prompt"]
    mt = max(32, min(4096, int(max_tokens)))

    if provider_id == "ollama":
        url = f"{base}/api/generate"
        payload: dict[str, Any] = {"model": model_id, "prompt": prompt, "stream": False, "options": {"num_predict": mt}}
    elif provider_id == "anthropic":
        url = f"{base}/messages"
        payload = {"model": model_id, "max_tokens": mt, "messages": [{"role": "user", "content": prompt}]}
    elif provider_id == "gemini":
        url = f"{base}/models/{model_id}:generateContent"
        payload = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"maxOutputTokens": mt}}
    else:
        url = f"{base}/chat/completions"
        payload = {"model": model_id, "max_tokens": mt, "messages": [{"role": "user", "content": prompt}]}

    body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return {
        "provider": provider_id,
        "display_name": spec.display_name,
        "may_incur_fees": spec.may_incur_fees,
        "local_only": spec.local_only,
        "url": url,
        "payload": payload,
        "body_bytes": body,
        "topic_id": topic_id,
        "max_tokens": mt,
        "model_id": model_id,
        "notice": topic["notice"],
    }


def ask_public_topic(
    provider_id: str,
    endpoint: str,
    model_id: str,
    topic_id: str,
    policy: NetworkPolicy,
    *,
    lang: str = "en",
    timeout: int = 30,
    max_tokens: int = 512,
    api_key_override: str | None = None,
) -> dict[str, Any]:
    """Send ONLY a closed-catalog public question through NetworkPolicy and return untrusted text + usage."""
    spec = _spec(provider_id)
    if not model_id.strip():
        raise ValueError("Model ID is required")
    preview = preview_public_request(provider_id, endpoint, model_id, topic_id, lang=lang, max_tokens=max_tokens)
    body = preview["body_bytes"]
    base = (endpoint or spec.default_endpoint).rstrip("/")

    # Validate policy and approval grant BEFORE reading any credential from Credential Manager.
    policy.validate_request(
        url=preview["url"],
        method="POST",
        purpose="public_help",
        body=body,
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        timeout=timeout,
        model_id=model_id,
    )
    key = _get_key(provider_id, base, api_key_override)
    if spec.requires_api_key and not key:
        raise PrivacyError(f"Missing credential for {spec.display_name}")

    resp = policy.safe_request(
        url=preview["url"],
        method="POST",
        purpose="public_help",
        body=body,
        headers=_auth_headers(provider_id, key),
        timeout=timeout,
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        model_id=model_id,
    )
    if resp.status >= 400:
        raise TransportOutcomeError(f"Provider returned HTTP {resp.status}", receipt=resp.receipt)
    data = json.loads(resp.body.decode("utf-8", errors="strict"))

    text = ""
    usage: dict[str, Any] = {}
    if provider_id == "ollama":
        text = str(data.get("response", ""))
        usage = {k: data.get(k) for k in ("prompt_eval_count", "eval_count") if k in data}
    elif provider_id == "anthropic":
        blocks = data.get("content", [])
        text = "\n".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text")
        usage = data.get("usage", {}) if isinstance(data.get("usage"), dict) else {}
    elif provider_id == "gemini":
        cands = data.get("candidates", [])
        if cands and isinstance(cands[0], dict):
            parts = cands[0].get("content", {}).get("parts", [])
            text = "\n".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
        usage = data.get("usageMetadata", {}) if isinstance(data.get("usageMetadata"), dict) else {}
    else:
        choices = data.get("choices", [])
        if choices and isinstance(choices[0], dict):
            text = str(choices[0].get("message", {}).get("content", ""))
        usage = data.get("usage", {}) if isinstance(data.get("usage"), dict) else {}

    return {
        "topic_id": topic_id,
        "provider": provider_id,
        "model_id": model_id,
        "untrusted_remote_text": text,
        "usage": usage,
        "source": "remote_public_help",
        "receipt": resp.receipt,
    }


def preview_checklist_exercise(
    provider_id: str,
    endpoint: str,
    model_id: str,
    lang: str = "en",
) -> dict[str, Any]:
    """Build an exact preview of the ONE fixed public checklist exercise (max_tokens=200)."""
    spec = _spec(provider_id)
    base = (endpoint or spec.default_endpoint).rstrip("/")
    ex = build_checklist_exercise_prompt(lang=lang)
    prompt = ex["prompt"]
    mt = MAX_CHECKLIST_OUTPUT_TOKENS

    if provider_id == "ollama":
        url = f"{base}/api/generate"
        payload: dict[str, Any] = {"model": model_id, "prompt": prompt, "stream": False, "options": {"num_predict": mt}}
    elif provider_id == "anthropic":
        url = f"{base}/messages"
        payload = {"model": model_id, "max_tokens": mt, "messages": [{"role": "user", "content": prompt}]}
    elif provider_id == "gemini":
        url = f"{base}/models/{model_id}:generateContent"
        payload = {"contents": [{"parts": [{"text": prompt}]}], "generationConfig": {"maxOutputTokens": mt}}
    else:
        url = f"{base}/chat/completions"
        payload = {"model": model_id, "max_tokens": mt, "messages": [{"role": "user", "content": prompt}]}

    body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return {
        "provider": provider_id,
        "display_name": spec.display_name,
        "may_incur_fees": spec.may_incur_fees,
        "local_only": spec.local_only,
        "url": url,
        "payload": payload,
        "body_bytes": body,
        "catalog_version": ex["catalog_version"],
        "max_tokens": mt,
        "model_id": model_id,
        "notice": ex["notice"],
    }


def ask_checklist_exercise(
    provider_id: str,
    endpoint: str,
    model_id: str,
    policy: NetworkPolicy,
    *,
    lang: str = "en",
    timeout: int = 30,
    api_key_override: str | None = None,
) -> dict[str, Any]:
    """Send ONLY the ONE fixed public checklist exercise (capped at 200 tokens, strict JSON validator)."""
    spec = _spec(provider_id)
    if not model_id.strip():
        raise ValueError("Model ID is required")
    preview = preview_checklist_exercise(provider_id, endpoint, model_id, lang=lang)
    body = preview["body_bytes"]
    base = (endpoint or spec.default_endpoint).rstrip("/")

    policy.validate_request(
        url=preview["url"],
        method="POST",
        purpose="public_help",
        body=body,
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        timeout=timeout,
        model_id=model_id,
    )
    key = _get_key(provider_id, base, api_key_override)
    if spec.requires_api_key and not key:
        raise PrivacyError(f"Missing credential for {spec.display_name}")

    resp = policy.safe_request(
        url=preview["url"],
        method="POST",
        purpose="public_help",
        body=body,
        headers=_auth_headers(provider_id, key),
        timeout=timeout,
        local_only=spec.local_only,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        model_id=model_id,
    )
    if resp.status >= 400:
        raise TransportOutcomeError(f"Provider returned HTTP {resp.status}", receipt=resp.receipt)
    data = json.loads(resp.body.decode("utf-8", errors="strict"))

    text = ""
    if provider_id == "ollama":
        text = str(data.get("response", ""))
    elif provider_id == "anthropic":
        blocks = data.get("content", [])
        text = "\n".join(str(b.get("text", "")) for b in blocks if isinstance(b, dict) and b.get("type") == "text")
    elif provider_id == "gemini":
        cands = data.get("candidates", [])
        if cands and isinstance(cands[0], dict):
            parts = cands[0].get("content", {}).get("parts", [])
            text = "\n".join(str(p.get("text", "")) for p in parts if isinstance(p, dict))
    else:
        choices = data.get("choices", [])
        if choices and isinstance(choices[0], dict):
            text = str(choices[0].get("message", {}).get("content", ""))

    try:
        validated = validate_checklist_response(text)
    except (ValueError, TypeError) as exc:
        raise TransportOutcomeError(str(exc), receipt={**resp.receipt, "decision": "REJECTED_SCHEMA"}) from exc

    return {
        "provider": provider_id,
        "model_id": model_id,
        "catalog_version": preview["catalog_version"],
        "checklists": validated,
        "source": "remote_public_checklist",
        "receipt": resp.receipt,
    }
