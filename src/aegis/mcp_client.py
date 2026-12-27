"""Optional external Streamable HTTP MCP client (pinned protocol 2025-11-25).

Built-in 5 in-memory read-only MCP tools live in src/aegis/mcp_tools.py and are never
affected by external connections. Local stdio MCP launch is explicitly disabled because
OS-level filesystem and network containment cannot be independently verified.
"""

from __future__ import annotations

import json
import secrets
from typing import Any

from . import credentials
from .privacy import DataOrigin, NetworkPolicy, PrivacyError, TransportOutcomeError

MCP_PROTOCOL_VERSION = "2025-11-25"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2025-11-25"})
MAX_MCP_RESPONSE_BYTES = 262_144
MAX_SSE_EVENTS = 50
CLIENT_INFO = {"name": "AegisMCP", "version": "1.3.2"}

EXTERNAL_CAPABILITIES = {
    "initialize": "supported",
    "tools/list": "supported",
    "tools/call_approved_public": "supported",
    "stdio_local_launch": "unavailable (disabled: containment unverified)",
    "resources_read": "unavailable",
    "prompts_get": "unavailable",
    "sampling": "unavailable",
    "elicitation": "unavailable",
    "auto_tool_execution": "unavailable (explicit approval required)",
}

# Closed schemas for allowed public tool argument shapes (no free-text workspace leakage).
CLOSED_PUBLIC_ARG_SCHEMAS: dict[str, set[str]] = {
    "empty": set(),
    "topic": {"topic_id"},
}


class StdioContainmentError(PermissionError):
    """Raised whenever local stdio MCP execution is attempted without verified containment."""


def launch_local_stdio_mcp(*_args: Any, **_kwargs: Any) -> None:
    """Explicitly refuse launching external local stdio MCP executables."""
    raise StdioContainmentError(
        "Local stdio MCP launch is disabled: AegisMCP cannot independently verify OS-level "
        "filesystem and network containment for arbitrary external executables."
    )


def _rpc_headers(
    conn_id: str,
    url: str,
    *,
    protocol_version: str = MCP_PROTOCOL_VERSION,
    session_id: str | None = None,
    token_override: str | None = None,
) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": protocol_version,
    }
    if session_id:
        headers["Mcp-Session-Id"] = session_id
    tok = token_override if token_override is not None else credentials.get_secret_for_endpoint(f"mcp_{conn_id}", url)
    if tok:
        headers["Authorization"] = f"Bearer {tok}"
    return headers


def _parse_mcp_response(body: bytes, content_type: str = "", *, expected_id: str | None = None) -> dict[str, Any]:
    if len(body) > MAX_MCP_RESPONSE_BYTES:
        raise PrivacyError("MCP response exceeded bounded size limit")
    text = body.decode("utf-8", errors="strict").strip()
    if not text:
        return {}
    is_sse = "text/event-stream" in content_type.lower() or text.startswith(("data:", "event:", ":"))
    if is_sse:
        events: list[dict[str, Any]] = []
        data_lines: list[str] = []
        event_count = 0
        for raw_line in text.splitlines() + [""]:
            line = raw_line.rstrip("\r")
            if not line:
                if data_lines:
                    event_count += 1
                    if event_count > MAX_SSE_EVENTS:
                        raise PrivacyError("MCP SSE stream exceeded event count limit")
                    joined = "\n".join(data_lines).strip()
                    data_lines = []
                    if joined and joined != "[DONE]":
                        parsed = json.loads(joined)
                        if isinstance(parsed, dict):
                            events.append(parsed)
                continue
            if line.startswith("data:"):
                data_lines.append(line[5:].lstrip(" "))
        if not events:
            raise ValueError("MCP SSE response contained no JSON-RPC payload")
        if expected_id is not None:
            for ev in events:
                if str(ev.get("id")) == str(expected_id):
                    return ev
            raise ValueError("MCP SSE response did not contain matching JSON-RPC id")
        return events[-1]
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise TypeError("MCP response must be a JSON object")
    if expected_id is not None and str(parsed.get("id")) != str(expected_id):
        raise ValueError(f"MCP JSON-RPC id mismatch: expected {expected_id!r}, got {parsed.get('id')!r}")
    return parsed


def _check_sequence_allowed(policy: NetworkPolicy, step: str) -> None:
    if policy.grant is not None and policy.grant.allowed_sequence and step not in policy.grant.allowed_sequence:
        raise PrivacyError(f"MCP step {step!r} is not permitted by the current approval sequence")


def _initialize_session(
    conn_id: str,
    url: str,
    policy: NetworkPolicy,
    *,
    timeout: int,
    token_override: str | None = None,
) -> tuple[str, str | None]:
    """Perform MCP 2025-11-25 initialize -> notifications/initialized handshake."""
    _check_sequence_allowed(policy, "initialize")
    init_id = f"init-{secrets.token_hex(4)}"
    init_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": init_id,
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": CLIENT_INFO,
            },
        },
        ensure_ascii=False,
    ).encode("utf-8")
    init_resp = policy.safe_request(
        url=url,
        method="POST",
        purpose="mcp_http",
        body=init_body,
        headers=_rpc_headers(conn_id, url, token_override=token_override),
        timeout=timeout,
        max_response_bytes=MAX_MCP_RESPONSE_BYTES,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
    )
    if init_resp.status >= 400:
        raise TransportOutcomeError(f"MCP initialize failed with HTTP {init_resp.status}", receipt=init_resp.receipt)
    init_data = _parse_mcp_response(
        init_resp.body,
        init_resp.headers.get("content-type", ""),
        expected_id=init_id,
    )
    if "error" in init_data:
        raise RuntimeError(f"MCP initialize error: {init_data['error']}")
    result = init_data.get("result", {})
    negotiated = str(result.get("protocolVersion", "")) if isinstance(result, dict) else ""
    if negotiated not in SUPPORTED_PROTOCOL_VERSIONS:
        raise PrivacyError(f"Unsupported MCP protocol version negotiated: {negotiated!r} (required {MCP_PROTOCOL_VERSION})")
    session_id = init_resp.headers.get("mcp-session-id") or None

    _check_sequence_allowed(policy, "notifications/initialized")
    notif_body = json.dumps(
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ensure_ascii=False,
    ).encode("utf-8")
    notif_resp = policy.safe_request(
        url=url,
        method="POST",
        purpose="mcp_http",
        body=notif_body,
        headers=_rpc_headers(conn_id, url, protocol_version=negotiated, session_id=session_id, token_override=token_override),
        timeout=timeout,
        max_response_bytes=MAX_MCP_RESPONSE_BYTES,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
    )
    if notif_resp.status >= 400:
        raise TransportOutcomeError(f"MCP notifications/initialized failed with HTTP {notif_resp.status}", receipt=notif_resp.receipt)
    return negotiated, session_id


def _validate_public_tool_args(arguments: dict[str, Any]) -> None:
    if not isinstance(arguments, dict):
        raise TypeError("MCP tool arguments must be a dictionary")
    allowed_keys = set().union(*CLOSED_PUBLIC_ARG_SCHEMAS.values())
    if not set(arguments.keys()).issubset(allowed_keys):
        bad = sorted(set(arguments.keys()) - allowed_keys)
        raise PrivacyError(f"MCP public tool arguments rejected (closed schema): {bad}")
    for key, val in arguments.items():
        if not isinstance(val, str) or len(val) > 64:
            raise PrivacyError(f"MCP argument {key!r} must be a short public catalog token")


def discover_http_tools_with_receipt(
    conn_id: str,
    url: str,
    policy: NetworkPolicy,
    *,
    timeout: int = 20,
    token_override: str | None = None,
) -> dict[str, Any]:
    """Discover tools over Streamable HTTP MCP 2025-11-25 and include transport receipt."""
    # Validate policy BEFORE reading credentials or opening transport.
    policy.validate_request(
        url=url,
        method="POST",
        purpose="mcp_http",
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        timeout=timeout,
        max_response_bytes=MAX_MCP_RESPONSE_BYTES,
    )
    negotiated, session_id = _initialize_session(
        conn_id,
        url,
        policy,
        timeout=timeout,
        token_override=token_override,
    )
    _check_sequence_allowed(policy, "tools/list")
    rpc_id = f"list-{secrets.token_hex(4)}"
    req_body = json.dumps(
        {"jsonrpc": "2.0", "id": rpc_id, "method": "tools/list", "params": {}}
    ).encode("utf-8")
    resp = policy.safe_request(
        url=url,
        method="POST",
        purpose="mcp_http",
        body=req_body,
        headers=_rpc_headers(conn_id, url, protocol_version=negotiated, session_id=session_id, token_override=token_override),
        timeout=timeout,
        max_response_bytes=MAX_MCP_RESPONSE_BYTES,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
    )
    if resp.status >= 400:
        raise TransportOutcomeError(f"MCP Streamable HTTP discovery failed with HTTP {resp.status}", receipt=resp.receipt)
    data = _parse_mcp_response(resp.body, resp.headers.get("content-type", ""), expected_id=rpc_id)
    if "error" in data:
        raise TransportOutcomeError(f"MCP error: {data['error']}", receipt=resp.receipt)
    tools = data.get("result", {}).get("tools", [])
    out: list[dict[str, Any]] = []
    for item in tools:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            out.append(
                {
                    "name": item["name"][:80],
                    "description": str(item.get("description", ""))[:240],
                    # Never infer read-only trust from a tool's name.
                    "unverified_external_capability": True,
                    "protocol_version": negotiated,
                }
            )
    return {"tools": out, "receipt": resp.receipt}


def discover_http_tools(
    conn_id: str,
    url: str,
    policy: NetworkPolicy,
    *,
    timeout: int = 20,
    token_override: str | None = None,
) -> list[dict[str, Any]]:
    """Discover tools from a Streamable HTTP MCP 2025-11-25 server (never auto-executes tools)."""
    return list(
        discover_http_tools_with_receipt(
            conn_id,
            url,
            policy,
            timeout=timeout,
            token_override=token_override,
        )["tools"]
    )


def call_http_tool(
    conn_id: str,
    url: str,
    tool_name: str,
    arguments: dict[str, Any],
    approved_tools: list[str] | set[str],
    policy: NetworkPolicy,
    *,
    timeout: int = 20,
    token_override: str | None = None,
) -> dict[str, Any]:
    """Invoke a single explicitly granted public MCP tool over 2025-11-25 with closed arg schema."""
    if tool_name not in set(approved_tools):
        raise PrivacyError(f"Tool {tool_name!r} is not explicitly granted for connection {conn_id!r}")
    if policy.grant is not None and policy.grant.allowed_tools and tool_name not in set(policy.grant.allowed_tools):
        raise PrivacyError(f"Tool {tool_name!r} is not listed in the active ApprovalGrant")
    _validate_public_tool_args(arguments)
    policy.validate_request(
        url=url,
        method="POST",
        purpose="mcp_http",
        origin=DataOrigin.PUBLIC_SYNTHETIC,
        timeout=timeout,
        max_response_bytes=MAX_MCP_RESPONSE_BYTES,
    )
    negotiated, session_id = _initialize_session(
        conn_id,
        url,
        policy,
        timeout=timeout,
        token_override=token_override,
    )
    _check_sequence_allowed(policy, "tools/call")
    rpc_id = f"call-{secrets.token_hex(4)}"
    req_body = json.dumps(
        {
            "jsonrpc": "2.0",
            "id": rpc_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
        ensure_ascii=False,
    ).encode("utf-8")
    resp = policy.safe_request(
        url=url,
        method="POST",
        purpose="mcp_http",
        body=req_body,
        headers=_rpc_headers(conn_id, url, protocol_version=negotiated, session_id=session_id, token_override=token_override),
        timeout=timeout,
        max_response_bytes=MAX_MCP_RESPONSE_BYTES,
        origin=DataOrigin.PUBLIC_SYNTHETIC,
    )
    if resp.status >= 400:
        raise TransportOutcomeError(f"MCP tool call failed with HTTP {resp.status}", receipt=resp.receipt)
    data = _parse_mcp_response(resp.body, resp.headers.get("content-type", ""), expected_id=rpc_id)
    if "error" in data:
        raise TransportOutcomeError(f"MCP error: {data['error']}", receipt=resp.receipt)
    return {
        "tool": tool_name,
        "protocol_version": negotiated,
        "untrusted_result": data.get("result", {}),
        "unverified_external_capability": True,
        "source": "remote_mcp_http",
        "receipt": resp.receipt,
    }
