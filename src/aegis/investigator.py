"""Deterministic investigation, no LLM, sockets or online fallback."""

from .mcp_tools import TOOLS, Reader, Scope, invoke, server
from .service import workflow_scope_label
from .store import audit, calls


def transport(reader):
    from mcp.shared.memory import create_connected_server_and_client_session

    return create_connected_server_and_client_session(server(reader))


async def investigate(folder, scope=None, use_mcp=True, out=None, lang="en"):
    if scope is None:
        scope = Scope()
    reader = Reader(folder, scope)
    root = f"{reader.run_id}/{scope.cid}/{scope.variant}/{scope.model}/{scope.budget}"
    base = {"capture": scope.cid, "budget": scope.budget}

    async def sequence(client):
        collected = {}
        if client:
            names = sorted(t.name for t in (await client.list_tools()).tools)
            if names != sorted(TOOLS):
                raise RuntimeError("Tool discovery mismatch")
        for name in (
            "compare_models",
            "missing_fields",
            "review_plan",
            "evidence_row",
            "explain_model",
        ):
            args = (
                base
                if name != "evidence_row"
                else {"evidence_id": collected["review_plan"]["evidence_ids"][0]}
            )
            ref = root + "/" + name
            ok = False
            try:
                expected = reader.query(name, args)
                got = await invoke(client, name, args) if client else expected
                if got != expected:
                    raise ArithmeticError("Tool parity failure")
                collected[name] = got
                ok = True
            finally:
                audit(folder, ref, ok)
        return collected

    mode = "MCP in-memory"
    reason = None
    try:
        if use_mcp:
            try:
                async with transport(reader) as client:
                    facts = await sequence(client)
            except (OSError, RuntimeError, ValueError, ImportError, ArithmeticError, LookupError, TypeError) as error:
                reason = type(error).__name__
        else:
            reason = "disabled"
        if reason:
            mode = "Python fallback"
            facts = await sequence(None)
    finally:
        reader.db.close()
    row = facts["compare_models"][scope.model]
    delta = facts["missing_fields"][scope.model]["delta"]
    workflow = reader.workflow
    title = workflow_scope_label(workflow, scope.cid, "en")
    actual = row["K"]
    capacity = str(scope.budget)
    if actual != scope.budget:
        capacity += f" (effective K={actual})"
    text = f"""# Deterministic Investigation Summary
Run `{reader.run_id}` • {title} • {scope.variant} • {scope.model} • Budget K={capacity} • {mode}

- Observed {row["H"]} of {row["P"]} labelled malicious flows inside top-{actual}. Missed: {row["capacity"]} capacity-limited and {row["ranking"]} ranking-limited. [{root}/compare_models]
- Masking byte fields changed hits by {delta:+d} relative to original on this capture. [{root}/missing_fields]
- Review queue starts with pseudonym `{facts["evidence_row"]["id"]}`. Inspect missing fields manually before deciding. [{root}/review_plan] [{root}/evidence_row]
- Permutation importance measures global capture AUC change, not individual alert causation. [{root}/explain_model]

No host context or independent incident proof is available. MITRE ATT&CK mapping is unverified. No automated action is taken.
"""
    target = folder / "Investigation.md" if out is None else out
    target.write_text(text, encoding="utf-8")
    return {
        "ref": root,
        "mode": mode,
        "reason": reason,
        "calls": calls(folder),
        "snapshot": row,
        "delta": delta,
    }
