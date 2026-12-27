"""Offline test seam. No external provider is implemented or enabled."""


class QuotaExceeded(Exception):
    pass


def compose(evidence, adapter=None):
    r = evidence["snapshot"]
    local = f"{evidence['ref']} · {r['H']}/{r['P']} · K={r['K']}"
    result = dict(verified=local, unverified_draft=None, state="local")
    if adapter is not None:
        try:
            draft = adapter(local)
            if isinstance(draft, str) and draft.strip():
                result.update(unverified_draft=draft[:1000], state="draft only")
        except (TimeoutError, PermissionError, QuotaExceeded, ConnectionError) as e:
            result["state"] = type(e).__name__
    return result
