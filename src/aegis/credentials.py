"""Secure credential storage bound to Windows Credential Manager (advapi32.dll).

Zero plaintext secret persistence on disk. Secrets are never logged, echoed in previews,
or written to settings.json / reports. Optionally binds credentials to their canonical
approved endpoint origin in the Windows Credential Manager comment field.
"""

from __future__ import annotations

import ctypes
import re
import sys
from ctypes import wintypes

from .privacy import PrivacyError, canonical_origin

_TARGET_PREFIX = "AegisMCP/"
_BOUND_PREFIX = "aegis-bound:"
_SERVICE_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_CRED_TYPE_GENERIC = 1
_CRED_PERSIST_LOCAL_MACHINE = 2  # Current user credential vault on Windows
_CRED_PERSIST_SESSION = 1


def _validate_service_id(service_id: str) -> str:
    if not isinstance(service_id, str) or not _SERVICE_RE.fullmatch(service_id):
        raise ValueError("Invalid credential service identifier")
    return _TARGET_PREFIX + service_id


if sys.platform == "win32":

    class _CREDENTIAL(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD),
            ("Type", wintypes.DWORD),
            ("TargetName", wintypes.LPWSTR),
            ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME),
            ("CredentialBlobSize", wintypes.DWORD),
            ("CredentialBlob", ctypes.POINTER(ctypes.c_byte)),
            ("Persist", wintypes.DWORD),
            ("AttributeCount", wintypes.DWORD),
            ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR),
            ("UserName", wintypes.LPWSTR),
        ]

    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    _advapi32.CredWriteW.argtypes = [ctypes.POINTER(_CREDENTIAL), wintypes.DWORD]
    _advapi32.CredWriteW.restype = wintypes.BOOL
    _advapi32.CredReadW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.POINTER(_CREDENTIAL)),
    ]
    _advapi32.CredReadW.restype = wintypes.BOOL
    _advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    _advapi32.CredDeleteW.restype = wintypes.BOOL
    _advapi32.CredFree.argtypes = [ctypes.c_void_p]
    _advapi32.CredFree.restype = None


def set_secret(service_id: str, secret: str, *, bound_endpoint: str | None = None) -> None:
    """Store a secret bound to service_id (and optional canonical endpoint origin) in Windows Credential Manager."""
    target = _validate_service_id(service_id)
    if not isinstance(secret, str) or not secret.strip():
        raise ValueError("Secret must be a non-empty string")
    if sys.platform != "win32":
        raise RuntimeError("Windows Credential Manager is required on this platform")
    comment = "AegisMCP service credential"
    if bound_endpoint:
        origin = canonical_origin(bound_endpoint)
        if not origin:
            raise ValueError("Invalid endpoint URL for credential binding")
        comment = f"{_BOUND_PREFIX}{origin}"[:256]
    blob = secret.encode("utf-16-le")
    buf = (ctypes.c_byte * len(blob)).from_buffer_copy(blob)
    cred = _CREDENTIAL()
    cred.Flags = 0
    cred.Type = _CRED_TYPE_GENERIC
    cred.TargetName = target
    cred.Comment = comment
    cred.CredentialBlobSize = len(blob)
    cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte))
    cred.Persist = _CRED_PERSIST_LOCAL_MACHINE
    cred.UserName = service_id
    if not _advapi32.CredWriteW(ctypes.byref(cred), 0):
        err = ctypes.get_last_error()
        raise OSError(f"CredWriteW failed (error={err})")


def _read_entry(service_id: str) -> tuple[str | None, str | None]:
    target = _validate_service_id(service_id)
    if sys.platform != "win32":
        return None, None
    pcred = ctypes.POINTER(_CREDENTIAL)()
    ok = _advapi32.CredReadW(target, _CRED_TYPE_GENERIC, 0, ctypes.byref(pcred))
    if not ok:
        return None, None
    try:
        size = int(pcred.contents.CredentialBlobSize)
        if size <= 0 or not pcred.contents.CredentialBlob:
            return None, None
        raw = ctypes.string_at(pcred.contents.CredentialBlob, size)
        secret = raw.decode("utf-16-le", errors="strict")
        comment = str(pcred.contents.Comment or "")
        bound = comment[len(_BOUND_PREFIX) :] if comment.startswith(_BOUND_PREFIX) else None
        return secret, bound
    finally:
        _advapi32.CredFree(pcred)


def get_secret(service_id: str) -> str | None:
    """Retrieve a secret bound to service_id, or None if not stored."""
    secret, _bound = _read_entry(service_id)
    return secret


def get_bound_endpoint(service_id: str) -> str | None:
    """Return the canonical endpoint origin bound to service_id, or None."""
    _secret, bound = _read_entry(service_id)
    return bound


def get_secret_for_endpoint(service_id: str, endpoint: str) -> str | None:
    """Retrieve a secret ONLY if it is bound to the exact target endpoint origin."""
    secret, bound = _read_entry(service_id)
    if secret is None:
        return None
    if not bound:
        raise PrivacyError(
            "Legacy credential is not bound to an endpoint origin. "
            "Re-save the key in Windows Credential Manager to bind it before access."
        )
    current = canonical_origin(endpoint)
    if not current or current != bound:
        raise PrivacyError(
            "Endpoint changed from the credential's bound destination. "
            "Reconfirm and re-save the key in Windows Credential Manager before access."
        )
    return secret


def has_secret(service_id: str) -> bool:
    return get_secret(service_id) is not None


def delete_secret(service_id: str) -> bool:
    """Remove a stored secret from Windows Credential Manager."""
    target = _validate_service_id(service_id)
    if sys.platform != "win32":
        return False
    return bool(_advapi32.CredDeleteW(target, _CRED_TYPE_GENERIC, 0))
