"""Strict CTU text ingestion. No alternate URLs, archives or automatic hash updates."""

import hashlib
import http.client
import socket
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from .common import ROOT, WORK, read

MANIFEST = read(ROOT / "data/manifest.json")
CFG = read(ROOT / "config/default.json")
CACHE = WORK / "data/cache"
LIMIT = CFG["max_download_bytes"]
CHUNK_SIZE = 65536
RETRY_BACKOFF = (2, 4, 8)
FIXED_BASE = (
    "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/"
)


class InvalidLog(ValueError):
    pass


class DownloadError(OSError):
    """Raised when downloading a verified capture fails after bounded retries."""

    def __init__(self, message: str, *, offline: bool = False):
        super().__init__(message)
        self.offline = offline


class RejectRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise InvalidLog("Unexpected redirect")


def verify(raw, entry):
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != entry["sha256"]:
        raise InvalidLog(
            "Capture size or SHA-256 mismatch. Stop and verify the source."
        )
    return raw


def quarantine(cid, cache=CACHE):
    """Rename a cached capture that failed verification instead of deleting it."""
    if type(cid) is not int or str(cid) not in MANIFEST["captures"]:
        raise ValueError(f"Unknown capture ID: {cid!r}")
    path = Path(cache) / f"{cid}.log"
    if not path.is_file():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    dest = Path(cache) / f"{cid}.log.bad-{stamp}"
    suffix = 1
    while dest.exists():
        dest = Path(cache) / f"{cid}.log.bad-{stamp}-{suffix}"
        suffix += 1
    path.rename(dest)
    return dest


def _cleanup_parts(cache: Path) -> None:
    if not cache.is_dir():
        return
    for part in cache.glob(".part-*"):
        try:
            part.unlink()
        except OSError:
            pass


def _is_offline_error(exc: BaseException) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return False
    if isinstance(exc, (urllib.error.URLError, socket.gaierror, TimeoutError, ConnectionError)):
        return True
    return False


def _download_once(cid, url, progress=None, policy=None):
    import ssl
    from .privacy import DataOrigin, NetworkPolicy, SessionMode, record_audit

    # Always enforce the shared default-deny network policy before opening transport.
    pol = policy
    if pol is None:
        pol = NetworkPolicy(
            mode=SessionMode.PRIVATE_OFFLINE,
            private_workspace_active=True,
            work=WORK,
            require_grant=True,
        )
    parsed = pol.validate_request(
        url=url,
        method="GET",
        purpose="reference_download",
        origin=DataOrigin.PUBLIC_REFERENCE,
    )
    host = (parsed.hostname or "").lower()
    grant_id = pol.grant.grant_id if pol.grant else ""
    handlers = [RejectRedirect(), urllib.request.ProxyHandler({})]
    if str(url).lower().startswith("https://"):
        handlers.append(urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    opener = urllib.request.build_opener(*handlers)
    record_audit(
        pol.work,
        mode=pol.mode,
        purpose="reference_download",
        decision="ATTEMPTED",
        reason=f"Fetching manifest capture {cid}",
        host=host,
        method="GET",
        grant_id=grant_id,
        origin=DataOrigin.PUBLIC_REFERENCE.value,
        transport_outcome="attempting",
    )
    try:
        # URL is validated against FIXED_BASE (HTTPS only) and NetworkPolicy before opening.
        with opener.open(url, timeout=35) as handle:  # nosec B310
            total_hdr = None
            headers = getattr(handle, "headers", None)
            if headers is not None:
                raw_len = headers.get("Content-Length")
                if raw_len and str(raw_len).isdigit():
                    total_hdr = int(raw_len)
            chunks = []
            done = 0
            while True:
                chunk = handle.read(CHUNK_SIZE)
                if not chunk:
                    break
                chunks.append(chunk)
                done += len(chunk)
                if progress is not None:
                    progress(int(cid), done, total_hdr)
                if done > LIMIT:
                    break
            data = b"".join(chunks)
        record_audit(
            pol.work,
            mode=pol.mode,
            purpose="reference_download",
            decision="SUCCEEDED",
            reason=f"Fetched capture {cid} ({len(data)} bytes)",
            host=host,
            method="GET",
            grant_id=grant_id,
            origin=DataOrigin.PUBLIC_REFERENCE.value,
            transport_outcome="http_200",
        )
        return data
    except Exception as exc:
        record_audit(
            pol.work,
            mode=pol.mode,
            purpose="reference_download",
            decision="FAILED",
            reason=f"Capture {cid} fetch failed: {type(exc).__name__}",
            host=host,
            method="GET",
            grant_id=grant_id,
            origin=DataOrigin.PUBLIC_REFERENCE.value,
            transport_outcome=type(exc).__name__,
        )
        raise


def fetch(cid, online=False, cache=CACHE, progress=None, retries=3, policy=None):
    item = MANIFEST["captures"][str(cid)]
    cache_dir = Path(cache)
    path = cache_dir / f"{cid}.log"
    if path.exists():
        with path.open("rb") as handle:
            raw = verify(handle.read(LIMIT + 1), item)
        if progress is not None:
            progress(int(cid), len(raw), len(raw))
        return raw
    if not online:
        raise FileNotFoundError(f"Capture {cid} missing. Run online setup first.")
    expected_url = FIXED_BASE + f"CTU-IoT-Malware-Capture-{cid}-1/bro/conn.log.labeled"
    if item["url"] != expected_url or not expected_url.startswith("https://"):
        raise InvalidLog("Unexpected source")

    _cleanup_parts(cache_dir)
    last_exc = None
    attempts = max(1, int(retries))
    for attempt in range(attempts):
        try:
            raw = _download_once(cid, item["url"], progress=progress, policy=policy)
            break
        except InvalidLog:
            raise
        except PermissionError:
            raise
        except (
            urllib.error.URLError,
            TimeoutError,
            ConnectionError,
            http.client.IncompleteRead,
            socket.gaierror,
        ) as exc:
            last_exc = exc
            if attempt + 1 < attempts:
                delay = RETRY_BACKOFF[min(attempt, len(RETRY_BACKOFF) - 1)]
                time.sleep(delay)
    else:
        offline = _is_offline_error(last_exc) if last_exc is not None else False
        raise DownloadError(
            f"Failed to download capture {cid} after {attempts} attempts: {type(last_exc).__name__}",
            offline=offline,
        ) from last_exc

    # Never retry or auto-fix integrity failures.
    verify(raw, item)
    cache_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(dir=cache_dir, prefix=".part-", delete=False) as out:
            tmp_path = Path(out.name)
            out.write(raw)
        tmp_path.replace(path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
    return raw


FIELDS = (
    "ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes "
    "resp_bytes conn_state local_orig local_resp missed_bytes history orig_pkts "
    "orig_ip_bytes resp_pkts resp_ip_bytes tunnel_parents label detailed-label"
).split()


def parse(raw, entry):
    import numpy as np
    from .features import frame, XCOLS

    records, truth = [], []
    header = False
    ix = [FIELDS.index(c) for c in XCOLS]
    for line in raw.decode("utf-8", "strict").splitlines():
        if line.startswith("#fields"):
            if header or line.split()[1:] != FIELDS:
                raise InvalidLog("Unexpected schema")
            header = True
        if line.startswith("#"):
            continue
        cols = line.split("\t")
        cols = cols[:-1] + cols[-1].split()
        if (
            not header
            or len(cols) != len(FIELDS)
            or cols[-2] not in ("Benign", "Malicious")
        ):
            raise InvalidLog("Bad record or label")
        truth.append(int(cols[-2] == "Malicious"))
        records.append([cols[i] for i in ix])
    if not records or len(records) != entry["rows"] or sum(truth) != entry["positive"]:
        raise InvalidLog("Capture counts differ from manifest")
    return frame(records), np.array(truth, dtype=np.int8)


def load(online=False, cache=CACHE, progress=None, policy=None):
    if CFG["train"] != [8, 20] or CFG["test"] != [21, 44]:
        raise InvalidLog("Frozen capture split required")
    out = {}
    for role in ("train", "test"):
        for cid in CFG[role]:
            meta = MANIFEST["captures"][str(cid)]
            if meta["role"] != role:
                raise InvalidLog("Role mismatch")
            out[cid] = parse(fetch(cid, online, cache, progress=progress, policy=policy), meta)
    return out
