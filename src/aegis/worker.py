"""Spawn-safe worker entrypoint running heavy ML/IO work outside the Qt UI process.

Security invariant: workers CANNOT grant themselves PUBLIC_HELP or REFERENCE_SETUP.
Every network task builds its NetworkPolicy strictly from the caller-supplied
SessionState snapshot (with explicit approval grant and enabled-flag check).
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from .common import WORK
from .ingestion import DownloadError, InvalidLog
from .logs import setup_logging
from .privacy import NetworkPolicy, PrivacyError, sanitize_error_message


def _classify_error(exc: BaseException) -> str:
    if isinstance(exc, PrivacyError):
        return "privacy"
    if isinstance(exc, DownloadError):
        return "offline" if exc.offline else "internal"
    if isinstance(exc, InvalidLog):
        return "integrity"
    if isinstance(exc, (OSError, PermissionError)) and getattr(exc, "errno", None) in (28,):
        return "disk"
    if isinstance(exc, (FileNotFoundError, ValueError, KeyError)):
        return "input"
    if isinstance(exc, OSError):
        return "disk"
    return "internal"


def worker_main(task: str, kwargs: dict[str, Any], queue: Any) -> None:
    """Top-level multiprocessing spawn target. Sends structured progress/done/error dicts."""
    work = Path(kwargs.get("work") or WORK)
    logger = setup_logging(work)
    logger.info("worker start task=%s", task)

    def emit_progress(*args: Any) -> None:
        if len(args) == 2 and isinstance(args[0], int):
            queue.put({"type": "progress", "kind": "stage", "stage": args[0], "message": str(args[1])})
        elif len(args) == 3:
            cid, done, total = args
            queue.put(
                {
                    "type": "progress",
                    "kind": "download",
                    "cid": int(cid),
                    "done": int(done),
                    "total": int(total) if total is not None else None,
                }
            )

    try:
        from . import service
        from .cli import peak

        if task in ("setup", "offline"):
            online = task == "setup"
            use_mcp = bool(kwargs.get("use_mcp", True))
            policy = None
            if online:
                policy = NetworkPolicy.from_snapshot(
                    kwargs.get("session_snapshot"),
                    work=work,
                    require_grant=True,
                )
            folder = service.run_study(
                online=online,
                use_mcp=use_mcp,
                progress=emit_progress,
                work=work,
                policy=policy,
            )
            result: dict[str, Any] = {
                "folder": str(folder),
                "peak_rss_bytes": peak(),
            }
            complete_path = folder / "complete.json"
            if complete_path.is_file():
                import json

                result["complete"] = json.loads(complete_path.read_text(encoding="utf-8"))
            logger.info("worker done task=%s run_id=%s", task, result.get("complete", {}).get("run_id"))
            queue.put({"type": "done", "result": result})
        elif task == "download_only":
            from .ingestion import load

            policy = NetworkPolicy.from_snapshot(
                kwargs.get("session_snapshot"),
                work=work,
                require_grant=True,
            )
            load(online=True, cache=work / "data" / "cache", progress=emit_progress, policy=policy)
            queue.put({"type": "done", "result": {"cache": service.cache_status(work)}})
        elif task == "score":
            res = service.score_csv(kwargs["path"], work=work)
            res["peak_rss_bytes"] = peak()
            queue.put({"type": "done", "result": res})
        elif task == "investigate":
            res = service.investigate_scope(
                kwargs["folder"],
                cid=int(kwargs["cid"]),
                budget=int(kwargs["budget"]),
                model=str(kwargs["model"]),
                variant=str(kwargs["variant"]),
                use_mcp=bool(kwargs.get("use_mcp", True)),
                lang=str(kwargs.get("lang", "en")),
            )
            res["peak_rss_bytes"] = peak()
            queue.put({"type": "done", "result": res})
        elif task == "demo":
            from .demo import run_demo_study

            use_mcp = bool(kwargs.get("use_mcp", True))
            folder = run_demo_study(work=work, use_mcp=use_mcp, progress=emit_progress)
            result = {"folder": str(folder), "peak_rss_bytes": peak()}
            comp = folder / "complete.json"
            if comp.is_file():
                import json

                result["complete"] = json.loads(comp.read_text(encoding="utf-8"))
            queue.put({"type": "done", "result": result})
        elif task == "custom_labelled":
            from .custom_data import run_custom_study

            folder = run_custom_study(
                kwargs["train_path"],
                kwargs.get("test_path"),
                work=work,
                use_mcp=bool(kwargs.get("use_mcp", True)),
                column_map=kwargs.get("column_map"),
                label_col=kwargs.get("label_col"),
                group_col=kwargs.get("group_col"),
                id_col=kwargs.get("id_col"),
                progress=emit_progress,
            )
            result = {"folder": str(folder), "peak_rss_bytes": peak()}
            comp = folder / "complete.json"
            if comp.is_file():
                import json

                result["complete"] = json.loads(comp.read_text(encoding="utf-8"))
            queue.put({"type": "done", "result": result})
        elif task == "preview_custom":
            from .custom_data import preview_file

            res = preview_file(kwargs["path"], max_rows=int(kwargs.get("max_rows", 6)))
            queue.put({"type": "done", "result": res})
        elif task == "hash_cache":
            res = {"cache": service.cache_status(work, force_rehash=bool(kwargs.get("force_rehash", True)))}
            queue.put({"type": "done", "result": res})
        elif task == "score_offline":
            from .custom_data import score_unlabelled_offline

            res = score_unlabelled_offline(
                kwargs["path"],
                source=str(kwargs.get("source", "auto")),
                custom_train_path=kwargs.get("custom_train_path"),
                column_map=kwargs.get("column_map"),
                label_col=kwargs.get("label_col"),
                group_col=kwargs.get("group_col"),
                id_col=kwargs.get("id_col"),
                work=work,
            )
            res["peak_rss_bytes"] = peak()
            queue.put({"type": "done", "result": res})
        elif task == "privacy_self_test":
            from .privacy import privacy_self_test

            res = privacy_self_test(work=work)
            queue.put({"type": "done", "result": res})
        elif task == "public_help_remote":
            from .providers import ask_public_topic

            pid = str(kwargs["provider_id"])
            policy = NetworkPolicy.from_snapshot(
                kwargs.get("session_snapshot"),
                work=work,
                require_grant=True,
                integration_key=f"provider:{pid}",
            )
            res = ask_public_topic(
                pid,
                str(kwargs.get("endpoint", "")),
                str(kwargs["model_id"]),
                str(kwargs["topic_id"]),
                policy,
                lang=str(kwargs.get("lang", "en")),
                timeout=int(kwargs.get("timeout", 30)),
                max_tokens=int(kwargs.get("max_tokens", 512)),
            )
            queue.put({"type": "done", "result": res})
        elif task == "provider_test":
            from .providers import test_connection

            pid = str(kwargs["provider_id"])
            policy = NetworkPolicy.from_snapshot(
                kwargs.get("session_snapshot"),
                work=work,
                require_grant=True,
                integration_key=f"provider:{pid}",
            )
            res = test_connection(
                pid,
                str(kwargs.get("endpoint", "")),
                policy,
                timeout=int(kwargs.get("timeout", 15)),
            )
            queue.put({"type": "done", "result": res})
        elif task == "provider_discover":
            from .providers import discover_models_with_receipt

            pid = str(kwargs["provider_id"])
            policy = NetworkPolicy.from_snapshot(
                kwargs.get("session_snapshot"),
                work=work,
                require_grant=True,
                integration_key=f"provider:{pid}",
            )
            res = discover_models_with_receipt(
                pid,
                str(kwargs.get("endpoint", "")),
                policy,
                timeout=int(kwargs.get("timeout", 15)),
            )
            queue.put({"type": "done", "result": res})
        elif task == "mcp_discover":
            from .mcp_client import discover_http_tools_with_receipt

            cid = str(kwargs["conn_id"])
            policy = NetworkPolicy.from_snapshot(
                kwargs.get("session_snapshot"),
                work=work,
                require_grant=True,
                integration_key=f"mcp:{cid}",
            )
            res = discover_http_tools_with_receipt(
                cid,
                str(kwargs["url"]),
                policy,
                timeout=int(kwargs.get("timeout", 20)),
            )
            res["destination"] = str(kwargs["url"])
            queue.put({"type": "done", "result": res})
        elif task == "mcp_call":
            from .mcp_client import call_http_tool

            cid = str(kwargs["conn_id"])
            policy = NetworkPolicy.from_snapshot(
                kwargs.get("session_snapshot"),
                work=work,
                require_grant=True,
                integration_key=f"mcp:{cid}",
            )
            res = call_http_tool(
                cid,
                str(kwargs["url"]),
                str(kwargs["tool_name"]),
                dict(kwargs.get("arguments") or {}),
                list(kwargs.get("approved_tools") or []),
                policy,
                timeout=int(kwargs.get("timeout", 20)),
            )
            queue.put({"type": "done", "result": res})
        elif task == "posthoc":
            from .exploratory import compute_posthoc_comparison

            res = compute_posthoc_comparison(
                cache=work / "data" / "cache",
                k=int(kwargs.get("k", 20)),
            )
            res["gen"] = int(kwargs.get("gen", 0))
            res["peak_rss_bytes"] = peak()
            queue.put({"type": "done", "result": res})
        elif task == "behavior_analyze":
            from .behavior import LiveFileState, analyze_behavior_sources

            mode = str(kwargs.get("source_mode", "Static"))
            raw_state = kwargs.get("live_state_dict")
            live_state = LiveFileState.from_dict(raw_state) if (mode == "Live File" and isinstance(raw_state, dict)) else (LiveFileState() if mode == "Live File" else None)
            res = analyze_behavior_sources(
                kwargs.get("conn_log_path"),
                source_mode=mode,
                secondary_path=kwargs.get("secondary_path"),
                secondary_kind=str(kwargs.get("secondary_kind", "auto")),
                conn_vantage=str(kwargs.get("conn_vantage", "lan_sensor")),
                live_state=live_state,
            )
            if live_state is not None:
                res["live_state_dict"] = live_state.to_dict()
            res["peak_rss_bytes"] = peak()
            queue.put({"type": "done", "result": res})
        elif task == "public_checklist_refresh":
            from .checklists import save_cached_checklists
            from .providers import ask_checklist_exercise

            pid = str(kwargs["provider_id"])
            policy = NetworkPolicy.from_snapshot(
                kwargs.get("session_snapshot"),
                work=work,
                require_grant=True,
                integration_key=f"provider:{pid}",
            )
            res = ask_checklist_exercise(
                pid,
                str(kwargs.get("endpoint", "")),
                str(kwargs["model_id"]),
                policy,
                lang=str(kwargs.get("lang", "en")),
                timeout=int(kwargs.get("timeout", 30)),
            )
            saved = save_cached_checklists(
                work,
                provider_id=pid,
                model_id=str(kwargs["model_id"]),
                checklists=res["checklists"],
            )
            res["cached_record"] = saved
            queue.put({"type": "done", "result": res})
        elif task == "readiness":
            res = service.readiness(work=work)
            res["peak_rss_bytes"] = peak()
            queue.put({"type": "done", "result": res})
        else:
            raise ValueError(f"Unknown worker task: {task}")
    except (
        OSError,
        ValueError,
        KeyError,
        RuntimeError,
        PermissionError,
        LookupError,
        TypeError,
        ArithmeticError,
    ) as exc:
        kind = _classify_error(exc)
        msg = sanitize_error_message(exc, max_len=360) or type(exc).__name__
        logger.log(
            logging.ERROR,
            "worker error task=%s kind=%s cls=%s",
            task,
            kind,
            type(exc).__name__,
        )
        err_payload: dict[str, Any] = {
            "type": "error",
            "kind": kind,
            "error_class": type(exc).__name__,
            "message": msg,
        }
        receipt = getattr(exc, "receipt", None)
        if isinstance(receipt, dict) and receipt:
            err_payload["receipt"] = dict(receipt)
        queue.put(err_payload)
