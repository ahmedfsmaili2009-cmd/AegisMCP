import argparse
import asyncio
import sys
import secrets
import time
from datetime import datetime, timezone
from .common import write, WORK
from .preflight import check


def peak():
    if sys.platform == "win32":
        import psutil

        return int(psutil.Process().memory_info().peak_wset)
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (
        1 if sys.platform == "darwin" else 1024
    )


def run(online=False, use_mcp=True, work=WORK, progress=None, policy=None):
    from .ingestion import load
    from .privacy import NetworkPolicy, SessionMode, sanitize_error_message
    from .study import study
    from .investigator import investigate
    from .store import save
    from .export import export
    from .logs import setup_logging
    from pathlib import Path

    logger = setup_logging(work)

    def emit(stage, message):
        print(f"{stage}/4 {message}", flush=True)
        if progress is not None:
            progress(stage, message)

    def byte_cb(cid, done, total):
        if progress is not None:
            progress(cid, done, total)

    eff_policy = policy
    if eff_policy is None:
        if online:
            # Explicit CLI setup call authorises REFERENCE_SETUP only for manifest-verified CTU fetches.
            eff_policy = NetworkPolicy(
                mode=SessionMode.REFERENCE_SETUP,
                private_workspace_active=False,
                work=work,
            )
        else:
            eff_policy = NetworkPolicy(
                mode=SessionMode.PRIVATE_OFFLINE,
                private_workspace_active=True,
                work=work,
            )

    start = time.monotonic()
    result = check(work)
    rid = (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        + "-"
        + secrets.token_hex(3)
    )
    folder = work / "artifacts" / "runs" / rid
    folder.mkdir(parents=True, exist_ok=False)
    logger.info("run start run_id=%s online=%s use_mcp=%s", rid, online, use_mcp)
    try:
        write(folder / "preflight.json", result)
        emit(1, "Checking four capture hashes and labels...")
        data = load(online, work / "data/cache", progress=byte_cb if progress is not None else None, policy=eff_policy)
        emit(2, "Training 3 pipelines and computing explanations...")
        s = study(rid, data)
        if len(s["rows"]) != 48:
            raise RuntimeError("Incomplete study grid")
        emit(3, "Creating read-only investigation...")
        save(folder, s)
        report = asyncio.run(investigate(folder, use_mcp=use_mcp))
        emit(4, "Exporting offline reports...")
        export(folder, s, report)
        end = dict(
            peak_rss_bytes=peak(),
            wall_seconds=round(time.monotonic() - start, 4),
            mode=report["mode"],
            run_id=rid,
            rows=len(s["rows"]),
        )
        write(folder / "complete.json", end)
        logger.info(
            "run complete run_id=%s mode=%s wall=%.4f peak=%d",
            rid,
            end["mode"],
            end["wall_seconds"],
            end["peak_rss_bytes"],
        )
        print(end)
        return folder
    except Exception as exc:
        logger.error("run failed run_id=%s error=%s", rid, type(exc).__name__)
        try:
            write(
                folder / "failed.json",
                {
                    "run_id": rid,
                    "error": type(exc).__name__,
                    "message": sanitize_error_message(exc, max_len=300),
                },
            )
        except OSError:
            pass
        raise
    finally:
        if Path(work).resolve() != Path(WORK).resolve():
            from .logs import close_logging

            close_logging()


def main():
    from .ingestion import DownloadError, InvalidLog

    parser = argparse.ArgumentParser()
    parser.add_argument(
        "action",
        choices=["check", "setup", "offline", "last", "score"],
        nargs="?",
        default="offline",
    )
    parser.add_argument(
        "--direct", action="store_true", help="Use local functions instead of MCP"
    )
    parser.add_argument("--open", action="store_true")
    parser.add_argument("--input", help="Local eight-field unlabelled CSV for score")
    args = parser.parse_args()
    if args.action == "check":
        print(check())
        return
    try:
        if args.action == "score":
            from .score import score
            from pathlib import Path

            if not args.input:
                parser.error("score requires --input")
            print(score(Path(args.input)).relative_to(WORK))
            return
        if args.action == "last":
            runs = WORK / "artifacts" / "runs"
            good = [
                f.parent
                for f in runs.glob("*/complete.json")
                if (f.parent / "Results.html").is_file()
            ]
            if not good:
                raise FileNotFoundError("No completed run. Choose setup first.")
            folder = max(good, key=lambda p: (p / "complete.json").stat().st_mtime_ns)
        else:
            folder = run(args.action == "setup", not args.direct)
    except FileNotFoundError as exc:
        msg = str(exc).rstrip(".")
        if args.action == "score":
            print(f"ERROR [input]: {msg}. Check the --input CSV path.", file=sys.stderr)
        else:
            print(f"ERROR [input]: {msg}.", file=sys.stderr)
        sys.exit(2)
    except ValueError as exc:
        if args.action == "score":
            print(f"ERROR [input]: {exc}", file=sys.stderr)
            sys.exit(2)
        raise
    except DownloadError as exc:
        kind = "offline" if exc.offline else "download"
        print(f"ERROR [{kind}]: {exc}", file=sys.stderr)
        sys.exit(2)
    except InvalidLog as exc:
        print(f"ERROR [integrity]: {exc}", file=sys.stderr)
        sys.exit(2)
    page = folder / "Results.html"
    print("Open", page.relative_to(WORK))
    if args.open or args.action == "last":
        import webbrowser

        webbrowser.open(page.resolve().as_uri())


if __name__ == "__main__":
    main()
