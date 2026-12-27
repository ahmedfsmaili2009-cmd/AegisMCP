# AegisMCP Desktop 1.3.2 - Test Report

Active verification report for **AegisMCP Desktop 1.3.2** (English LTR only). Earlier reports (`1.0-1.3.1`) are archived at `legacy/TEST_REPORT_1.0-1.3.1.md`.

## Before / After Summary

| Metric | Baseline (`v1.3.1` / `e738adb`) | Final (`v1.3.2`) |
|---|---|---|
| `verify.py` regression suite | `82` run, `0` fail, `0` err, `1` skipped | **`90` run, `0` fail, `0` err, `0` skipped** (`100.494 s`) |
| `english_only_scan.py source .` | `747` issues across `88` files | **`0` issues across `83` product files** |
| `tests/test_v132_release_gates.py` | `7` FAIL, `1` ERROR (reproduced) | **`8/8` PASS** |
| `english_only_scan.py dist / win64.zip` | N/A | **`0` issues** (`15` app files scanned, exclusions counted) |
| Live EXE UIA `arabic_hits` (in Arabic folder) | `1` (raw folder path in Settings) | **`0`** (`safe_display()` escapes display only) |

## Verification Matrix (`PASS` / `FAIL` / `BLOCKED` / `NOT RUN`)

| Gate | Status | Evidence |
|---|---|---|
| Frozen scientific baseline (16 files) | `PASS` | `git diff baseline -- <16 files>` length `0` (`Preview.html`, `RESULTS.md`, `DATA_CARD.md` untouched; see `LEGACY.md`) |
| `run.py offline` | `PASS` | `20261226T202354Z-fa1c73` (`48` rows, `MCP in-memory`, peak `214.4 MB`) |
| `tools/compare_reference.py` | `PASS` | Relative paths (`Reference: metrics.csv`, `Run: artifacts/runs/...`); `0` outcome mismatches, max float diff `1.110e-16`, `6` expected MLP ULP tie diagnostics |
| `verify.py` | `PASS` | `90/90 OK` (`0` failed, `0` errors, `0` skipped, `100.494 s`); prior line conflated end-to-end time (`0.0791 s`, `~25,284 events/s`) with analysis-only rate (`212,775 events/s`). Corrected split re-run (`tests.test_v130_behavior_and_help`, `5/5 OK`): `parse+analyze` `2000` events in `0.0842 s` = `23,753.8 events/s`; `analysis-only` `0.0098 s` = `203,058.1 events/s` (`rss_mb=192.1`). |
| `tests/notebook.py` | `PASS` | `Notebook code cells OK` |
| Static & security checks | `PASS` | `ruff` (changed files): `All checks passed!`; `bandit -r src -ll -q`: exit `0`; `mypy` (`5` files): `0` issues; `node --check ui/app.js`: exit `0` |
| DPI matrix (`1366x768`) | `PASS` | `QT_SCALE_FACTOR` `1.0 / 1.25 / 1.5`: `vis_rows=9.14`, `sklearn=False` |
| PyInstaller `onedir` & `check_dist.py` | `PASS` | `1970` files verified, `Preview_EN.html` public `48` rows, zero forbidden files/leaks, `SHA256SUMS.txt` generated |
| Live EXE click harness (`explorer.exe`, no smoke flags) | `PASS` | `FileVersion=1.3.2.0`, 9/9 sidebar pages, `arabic_hits=0`, no language selector, `Overview:RunOfflineDemo` -> `complete.json`, `Settings:Providers` checkbox verified `ToggleState=Off` via accessible name `Enable selected model provider`, `PUBLIC_HELP` navigation lock verified by real click, full Blind Review lifecycle + CSV export + Practice Repeat, Live File `12/0/1/0/1/6` + `ROTATION DETECTED`, Custom Labelled grouping gate + disjoint private run, Unlabelled rank-only scoring, loopback provider/MCP `tools/list`, 9/9 privacy self-tests. Evidence kept outside ZIPs in `build_tests/v132_evidence/`. |
| Edge headless DOM & CDP interactive check | `PASS` | `Preview_EN.html` and live-EXE Demo `Results.html`: `lang="en" dir="ltr"`, no `#language`, `0` Arabic hits, `44/masked/RF/20` DOM matches `metrics.csv` (`19 / 26`), Guided practice flow + HTML escaping, ROC polyline, Copy ref, Print, CSV export (`48` rows), `0` external requests / JS exceptions / console errors |
| `aegis-cli.exe offline` (no cache / cached) | `PASS` | No cache: exit `2`, zero Traceback. Cached: exit `0`, `48` rows, `MCP in-memory`, `5.9127 s`, peak `215.0 MB` |
| Offline restart (`--smoke-test --smoke-train`) | `PASS` | Exit `0`, `startup_ms=130.27`, `total_startup_ms=776.45`, `buttons_checked=77`, `results_rows=48`, `sklearn_loaded_in_gui=false`, `train_wall_seconds=5.6892 s`, peak `218.4 MB` |
| Relocation to second Arabic Unicode path | `PASS` | Exit `0`, `startup_ms=125.86`, `total_startup_ms=359.25`, `results_rows=48`, `sklearn_loaded_in_gui=false` |
| External MCP `tools/call` via packaged EXE | `NOT RUN` | Loopback mock verified pinned `2025-11-25` `initialize` -> `notifications/initialized` -> `tools/list` (`HTTP 200/202/200`); `tools/call` was not executed through the packaged EXE UI |
| Optional labs (`tests/labs.py`) | `NOT RUN` | `data/cache/lab-sms` and `lab-timing` not present locally |
| `pip-audit` (live network) | `NOT RUN` | Offline run constraint; dependency versions unchanged from `v1.2.0` (`0` known advisories) |
| Clean Windows machine / `WindowsSandbox` | `NOT RUN` | `WindowsSandbox.exe` unavailable; fresh-profile test is NOT clean-machine verification |
| Live cloud APIs / EXE code signing | `NOT RUN` | Zero paid calls/real credentials; binary is unsigned (SmartScreen may prompt on first launch) |

## Closure Pass Verification (`v1.3.2` @ `9045b3c`)

Verification-only pass with zero `src/` or `ui/` changes (release tag `v1.3.2` and ZIPs untouched):

| Check | Status | Observed Evidence |
|---|---|---|
| Performance reporting split (`tests/test_v130_behavior_and_help.py`) | `PASS` | `5/5 OK`: `events=2000`, `parse_plus_analyze_s=0.0842` (`23,753.8 events/s`), `analysis_only_s=0.0098` (`203,058.1 events/s`), `rss_mb=192.1` |
| `Settings:Providers` checkbox (packaged EXE UIA) | `PASS` | `found=True`, `ToggleState=Off` via `accessibleName="Enable selected model provider"` (`closure_remaining.jsonl`) |
| `Settings:ExternalMCP` default state | `PASS` | `rows=0` (`closure_clicks.jsonl`) |
| `PUBLIC_HELP` isolation (real click on `Overview`) | `PASS` | `still_in_public=True`, `demo_btn_visible=False` (`closure_remaining.jsonl`) |
| Privacy self-tests (9/9) | `PASS` | `Overall: PASS (2026-12-27T05:40:21+00:00) pass=9 fail=0` (`privacy_audit.jsonl`) |
| Complete Blind Review (`K=5`) + CSV export + Practice Repeat | `PASS` | Early reveal blocked, 8-feature no-leak detail box, `Decided 5 of 5`, `Revealed: 3 positives in 5 (Reviewed 3: 2 pos; Dismissed 2: 1 pos).` frozen post-reveal, native Save As `blind_export_v132.csv` (`6` lines, `attempt_type=blind`, `arabic=False`), Clear & Reload marked as Practice Attempt |
| Custom Labelled import & grouping gate | `PASS` | Detected `session` group column, blocked without choice, disjoint run `custom-20261227T054058Z-b43268` produced `Results_Private.html` only (`shared_groups=0`) |
| Unlabelled offline scoring | `PASS` | `20` rank-only rows, `Unlabelled.html` created (`artifacts/local/89787e8eeb44df13/Unlabelled.html`) |
| Live File incremental & rotation (`12/0/1/0/1/6`) | `PASS` | `closure_livefile.jsonl` via `TabItem` `Behavior  Visibility (Offline)` (Qt strips `&` mnemonic) and button `Refresh behavior analysis incrementally`: `New: 12/12`, `0/12`, `1/13`, `0/13` (`degraded`), `1/14` (`good`), `6/6` (`degraded`, `ROTATION DETECTED`, `raw_ip_leak=False`) |
| HTML interactive controls & exports (Edge CDP) | `PASS` | `html_interactive.json`: `Preview_EN.html` and live-EXE Demo `Results.html` both `pass=True` (`0` external requests, `0` JS errors, `0` console errors, `48`-row CSV, Guided practice, ROC polyline, Copy ref, Print) |
| Loopback Provider & MCP mocks | `PASS` | Dead loopback clean failure (`URLError`), `GET /api/tags` (`HTTP 200`), `POST /api/generate` (`HTTP 200`, fixed public prompt, audit `APPROVED -> ATTEMPTED -> SUCCEEDED`), MCP `2025-11-25` handshake `initialize` (`200`) -> `notifications/initialized` (`202`) -> `tools/list` (`200`). UIA receipt string check missed `receipt_lbl` in PS1; confirmed in `privacy_audit.jsonl`. |
| English-only runtime & generated reports | `PASS` | UIA `arabic_hits=0`; `portable_data` scan: `23` files, `0` Arabic-script files (`U+FEFF` UTF-8 BOM excluded) |
| External MCP `tools/call` via EXE | `NOT RUN` | Not invoked through packaged EXE UI (only `tools/list` exercised) |

## Remaining Issues & Notes
- **Unsigned EXE:** Windows SmartScreen may warn on another machine; verify integrity with `SHA256SUMS.txt`.
- **Licensing:** PyQt6 is GPLv3; keep `LICENSES/NOTICES.txt` and matching source snapshot alongside redistributed binaries.
- **No clean-machine test:** Verified using a clean temporary profile / `portable.flag` and dead proxy (`127.0.0.1:9`) on Windows 11 Pro x64 (`i7-2600`, `12 GB` RAM, AVX only).
- **Coverage limits:** External MCP `tools/call` via EXE, optional labs (`lab-sms`/`lab-timing`), live `pip-audit`, and live cloud provider calls remain `NOT RUN`.
