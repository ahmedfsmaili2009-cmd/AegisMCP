"""English-only (LTR) UI string catalog and safe display escaping helpers."""

from __future__ import annotations

import re

from aegis.service import workflow_scope_label

__all__ = ["STRINGS", "safe_display", "tr", "workflow_scope_label"]

_NON_EN_DISPLAY_RE = re.compile(r"[\u0600-\u06FF\u0750-\u077F\u08A0-\u08FF\uFB50-\uFDFF\uFE70-\uFEFF]")


def safe_display(value: object) -> str:
    """Escape non-English (Arabic-script) characters for display only; never alters real I/O paths."""
    text = str(value if value is not None else "")
    if not _NON_EN_DISPLAY_RE.search(text):
        return text
    return _NON_EN_DISPLAY_RE.sub(lambda m: f"\\u{ord(m.group(0)):04x}", text)


STRINGS: dict[str, dict[str, str]] = {
    "en": {
        "app_title": "AegisMCP • Local Network Triage Lab",
        "subtitle": "Offline-first bounded human-review evaluation on network flow telemetry",
        "nav_home": "Overview",
        "nav_results": "Results",
        "nav_roc": "ROC & Explain",
        "nav_investigate": "Investigation",
        "nav_blind": "Blind Review",
        "nav_data": "Data & Scoring",
        "nav_privacy": "Privacy & Help",
        "nav_reports": "Reports & History",
        "nav_settings": "Settings & Connections",
        "ready": "Ready",
        "running": "Running in isolated worker...",
        "cancel": "Cancel",
        "retry": "Retry",
        "open": "Open",
        "close": "Close",
        "refresh": "Refresh",
        "browse": "Browse...",
        "save_as": "Save As...",
        "delete": "Delete",
        "confirm": "Confirm",
        "card_cache": "IoT-23 Reference Cache",
        "card_latest": "Active Run",
        "card_mode": "MCP Mode",
        "card_peak": "Peak Memory",
        "card_wall": "Wall Time",
        "cache_verified": "{ok}/{total} verified",
        "no_run": "No run loaded",
        "quickstart_title": "Choose a Local Workflow (No Account or API Key Required)",
        "btn_run_demo": "Run Offline Demo",
        "btn_import_custom": "Import My Logs (Private)",
        "btn_first_setup": "Optional IoT-23 Setup",
        "btn_retrain_offline": "Retrain Reference Offline",
        "btn_open_report": "Open Latest HTML Report",
        "btn_open_preview": "Open Public Preview",
        "btn_check_ready": "Readiness Check",
        "setup_title": "Optional IoT-23 Public Benchmark Setup",
        "setup_intro": (
            "Downloads 4 public historical captures from IoT-23 (CC BY 4.0, each <= 2.5 MB, fixed HTTPS URLs). "
            "Every file is SHA-256 verified before saving locally. No private data leaves your device via AegisMCP."
        ),
        "setup_consent": "I consent to download the four official IoT-23 benchmark files",
        "setup_start": "Download & Run Reference",
        "setup_quarantine": "Quarantine Bad File & Retry",
        "setup_offline_err": "Cannot reach the IoT-23 server. Check your network connection and retry.",
        "setup_integrity_err": "SHA-256 or file-size verification failed. Mismatched files are rejected.",
        "filter_capture": "Capture",
        "filter_variant": "Variant",
        "filter_model": "Model",
        "filter_budget": "Budget K",
        "filter_all": "All",
        "ref_banner": "Frozen Reference (RF / 44 / 20): Hits {h}/{p} - Capacity miss {cap} - Ranking miss {rank} - AUC {auc}",
        "selected_banner": "Selected scope: Capture {cap} - {var} - Budget K={bud}",
        "col_capture": "Capture",
        "col_variant": "Variant",
        "col_model": "Model",
        "col_budget": "K",
        "col_hits": "Hits H",
        "col_p": "Positives P",
        "col_precision": "Precision",
        "col_recall": "Recall",
        "col_f1": "F1",
        "col_auc": "AUC",
        "col_cap": "Cap. miss",
        "col_rank": "Rank miss",
        "col_delta": "Mask delta",
        "col_tied": "Tied",
        "chart_hits_title": "Hits (H) by Model - Capture {cap} ({var}, K={bud})",
        "chart_roc_title": "ROC Curves (Solid=LR, Dash=RF, Dot=MLP)",
        "chart_imp_title": "Permutation Importance (Mean +/- 1 Std on Original)",
        "neg_imp_note": "Note: Small negative permutation importance means shuffling that feature slightly increased test AUC by chance or shift; it is a global dataset metric, not per-alert causation.",
        "table_alt": "Accessible Data Tables",
        "run_investigate": "Run Investigation for Scope",
        "audit_calls": "Five Built-In Read-Only MCP Tool Calls",
        "blind_intro": "Ground-truth labels stay hidden until a human decision (Review or Dismiss) is recorded for every row. Changing scope or run resets all decisions.",
        "blind_load": "Load Queue",
        "blind_reveal": "Reveal Labels After All Decisions",
        "blind_clear": "Clear Decisions",
        "blind_export": "Export Decisions CSV",
        "blind_progress": "Decided {done} of {total}",
        "blind_review": "Review",
        "blind_dismiss": "Dismiss",
        "blind_revealed": "Revealed: {hits} positives in {k} (Reviewed {rev}: {rev_hits} pos; Dismissed {dis}: {dis_pos} pos).",
        "data_tab_custom": "Custom Labelled (Private Offline)",
        "data_tab_unlabelled": "Unlabelled Scoring (Offline)",
        "custom_intro": "Import local CSV or Zeek conn.log files/folders (marked PRIVATE). Preprocessing and models fit on training data only; direct split leakage is rejected and coincident feature patterns are reported separately.",
        "custom_preview": "Preview & Fingerprint",
        "custom_run": "Train & Evaluate Privately (Offline)",
        "score_intro": "Score a local unlabelled 8-column CSV offline without requiring an IoT-23 cache. Accuracy metrics are never invented without ground truth.",
        "score_sample": "Save Sample 8-Column CSV",
        "score_run": "Score Locally (Offline)",
        "score_open_html": "Open HTML Queue",
        "score_top50": "Top {shown} of {n} flows (RF rank; source: {src}; unlabelled - no accuracy estimate)",
        "privacy_title": "Privacy Center & Separate Public Help",
        "privacy_mode_private": "Current Mode: PRIVATE_OFFLINE (External network egress blocked by app policy)",
        "privacy_mode_public": "Current Mode: PUBLIC_HELP (Private workspace closed; closed-topic public help only)",
        "privacy_selftest": "Run Local Privacy Self-Test",
        "privacy_clear_audit": "Clear Audit Log",
        "privacy_enter_public": "Enter Separate Public Help Session",
        "privacy_return_private": "Return to Private Offline Mode",
        "privacy_boundaries": (
            "Enforced in code: Default-deny network policy, zero app-initiated egress while private workspace is active, "
            "unknown-origin fail-closed, closed-topic public catalog only, Windows Credential Manager for secrets, "
            "and disabled local stdio MCP.\n"
            "Outside app control: OS/network monitoring, user manually copying files outside AegisMCP, "
            "or third-party provider logging of explicitly approved public questions."
        ),
        "public_ask_offline": "Show Offline Explanation & Synthetic Example",
        "public_ask_remote": "Preview & Send to Enabled Provider (Public Only)",
        "reports_open_private": "Open Private Report",
        "reports_open_public": "Open Public Report",
        "reports_open_folder": "Open Folder",
        "reports_export_csv": "Save metrics.csv Copy",
        "reports_delete_failed": "Delete Failed Run",
        "state_empty_title": "No run loaded yet",
        "state_empty_msg": "Run the Bundled Demo offline, import custom logs, or run optional IoT-23 setup from Overview.",
        "settings_tab_general": "General & Storage",
        "settings_tab_providers": "Model Providers (Optional)",
        "settings_tab_mcp": "External MCP (Optional)",
        "settings_theme": "Theme",
        "theme_light": "Light",
        "theme_dark": "Dark",
        "theme_system": "System",
        "settings_data_dir": "Data & runs folder",
        "settings_open_logs": "Open Logs Folder",
        "settings_clear_cache": "Backup & Clear IoT-23 Cache",
        "settings_clear_cache_confirm": "Move data/cache to a timestamped backup folder (not permanently deleted)?",
        "about_title": "About AegisMCP & Licenses",
        "about_body": (
            "AegisMCP Desktop v{ver} (Frozen Science Core v{core})\n"
            "Local CPU-only Windows desktop app (English LTR). Zero required API keys or paid services.\n"
            "Benchmark Dataset: IoT-23 (Stratosphere Lab / CTU), DOI: 10.5281/zenodo.4743746, CC BY 4.0.\n"
            "Licenses: PyQt6 (GPLv3), Qt 6 (LGPLv3), NumPy/SciPy/scikit-learn/pandas (BSD-3), MCP SDK (MIT)."
        ),
        "err_title": "Error",
        "err_offline": "Cannot reach remote host. Check your connection and retry.",
        "err_integrity": "Data integrity check (SHA-256) failed. Stopped to protect results.",
        "err_disk": "Could not write to disk or insufficient space.",
        "err_input": "Invalid input or missing file.",
        "err_internal": "Internal error. Check logs/aegis.log for sanitized details.",
        "delete_confirm": "Delete this failed/incomplete run?\n{rid}",
        "task_cancelled": "Task cancelled.",
        "variant_original": "original",
        "variant_masked": "masked",
        "state_complete": "Complete",
        "state_failed": "Failed",
        "state_incomplete": "Incomplete",
        "use_mcp": "Use built-in in-memory MCP tools (recommended)",
        "explain_local": "Explain Locally",
        "privacy_receipt": "Privacy Receipt",
        "reduced_motion": "Reduced motion (disable UI transitions)",
        "rehash_cache": "Rehash Cache (Async)",
        "btn_inspect_evidence": "Inspect Local Evidence",
        "btn_import_local_ref": "Import Verified Local Files",
        "custom_template": "Save Labelled CSV Template",
        "posthoc_title": "Post-Hoc Exploratory Comparison (Separate from Frozen Reference)",
        "posthoc_btn": "Post-Hoc Lookup",
        "chart_toggle_show": "Show Chart",
        "chart_toggle_hide": "Hide Chart",
        "explain_toggle_show": "Show Explanation",
        "explain_toggle_hide": "Hide Explanation",
        "blind_practice_badge": "[Practice Attempt - labels previously revealed this session]",
        "blind_practice_note": "Previous attempt revealed these labels during this session. Subsequent attempts are marked as practice.",
        "effective_k_note": "Requested K={req} (effective K={eff})",
        "tab_privacy_center": "Privacy Center",
        "tab_public_help": "Separate Public Help",
        "grp_offline_exp": "Deterministic Offline Explanation & Synthetic Example",
        "grp_remote_exp": "Untrusted Remote Guidance (Separate from Measured Evidence)",
        "no_provider_enabled": "No provider enabled",
        "data_tab_behavior": "Behavior & Visibility (Offline)",
        "beh_intro": "Read-only local Zeek conn.log analysis with per-session random aliases (separate from frozen 8-feature model rankings). Never infers compromise or clean status alone.",
        "beh_analyze": "Refresh (Incremental)",
        "beh_guide": "How to Get Logs",
        "beh_save_sample": "Save Sample conn.log",
        "beh_checklist_refresh": "Refresh Public Checklists (Fixed Exercise)",
        "beh_checklist_reset": "Reset Cached Checklists",
        "inv_prov_show": "Show Tool Provenance",
        "inv_prov_hide": "Hide Tool Provenance",
        "chart_imp_title_masked": "Permutation Importance (Original Data Only - Global AUC Sensitivity)",
        "blind_detail_placeholder": "Select a row to inspect its 8 observed features and units (scores, votes, and labels stay hidden until reveal).",
    }
}


def tr(lang: str, key: str, **kwargs: object) -> str:
    """Always return English text regardless of legacy lang argument."""
    del lang
    template = STRINGS["en"].get(key, key)
    return template.format(**kwargs) if kwargs else template
