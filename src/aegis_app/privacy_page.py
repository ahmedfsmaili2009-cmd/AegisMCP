"""Privacy Center & Separate Public Help page (uses shared authoritative SessionState)."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from aegis.checklists import (
    compare_checklist_against_offline,
    load_cached_checklists,
    reset_cached_checklists,
)
from aegis.privacy import (
    SessionMode,
    SessionState,
    clear_audit,
    payload_digest,
    prune_audit,
    read_audit,
    record_audit,
)
from aegis.providers import (
    PROVIDER_SPECS,
    preview_checklist_exercise,
    preview_public_request,
)
from aegis.public_help import get_offline_answer, list_topics
from aegis_app.i18n import tr
from aegis_app.settings import AppSettings
from aegis_app.tasks import TaskRunner
from aegis_app.ui_kit.pyqt6_components import StudioButton


class PrivacyHelpPage(QWidget):
    """Houses Privacy Center (mode, audit log, Privacy Receipt, self-test) and Separate Public Help."""

    def __init__(
        self,
        *,
        work: Path,
        runner: TaskRunner,
        get_settings: Callable[[], AppSettings],
        on_mode_change: Callable[[SessionMode], None],
        session_state: SessionState,
        lang: str = "en",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._work = Path(work)
        self._runner = runner
        self._get_settings = get_settings
        self._on_mode_change = on_mode_change
        self._session_state = session_state
        self._lang = lang
        self._build_ui()

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSpacing(10)

        self.title_lbl = QLabel(tr(self._lang, "privacy_title"))
        self.title_lbl.setObjectName("PageTitle")
        lay.addWidget(self.title_lbl)

        mode_row = QHBoxLayout()
        self.mode_lbl = QLabel(tr(self._lang, "privacy_mode_private"))
        self.mode_lbl.setObjectName("BannerText")
        self.mode_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.enter_public_btn = StudioButton(tr(self._lang, "privacy_enter_public"), variant="secondary")
        self.enter_public_btn.clicked.connect(self._enter_public_mode)
        self.return_private_btn = StudioButton(tr(self._lang, "privacy_return_private"), variant="primary")
        self.return_private_btn.setVisible(False)
        self.return_private_btn.clicked.connect(self._return_private_mode)
        mode_row.addWidget(self.mode_lbl, 1)
        mode_row.addWidget(self.enter_public_btn)
        mode_row.addWidget(self.return_private_btn)
        lay.addLayout(mode_row)

        self.receipt_lbl = QLabel(f"{tr(self._lang, 'privacy_receipt')}: scope=local_offline · decision=LOCAL_ONLY · transport=not_attempted")
        self.receipt_lbl.setObjectName("Muted")
        self.receipt_lbl.setWordWrap(True)
        self.receipt_lbl.setTextFormat(Qt.TextFormat.PlainText)
        self.receipt_lbl.setAccessibleName("Compact local Privacy Receipt")
        lay.addWidget(self.receipt_lbl)

        self.tabs = QTabWidget()
        lay.addWidget(self.tabs, 1)

        # Tab 1: Privacy Center
        priv_tab = QWidget()
        pl = QVBoxLayout(priv_tab)
        self.boundaries_lbl = QLabel(tr(self._lang, "privacy_boundaries"))
        self.boundaries_lbl.setWordWrap(True)
        self.boundaries_lbl.setObjectName("Muted")
        self.boundaries_lbl.setTextFormat(Qt.TextFormat.PlainText)
        pl.addWidget(self.boundaries_lbl)

        ctl = QHBoxLayout()
        self.selftest_btn = StudioButton(tr(self._lang, "privacy_selftest"), variant="primary")
        self.selftest_btn.clicked.connect(self._run_selftest)
        self.refresh_audit_btn = StudioButton(tr(self._lang, "refresh"), variant="secondary")
        self.refresh_audit_btn.clicked.connect(self.refresh_audit)
        self.clear_audit_btn = StudioButton(tr(self._lang, "privacy_clear_audit"), variant="danger")
        self.clear_audit_btn.clicked.connect(self._clear_audit)
        ctl.addWidget(self.selftest_btn)
        ctl.addWidget(self.refresh_audit_btn)
        ctl.addWidget(self.clear_audit_btn)
        ctl.addStretch()
        pl.addLayout(ctl)

        self.selftest_out = QPlainTextEdit()
        self.selftest_out.setReadOnly(True)
        self.selftest_out.setMaximumHeight(135)
        self.selftest_out.setAccessibleName("Privacy self-test results")
        pl.addWidget(self.selftest_out)

        self.audit_table = QTableWidget(0, 7)
        self.audit_table.setHorizontalHeaderLabels(["UTC Time", "Mode", "Purpose", "Host", "Decision", "Outcome", "Reason"])
        self.audit_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.audit_table.setAccessibleName("Privacy policy audit table")
        hh = self.audit_table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        pl.addWidget(self.audit_table, 1)
        self.tabs.addTab(priv_tab, tr(self._lang, "tab_privacy_center"))

        # Tab 2: Separate Public Help
        help_tab = QWidget()
        hl = QVBoxLayout(help_tab)

        pick_row = QHBoxLayout()
        self.topic_combo = QComboBox()
        self.topic_combo.setAccessibleName("Public help topic selector")
        self._populate_topics()
        self.provider_combo = QComboBox()
        self.provider_combo.setAccessibleName("Enabled model provider selector")
        self.ask_offline_btn = StudioButton(tr(self._lang, "public_ask_offline"), variant="primary")
        self.ask_offline_btn.clicked.connect(self._show_offline_answer)
        self.ask_remote_btn = StudioButton(tr(self._lang, "public_ask_remote"), variant="secondary")
        self.ask_remote_btn.setEnabled(False)
        self.ask_remote_btn.clicked.connect(self._ask_remote_with_approval)
        pick_row.addWidget(self.topic_combo, 2)
        pick_row.addWidget(self.provider_combo, 1)
        hl.addLayout(pick_row)

        ask_row = QHBoxLayout()
        ask_row.addWidget(self.ask_offline_btn)
        ask_row.addWidget(self.ask_remote_btn)
        ask_row.addStretch()
        hl.addLayout(ask_row)

        self.grp_off = QGroupBox(tr(self._lang, "grp_offline_exp"))
        gl1 = QVBoxLayout(self.grp_off)
        self.offline_box = QPlainTextEdit()
        self.offline_box.setReadOnly(True)
        self.offline_box.setAccessibleName("Offline explanation text")
        gl1.addWidget(self.offline_box)
        hl.addWidget(self.grp_off, 1)

        self.grp_rem = QGroupBox(tr(self._lang, "grp_remote_exp"))
        gl2 = QVBoxLayout(self.grp_rem)
        self.remote_box = QPlainTextEdit()
        self.remote_box.setReadOnly(True)
        self.remote_box.setAccessibleName("Remote guidance text")
        gl2.addWidget(self.remote_box)
        hl.addWidget(self.grp_rem, 1)

        chk_row = QHBoxLayout()
        self.refresh_chk_btn = StudioButton(tr(self._lang, "beh_checklist_refresh"), variant="secondary")
        self.refresh_chk_btn.setEnabled(False)
        self.refresh_chk_btn.clicked.connect(lambda _c: self._refresh_public_checklists())
        self.reset_chk_btn = StudioButton(tr(self._lang, "beh_checklist_reset"), variant="danger")
        self.reset_chk_btn.clicked.connect(lambda _c: self._reset_public_checklists())
        self.chk_status_lbl = QLabel("")
        self.chk_status_lbl.setObjectName("Muted")
        self.chk_status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        chk_row.addWidget(self.refresh_chk_btn)
        chk_row.addWidget(self.reset_chk_btn)
        chk_row.addWidget(self.chk_status_lbl, 1)
        hl.addLayout(chk_row)

        self.tabs.addTab(help_tab, tr(self._lang, "tab_public_help"))
        self.refresh_providers()
        self.refresh_audit()
        self._refresh_checklist_status()
        self._show_offline_answer()

    def set_lang(self, lang: str) -> None:
        self._lang = lang
        self.title_lbl.setText(tr(lang, "privacy_title"))
        self.boundaries_lbl.setText(tr(lang, "privacy_boundaries"))
        self.selftest_btn.setText(tr(lang, "privacy_selftest"))
        self.refresh_audit_btn.setText(tr(lang, "refresh"))
        self.clear_audit_btn.setText(tr(lang, "privacy_clear_audit"))
        self.enter_public_btn.setText(tr(lang, "privacy_enter_public"))
        self.return_private_btn.setText(tr(lang, "privacy_return_private"))
        self.ask_offline_btn.setText(tr(lang, "public_ask_offline"))
        self.ask_remote_btn.setText(tr(lang, "public_ask_remote"))
        self.refresh_chk_btn.setText(tr(lang, "beh_checklist_refresh"))
        self.reset_chk_btn.setText(tr(lang, "beh_checklist_reset"))
        self.tabs.setTabText(0, tr(lang, "tab_privacy_center"))
        self.tabs.setTabText(1, tr(lang, "tab_public_help"))
        self.grp_off.setTitle(tr(lang, "grp_offline_exp"))
        self.grp_rem.setTitle(tr(lang, "grp_remote_exp"))
        self.audit_table.setHorizontalHeaderLabels(
            ["UTC Time", "Mode", "Purpose", "Host", "Decision", "Outcome", "Reason"]
        )
        self.refresh_providers()
        self._populate_topics()
        self._sync_mode_ui()
        self._show_offline_answer()

    def set_receipt(self, receipt: dict[str, Any]) -> None:
        scope = receipt.get("scope", "local")
        dec = receipt.get("decision", "LOCAL_ONLY")
        out = receipt.get("transport_outcome", "not_attempted")
        dest = receipt.get("destination", "none")
        sent = receipt.get("bytes_sent", "unknown")
        recv = receipt.get("bytes_received", "unknown")
        self.receipt_lbl.setText(
            f"{tr(self._lang, 'privacy_receipt')}: scope={scope} · decision={dec} · "
            f"dest={dest} · outcome={out} · bytes={sent}/{recv}"
        )

    def _populate_topics(self) -> None:
        cur = str(self.topic_combo.currentData() or "roc_auc")
        self.topic_combo.blockSignals(True)
        self.topic_combo.clear()
        for item in list_topics(self._lang):
            self.topic_combo.addItem(item["title"], item["topic_id"])
        idx = self.topic_combo.findData(cur)
        if idx >= 0:
            self.topic_combo.setCurrentIndex(idx)
        self.topic_combo.blockSignals(False)

    def refresh_providers(self) -> None:
        cfg = self._get_settings()
        self.provider_combo.clear()
        for pid, pcfg in cfg.providers.items():
            if pcfg.get("enabled") and pcfg.get("model_id"):
                spec = PROVIDER_SPECS.get(pid)
                label = f"{spec.display_name if spec else pid} ({pcfg['model_id']})"
                self.provider_combo.addItem(label, pid)
        if self.provider_combo.count() == 0:
            self.provider_combo.addItem(tr(self._lang, "no_provider_enabled"), "")
        self._sync_mode_ui()

    def _sync_mode_ui(self) -> None:
        is_trans = self._session_state.transitioning
        is_pub = self._session_state.mode == SessionMode.PUBLIC_HELP
        if is_trans:
            self.mode_lbl.setText(f"Transitioning... ({self._session_state.transition_reason})")
        else:
            self.mode_lbl.setText(
                tr(self._lang, "privacy_mode_public" if is_pub else "privacy_mode_private")
            )
        self.enter_public_btn.setVisible(not is_pub)
        self.enter_public_btn.setEnabled(not is_trans)
        self.return_private_btn.setVisible(is_pub)
        self.return_private_btn.setEnabled(not is_trans)
        has_prov = bool(self.provider_combo.currentData())
        allow_remote = is_pub and not is_trans and has_prov and not self._runner.is_running()
        self.ask_remote_btn.setEnabled(allow_remote)
        self.refresh_chk_btn.setEnabled(allow_remote)

    def _enter_public_mode(self) -> None:
        self.remote_box.clear()
        self._on_mode_change(SessionMode.PUBLIC_HELP)
        self._sync_mode_ui()
        self.tabs.setCurrentIndex(1)

    def _return_private_mode(self) -> None:
        self.remote_box.clear()
        self._on_mode_change(SessionMode.PRIVATE_OFFLINE)
        self._sync_mode_ui()

    def _run_selftest(self) -> None:
        self.selftest_out.setPlainText("Running local privacy self-test (synthetic DIAGNOSTIC)...")
        self._runner.start("privacy_self_test", work=str(self._work))

    def display_selftest_result(self, result: dict[str, Any]) -> None:
        lines = [f"Overall: {'PASS' if result.get('passed') else 'FAIL'} ({result.get('time_utc', '')})"]
        for chk in result.get("checks", []):
            status = "PASS" if chk.get("passed") else "FAIL"
            lines.append(f"  [{status}] {chk.get('name')}: {chk.get('detail')}")
        self.selftest_out.setPlainText("\n".join(lines))
        self.set_receipt({"scope": "privacy_self_test", "decision": "DIAGNOSTIC", "destination": "loopback_only", "transport_outcome": "diagnostic_only"})
        self.refresh_audit()

    def refresh_audit(self) -> None:
        prune_audit(self._work, self._get_settings().retention_days)
        rows = read_audit(self._work, limit=60)
        self.audit_table.setRowCount(len(rows))
        for i, item in enumerate(reversed(rows)):
            for c, key in enumerate(("time_utc", "mode", "purpose", "host", "decision", "transport_outcome", "reason")):
                self.audit_table.setItem(i, c, QTableWidgetItem(str(item.get(key, ""))))

    def _clear_audit(self) -> None:
        clear_audit(self._work)
        self.refresh_audit()

    def _show_offline_answer(self) -> None:
        tid = str(self.topic_combo.currentData() or "roc_auc")
        ans = get_offline_answer(tid, self._lang)
        self.offline_box.setPlainText(
            f"{ans['title']}\n\n{ans['answer']}\n\n{ans['synthetic_example']}\n\n[Source: Offline Deterministic Catalog]"
        )
        self.set_receipt(
            {
                "scope": f"offline_topic:{tid}",
                "decision": "LOCAL_ONLY",
                "destination": "none",
                "transport_outcome": "not_attempted",
                "bytes_sent": 0,
                "bytes_received": 0,
            }
        )

    def _ask_remote_with_approval(self, *, skip_dialog_for_test: bool = False) -> None:
        if self._session_state.mode != SessionMode.PUBLIC_HELP or self._session_state.transitioning:
            return
        pid = str(self.provider_combo.currentData() or "")
        if not pid:
            return
        cfg = self._get_settings()
        pcfg = cfg.providers.get(pid, {})
        if not bool(pcfg.get("enabled", False)):
            return
        tid = str(self.topic_combo.currentData() or "roc_auc")
        model_id = str(pcfg.get("model_id", ""))
        timeout = int(pcfg.get("timeout_seconds", 30))
        max_tokens = int(pcfg.get("max_tokens", 512))
        preview = preview_public_request(
            pid,
            str(pcfg.get("endpoint", "")),
            model_id,
            tid,
            lang=self._lang,
            max_tokens=max_tokens,
        )
        body_sha = payload_digest(preview["body_bytes"])
        fee_note = "Note: Cloud provider usage may incur fees.\n" if preview["may_incur_fees"] else ""
        msg = (
            f"Session Generation: #{self._session_state.generation}\n"
            f"Destination: {preview['url']}\n"
            f"Provider / Model: {preview['display_name']} / {model_id}\n"
            f"Limits: max_tokens={max_tokens}, timeout={timeout}s, single-use, expires in 120s\n"
            f"Canonical Payload SHA-256: {body_sha}\n"
            f"{fee_note}"
            f"{preview['notice']}\n\n"
            f"Exact payload:\n{json.dumps(preview['payload'], indent=2, ensure_ascii=False)}"
        )
        if not skip_dialog_for_test:
            ans = QMessageBox.question(
                self,
                "Approve Single-Use Public Help Request",
                msg,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                self.remote_box.clear()
                self.set_receipt(
                    {
                        "scope": "public_help",
                        "decision": "DECLINED",
                        "destination": preview["url"],
                        "transport_outcome": "user_cancelled",
                        "bytes_sent": 0,
                        "bytes_received": 0,
                    }
                )
                record_audit(
                    self._work,
                    mode=self._session_state.mode,
                    purpose="public_help",
                    decision="BLOCKED",
                    reason="User declined single-use public request approval",
                    method="POST",
                    transport_outcome="user_cancelled",
                )
                self.refresh_audit()
                return
        grant = self._session_state.issue_grant(
            operation="public_help",
            url=preview["url"],
            model_id=model_id,
            body=preview["body_bytes"],
            max_tokens=max_tokens,
            timeout_seconds=timeout,
            max_uses=1,
            ttl_seconds=120,
        )
        record_audit(
            self._work,
            mode=self._session_state.mode,
            purpose="public_help",
            decision="APPROVED",
            reason=f"Single-use grant issued (gen={grant.session_gen})",
            method="POST",
            grant_id=grant.grant_id,
            transport_outcome="approved_pending_send",
        )
        snapshot = self._session_state.snapshot(grant=grant, consume=True)
        self.remote_box.clear()
        self.remote_box.setPlainText("Sending approved closed public question in isolated worker...")
        self.set_receipt(
            {
                "scope": "public_help",
                "decision": "PENDING",
                "destination": preview["url"],
                "transport_outcome": "pending",
                "bytes_sent": len(preview["body_bytes"]),
                "bytes_received": "unknown",
            }
        )
        self._runner.start(
            "public_help_remote",
            work=str(self._work),
            provider_id=pid,
            endpoint=str(pcfg.get("endpoint", "")),
            model_id=model_id,
            topic_id=tid,
            lang=self._lang,
            timeout=timeout,
            max_tokens=max_tokens,
            session_snapshot=snapshot,
        )

    def display_remote_answer(self, result: dict[str, Any]) -> None:
        usage = result.get("usage") or {}
        usage_str = f"\n\nUsage: {json.dumps(usage)}" if usage else ""
        self.remote_box.setPlainText(
            f"[UNTRUSTED REMOTE GUIDANCE • {result.get('provider')} / {result.get('model_id')}]\n"
            f"Separate from measured local evidence.\n\n"
            f"{result.get('untrusted_remote_text', '')}{usage_str}"
        )
        if isinstance(result.get("receipt"), dict):
            self.set_receipt(result["receipt"])
        self.refresh_audit()

    def _refresh_checklist_status(self) -> None:
        cached = load_cached_checklists(self._work)
        cmp_info = compare_checklist_against_offline(cached)
        if not cmp_info["has_cache"]:
            self.chk_status_lbl.setText("Active checklist: built-in offline default")
        else:
            same_txt = "matches offline order" if cmp_info["same_as_offline"] else "differs from offline order"
            self.chk_status_lbl.setText(
                f"Active checklist: cached {cmp_info['provider_id']}/{cmp_info['model_id']} ({same_txt})"
            )

    def _reset_public_checklists(self) -> None:
        reset_cached_checklists(self._work)
        self._refresh_checklist_status()

    def _refresh_public_checklists(self, *, skip_dialog_for_test: bool = False) -> None:
        if self._session_state.mode != SessionMode.PUBLIC_HELP or self._session_state.transitioning:
            return
        pid = str(self.provider_combo.currentData() or "")
        if not pid:
            return
        cfg = self._get_settings()
        pcfg = cfg.providers.get(pid, {})
        if not bool(pcfg.get("enabled", False)):
            return
        model_id = str(pcfg.get("model_id", ""))
        timeout = int(pcfg.get("timeout_seconds", 30))
        preview = preview_checklist_exercise(pid, str(pcfg.get("endpoint", "")), model_id, lang=self._lang)
        body_sha = payload_digest(preview["body_bytes"])
        fee_note = "Note: Cloud provider usage may incur fees.\n" if preview["may_incur_fees"] else ""
        msg = (
            f"Session Generation: #{self._session_state.generation}\n"
            f"Destination: {preview['url']}\n"
            f"Provider / Model: {preview['display_name']} / {model_id}\n"
            f"Catalog: {preview['catalog_version']} | max_tokens=200 | timeout={timeout}s | single-use\n"
            f"Canonical Payload SHA-256: {body_sha}\n"
            f"{fee_note}"
            f"{preview['notice']}\n\n"
            f"Exact payload:\n{json.dumps(preview['payload'], indent=2, ensure_ascii=False)}"
        )
        if not skip_dialog_for_test:
            ans = QMessageBox.question(
                self,
                "Approve Fixed Public Checklist Exercise",
                msg,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                self.remote_box.clear()
                self.set_receipt(
                    {
                        "scope": "public_checklist_refresh",
                        "decision": "DECLINED",
                        "destination": preview["url"],
                        "transport_outcome": "user_cancelled",
                        "bytes_sent": 0,
                        "bytes_received": 0,
                    }
                )
                record_audit(
                    self._work,
                    mode=self._session_state.mode,
                    purpose="public_help",
                    decision="BLOCKED",
                    reason="User declined fixed public checklist exercise",
                    method="POST",
                    transport_outcome="user_cancelled",
                )
                self.refresh_audit()
                return
        grant = self._session_state.issue_grant(
            operation="public_help",
            url=preview["url"],
            model_id=model_id,
            body=preview["body_bytes"],
            max_tokens=200,
            timeout_seconds=timeout,
            max_uses=1,
            ttl_seconds=120,
        )
        snapshot = self._session_state.snapshot(grant=grant, consume=True)
        self.remote_box.clear()
        self.remote_box.setPlainText("Refreshing fixed public analyst checklists in isolated worker...")
        self.set_receipt(
            {
                "scope": "public_checklist_refresh",
                "decision": "PENDING",
                "destination": preview["url"],
                "transport_outcome": "pending",
                "bytes_sent": len(preview["body_bytes"]),
                "bytes_received": "unknown",
            }
        )
        self._runner.start(
            "public_checklist_refresh",
            work=str(self._work),
            provider_id=pid,
            endpoint=str(pcfg.get("endpoint", "")),
            model_id=model_id,
            lang=self._lang,
            timeout=timeout,
            session_snapshot=snapshot,
        )

    def display_checklist_refresh(self, result: dict[str, Any]) -> None:
        self._refresh_checklist_status()
        cmp_info = compare_checklist_against_offline(result.get("cached_record"))
        self.remote_box.setPlainText(
            f"[VALIDATED PUBLIC CHECKLIST CACHE • {result.get('provider')} / {result.get('model_id')}]\n"
            f"Catalog: {result.get('catalog_version')}\n"
            f"{json.dumps(cmp_info.get('categories', {}), indent=2)}\n"
            f"{cmp_info.get('note', '')}"
        )
        if isinstance(result.get("receipt"), dict):
            self.set_receipt(result["receipt"])
        self.refresh_audit()
