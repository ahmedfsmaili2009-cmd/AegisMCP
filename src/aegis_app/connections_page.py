"""Optional Model Providers and External Streamable HTTP MCP settings widgets.

All integrations are OFF by default. Test/Discover/Call actions are disabled AND guarded
against the shared authoritative SessionState (never dispatch in PRIVATE_OFFLINE or when
disabled). Secrets are stored in Windows Credential Manager bound to their endpoint origin.
Any settings edit or key change revokes active ApprovalGrants. Local stdio MCP is disabled.
"""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from pathlib import Path
from typing import Any

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from aegis import credentials
from aegis.mcp_client import MCP_PROTOCOL_VERSION
from aegis.privacy import (
    PrivacyError,
    SessionMode,
    SessionState,
    canonical_origin,
    record_audit,
)
from aegis.providers import PROVIDER_SPECS
from aegis.public_help import list_topics
from aegis_app.settings import AppSettings, save_settings
from aegis_app.tasks import TaskRunner
from aegis_app.ui_kit.pyqt6_components import StudioButton


def _provider_tier_tag(pid: str, may_incur_fees: bool, local_only: bool) -> str:
    if local_only:
        return " [Local loopback · $0]"
    if pid == "gemini":
        return " [Cloud · free tier possible / paid usage]"
    if may_incur_fees:
        return " [Cloud · may incur fees]"
    return " [Cloud]"


class ProvidersSettingsWidget(QWidget):
    """Configure optional Model Providers (Ollama, LM Studio, OpenAI-compatible, OpenAI, Gemini, Anthropic)."""

    def __init__(
        self,
        *,
        work: Path,
        runner: TaskRunner,
        get_settings: Callable[[], AppSettings],
        on_changed: Callable[[], None],
        session_state: SessionState,
        on_receipt: Callable[[dict[str, Any]], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._work = Path(work)
        self._runner = runner
        self._get_settings = get_settings
        self._on_changed = on_changed
        self._session_state = session_state
        self._on_receipt = on_receipt
        self._loading = False
        self._lang = "en"
        self._build_ui()

    def _revoke_and_cancel(self) -> None:
        self._session_state.revoke_all_grants()
        if self._runner.is_running():
            self._runner.cancel()

    def _on_form_edited(self, *_args: object) -> None:
        if not self._loading:
            self._revoke_and_cancel()

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setSpacing(10)

        self.note_lbl = QLabel(
            "All Model Providers are OFF by default and usable ONLY in Separate Public Help mode with closed topics. "
            "API keys are stored in Windows Credential Manager bound to their approved endpoint origin. "
            "Local models run free on loopback; cloud services may incur fees and are never selected as paid fallbacks."
        )
        self.note_lbl.setWordWrap(True)
        self.note_lbl.setObjectName("Muted")
        self.note_lbl.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.note_lbl)

        r0 = QHBoxLayout()
        self.lbl_prov = QLabel("Provider:")
        r0.addWidget(self.lbl_prov)
        self.prov_combo = QComboBox()
        self.prov_combo.setAccessibleName("Model provider selector")
        for pid, spec in PROVIDER_SPECS.items():
            self.prov_combo.addItem(spec.display_name + _provider_tier_tag(pid, spec.may_incur_fees, spec.local_only), pid)
        self.prov_combo.currentIndexChanged.connect(self._load_selected)
        r0.addWidget(self.prov_combo, 1)
        self.enabled_chk = QCheckBox("Enable for Public Help only")
        self.enabled_chk.setAccessibleName("Enable selected model provider")
        self.enabled_chk.toggled.connect(self._on_enabled_toggled)
        r0.addWidget(self.enabled_chk)
        lay.addLayout(r0)

        r1 = QHBoxLayout()
        self.lbl_endpoint = QLabel("Endpoint:")
        r1.addWidget(self.lbl_endpoint)
        self.endpoint_edit = QLineEdit()
        self.endpoint_edit.setAccessibleName("Provider endpoint URL")
        self.endpoint_edit.textChanged.connect(self._refresh_key_binding_status)
        self.endpoint_edit.textEdited.connect(self._on_form_edited)
        r1.addWidget(self.endpoint_edit, 1)
        lay.addLayout(r1)

        r2 = QHBoxLayout()
        self.lbl_model = QLabel("Model ID:")
        r2.addWidget(self.lbl_model)
        self.model_edit = QLineEdit()
        self.model_edit.setPlaceholderText("e.g. llama3.2, gpt-4o-mini, gemini-2.5-flash")
        self.model_edit.setAccessibleName("Provider model identifier")
        self.model_edit.textEdited.connect(self._on_form_edited)
        r2.addWidget(self.model_edit, 1)
        self.lbl_timeout = QLabel("Timeout (s):")
        r2.addWidget(self.lbl_timeout)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(5, 120)
        self.timeout_spin.setValue(30)
        self.timeout_spin.setAccessibleName("Provider timeout seconds")
        self.timeout_spin.valueChanged.connect(self._on_form_edited)
        r2.addWidget(self.timeout_spin)
        self.lbl_tokens = QLabel("Max tokens:")
        r2.addWidget(self.lbl_tokens)
        self.tokens_spin = QSpinBox()
        self.tokens_spin.setRange(32, 4096)
        self.tokens_spin.setValue(512)
        self.tokens_spin.setAccessibleName("Provider max tokens")
        self.tokens_spin.valueChanged.connect(self._on_form_edited)
        r2.addWidget(self.tokens_spin)
        lay.addLayout(r2)

        r3 = QHBoxLayout()
        self.lbl_apikey = QLabel("API Key (Credential Manager):")
        r3.addWidget(self.lbl_apikey)
        self.key_edit = QLineEdit()
        self.key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_edit.setPlaceholderText("Enter key to store securely (never saved in settings.json)")
        self.key_edit.setAccessibleName("Provider API key input")
        self.key_edit.textEdited.connect(self._on_form_edited)
        self.save_key_btn = StudioButton("Store Key", variant="secondary")
        self.save_key_btn.clicked.connect(self._store_key)
        self.del_key_btn = StudioButton("Delete Key", variant="danger")
        self.del_key_btn.clicked.connect(self._delete_key)
        self.key_status_lbl = QLabel("")
        self.key_status_lbl.setObjectName("Muted")
        self.key_status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        r3.addWidget(self.key_edit, 1)
        r3.addWidget(self.save_key_btn)
        r3.addWidget(self.del_key_btn)
        r3.addWidget(self.key_status_lbl)
        lay.addLayout(r3)

        r4 = QHBoxLayout()
        self.save_btn = StudioButton("Save Provider Settings", variant="primary")
        self.save_btn.clicked.connect(self._save_selected)
        self.test_btn = StudioButton("Test Connection", variant="secondary")
        self.test_btn.clicked.connect(self._test_conn)
        self.discover_btn = StudioButton("Discover Models", variant="secondary")
        self.discover_btn.clicked.connect(self._discover)
        r4.addWidget(self.save_btn)
        r4.addWidget(self.test_btn)
        r4.addWidget(self.discover_btn)
        r4.addStretch()
        lay.addLayout(r4)

        self.status_lbl = QLabel("")
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setObjectName("Muted")
        self.status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.status_lbl)
        lay.addStretch()
        self._load_selected()

    def set_lang(self, _lang: str = "en") -> None:
        self._lang = "en"
        self.note_lbl.setText(
            "All Model Providers are OFF by default and usable ONLY in Separate Public Help mode with closed topics. "
            "API keys are stored in Windows Credential Manager bound to their approved endpoint origin. "
            "Local models run free on loopback; cloud services may incur fees and are never selected as paid fallbacks."
        )
        self.enabled_chk.setText("Enable for Public Help only")
        self.save_btn.setText("Save Provider Settings")
        self.test_btn.setText("Test Connection")
        self.discover_btn.setText("Discover Models")
        self.save_key_btn.setText("Store Key")
        self.del_key_btn.setText("Delete Key")
        self.lbl_prov.setText("Provider:")
        self.lbl_endpoint.setText("Endpoint:")
        self.lbl_model.setText("Model ID:")
        self.lbl_timeout.setText("Timeout (s):")
        self.lbl_tokens.setText("Max tokens:")
        self.lbl_apikey.setText("API Key (Credential Manager):")

    def _current_pid(self) -> str:
        return str(self.prov_combo.currentData() or "ollama")

    def _refresh_key_binding_status(self) -> None:
        pid = self._current_pid()
        if not credentials.has_secret(f"provider_{pid}"):
            self.key_status_lbl.setText("Not set")
            return
        bound = credentials.get_bound_endpoint(f"provider_{pid}")
        cur_origin = canonical_origin(self.endpoint_edit.text().strip())
        if not bound:
            self.key_status_lbl.setText("Legacy unbound key (re-save to bind)")
        elif cur_origin and bound != cur_origin:
            self.key_status_lbl.setText("Reconfirm key (endpoint changed)")
        else:
            self.key_status_lbl.setText("Stored (origin-bound)")

    def sync_action_state(self) -> None:
        pid = self._current_pid()
        spec = PROVIDER_SPECS[pid]
        saved_cfg = self._get_settings().providers.get(pid, {})
        saved_enabled = bool(saved_cfg.get("enabled", False))
        is_pub = self._session_state.mode == SessionMode.PUBLIC_HELP and not self._session_state.transitioning
        allowed = is_pub and saved_enabled and self.enabled_chk.isChecked() and not self._runner.is_running()
        self.test_btn.setEnabled(allowed)
        self.discover_btn.setEnabled(allowed and spec.supports_discovery)

    def _on_enabled_toggled(self, _checked: bool) -> None:
        if not self._loading:
            self._revoke_and_cancel()
        self.sync_action_state()

    def _load_selected(self) -> None:
        self._loading = True
        try:
            pid = self._current_pid()
            spec = PROVIDER_SPECS[pid]
            cfg = self._get_settings().providers.get(pid, {})
            self.enabled_chk.blockSignals(True)
            self.enabled_chk.setChecked(bool(cfg.get("enabled", False)))
            self.enabled_chk.blockSignals(False)
            self.endpoint_edit.setText(str(cfg.get("endpoint") or spec.default_endpoint))
            self.model_edit.setText(str(cfg.get("model_id", "")))
            self.timeout_spin.setValue(int(cfg.get("timeout_seconds", 30)))
            self.tokens_spin.setValue(int(cfg.get("max_tokens", 512)))
            self.key_edit.clear()
        finally:
            self._loading = False
        self._refresh_key_binding_status()
        self.sync_action_state()

    def _save_selected(self) -> None:
        pid = self._current_pid()
        settings = self._get_settings()
        settings.providers[pid] = {
            "provider": pid,
            "enabled": self.enabled_chk.isChecked(),
            "endpoint": self.endpoint_edit.text().strip(),
            "model_id": self.model_edit.text().strip(),
            "timeout_seconds": int(self.timeout_spin.value()),
            "max_tokens": int(self.tokens_spin.value()),
        }
        save_settings(settings, self._work)
        self._revoke_and_cancel()
        self._session_state.set_integration_flags(
            providers={k: bool(v.get("enabled", False)) for k, v in settings.providers.items()}
        )
        self.status_lbl.setText(f"Saved {PROVIDER_SPECS[pid].display_name} settings (previous approvals revoked).")
        self.sync_action_state()
        self._on_changed()

    def _store_key(self) -> None:
        pid = self._current_pid()
        secret = self.key_edit.text().strip()
        endpoint = self.endpoint_edit.text().strip()
        if not secret:
            self.status_lbl.setText("Enter a non-empty API key first.")
            return
        if not canonical_origin(endpoint):
            self.status_lbl.setText("Enter a valid endpoint URL before binding a key.")
            return
        try:
            credentials.set_secret(f"provider_{pid}", secret, bound_endpoint=endpoint)
            self._revoke_and_cancel()
            self.key_edit.clear()
            self._refresh_key_binding_status()
            self.status_lbl.setText("Stored endpoint-bound secret in Windows Credential Manager.")
        except (OSError, ValueError, RuntimeError) as exc:
            self.status_lbl.setText(f"Could not store secret: {exc}")

    def _delete_key(self) -> None:
        pid = self._current_pid()
        credentials.delete_secret(f"provider_{pid}")
        self._revoke_and_cancel()
        self._refresh_key_binding_status()
        self.status_lbl.setText("Removed credential from Windows Credential Manager.")

    def _guard_and_snapshot(self, operation: str, pid: str, endpoint: str, timeout: int) -> dict | None:
        if self._session_state.mode != SessionMode.PUBLIC_HELP or self._session_state.transitioning:
            record_audit(
                self._work,
                mode=self._session_state.mode,
                purpose=operation,
                decision="BLOCKED",
                reason="Provider action blocked outside active PUBLIC_HELP session",
                method="GUI",
                transport_outcome="not_dispatched",
            )
            self.status_lbl.setText("Blocked: enter Separate Public Help mode before testing or discovering models.")
            return None
        cfg = self._get_settings().providers.get(pid, {})
        if not bool(cfg.get("enabled", False)):
            record_audit(
                self._work,
                mode=self._session_state.mode,
                purpose=operation,
                decision="BLOCKED",
                reason="Provider is disabled in settings",
                method="GUI",
                transport_outcome="not_dispatched",
            )
            self.status_lbl.setText("Blocked: enable and save this provider first.")
            return None
        if not canonical_origin(endpoint):
            self.status_lbl.setText("Blocked: invalid endpoint URL.")
            return None
        base = endpoint.rstrip("/")
        url = f"{base}/api/tags" if pid == "ollama" else f"{base}/models"
        try:
            grant = self._session_state.issue_grant(
                operation=operation,
                url=url,
                timeout_seconds=timeout,
                ttl_seconds=60,
                max_uses=1,
            )
        except PrivacyError as exc:
            self.status_lbl.setText(f"Blocked: {exc}")
            return None
        return self._session_state.snapshot(grant=grant, consume=True)

    def _test_conn(self) -> None:
        pid = self._current_pid()
        endpoint = self.endpoint_edit.text().strip()
        timeout = int(self.timeout_spin.value())
        snapshot = self._guard_and_snapshot("provider_test", pid, endpoint, timeout)
        if snapshot is None:
            return
        self.status_lbl.setText("Testing connection in isolated worker...")
        if self._on_receipt is not None:
            base = endpoint.rstrip("/")
            url = f"{base}/api/tags" if pid == "ollama" else f"{base}/models"
            self._on_receipt(
                {"scope": "provider_test", "decision": "PENDING", "destination": url, "transport_outcome": "pending", "bytes_sent": 0, "bytes_received": "unknown"}
            )
        self._runner.start(
            "provider_test",
            work=str(self._work),
            provider_id=pid,
            endpoint=endpoint,
            timeout=timeout,
            session_snapshot=snapshot,
        )

    def _discover(self) -> None:
        pid = self._current_pid()
        endpoint = self.endpoint_edit.text().strip()
        timeout = int(self.timeout_spin.value())
        snapshot = self._guard_and_snapshot("provider_discover", pid, endpoint, timeout)
        if snapshot is None:
            return
        self.status_lbl.setText("Discovering models in isolated worker...")
        if self._on_receipt is not None:
            base = endpoint.rstrip("/")
            url = f"{base}/api/tags" if pid == "ollama" else f"{base}/models"
            self._on_receipt(
                {"scope": "provider_discover", "decision": "PENDING", "destination": url, "transport_outcome": "pending", "bytes_sent": 0, "bytes_received": "unknown"}
            )
        self._runner.start(
            "provider_discover",
            work=str(self._work),
            provider_id=pid,
            endpoint=endpoint,
            timeout=timeout,
            session_snapshot=snapshot,
        )

    def show_status(self, text: str) -> None:
        self.status_lbl.setText(text)

    def apply_discovered_models(self, models: list[str]) -> None:
        if models:
            if not self.model_edit.text().strip():
                self.model_edit.setText(models[0])
            self.status_lbl.setText(f"Discovered {len(models)} model(s): {', '.join(models[:8])}")
        else:
            self.status_lbl.setText("No models returned by endpoint.")


class McpConnectionsWidget(QWidget):
    """Manage optional Streamable HTTP MCP 2025-11-25 connections + explicit user tool calls."""

    def __init__(
        self,
        *,
        work: Path,
        runner: TaskRunner,
        get_settings: Callable[[], AppSettings],
        on_changed: Callable[[], None],
        session_state: SessionState,
        on_receipt: Callable[[dict[str, Any]], None] | None = None,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self._work = Path(work)
        self._runner = runner
        self._get_settings = get_settings
        self._on_changed = on_changed
        self._session_state = session_state
        self._on_receipt = on_receipt
        self._loading = False
        self._lang = "en"
        self._build_ui()

    def _revoke_and_cancel(self) -> None:
        self._session_state.revoke_all_grants()
        if self._runner.is_running():
            self._runner.cancel()

    def _on_form_edited(self, *_args: object) -> None:
        if not self._loading:
            self._revoke_and_cancel()

    def _build_ui(self) -> None:
        lay = QVBoxLayout(self)
        lay.setSpacing(8)

        self.builtin_note = QLabel(
            "Built-in 5 read-only in-memory MCP tools always run locally over SQLite.\n"
            f"External Streamable HTTP MCP (pinned {MCP_PROTOCOL_VERSION}) connections are OFF by default, "
            "restricted to PUBLIC_HELP mode, never auto-run tools, and require explicit per-tool grants.\n"
            "Local stdio MCP launch is DISABLED (OS-level containment unverified). "
            "Resources, prompts, sampling, and elicitation are marked unavailable."
        )
        self.builtin_note.setWordWrap(True)
        self.builtin_note.setObjectName("Muted")
        self.builtin_note.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.builtin_note)

        self.form_grp = QGroupBox("Add / Edit Streamable HTTP MCP Connection")
        fl = QHBoxLayout(self.form_grp)
        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("Connection name")
        self.name_edit.setAccessibleName("MCP connection name")
        self.name_edit.textEdited.connect(self._on_form_edited)
        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText("https://... or http://127.0.0.1:PORT/mcp")
        self.url_edit.setAccessibleName("MCP Streamable HTTP URL")
        self.url_edit.textEdited.connect(self._on_form_edited)
        self.tools_edit = QLineEdit()
        self.tools_edit.setPlaceholderText("Explicit granted tool names (comma-separated)")
        self.tools_edit.setAccessibleName("Granted MCP tool names")
        self.tools_edit.textEdited.connect(self._on_form_edited)
        self.add_btn = StudioButton("Add", variant="primary")
        self.add_btn.clicked.connect(self._add_conn)
        self.update_btn = StudioButton("Update Selected", variant="secondary")
        self.update_btn.clicked.connect(self._update_selected)
        fl.addWidget(self.name_edit, 1)
        fl.addWidget(self.url_edit, 2)
        fl.addWidget(self.tools_edit, 2)
        fl.addWidget(self.add_btn)
        fl.addWidget(self.update_btn)
        lay.addWidget(self.form_grp)

        tok_row = QHBoxLayout()
        self.token_lbl = QLabel("Optional Bearer Token (Credential Manager):")
        tok_row.addWidget(self.token_lbl)
        self.token_edit = QLineEdit()
        self.token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.token_edit.setPlaceholderText("Bound to selected connection origin")
        self.token_edit.setAccessibleName("MCP bearer token input")
        self.token_edit.textEdited.connect(self._on_form_edited)
        self.save_token_btn = StudioButton("Store Token", variant="secondary")
        self.save_token_btn.clicked.connect(self._store_token)
        self.del_token_btn = StudioButton("Delete Token", variant="danger")
        self.del_token_btn.clicked.connect(self._delete_token)
        tok_row.addWidget(self.token_edit, 1)
        tok_row.addWidget(self.save_token_btn)
        tok_row.addWidget(self.del_token_btn)
        lay.addLayout(tok_row)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Name", "URL", "Enabled", "Granted Tools"])
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setAccessibleName("External MCP connections table")
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        hh = self.table.horizontalHeader()
        if hh is not None:
            hh.setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        lay.addWidget(self.table, 1)

        btns = QHBoxLayout()
        self.toggle_btn = StudioButton("Toggle Enable", variant="secondary")
        self.toggle_btn.clicked.connect(self._toggle_selected)
        self.discover_btn = StudioButton("Discover Tools", variant="secondary")
        self.discover_btn.clicked.connect(self._discover_selected)
        self.remove_btn = StudioButton("Remove", variant="danger")
        self.remove_btn.clicked.connect(self._remove_selected)
        btns.addWidget(self.toggle_btn)
        btns.addWidget(self.discover_btn)
        btns.addWidget(self.remove_btn)
        btns.addStretch()
        lay.addLayout(btns)

        self.call_grp = QGroupBox("Invoke Permitted Public Tool (Explicit Approval Required)")
        cl = QHBoxLayout(self.call_grp)
        self.call_tool_combo = QComboBox()
        self.call_tool_combo.setAccessibleName("Permitted MCP tool selector")
        self.call_topic_combo = QComboBox()
        self.call_topic_combo.setAccessibleName("Closed public topic argument")
        for item in list_topics("en"):
            self.call_topic_combo.addItem(item["topic_id"], item["topic_id"])
        self.call_btn = StudioButton("Preview & Call Public Tool", variant="primary")
        self.call_btn.clicked.connect(self._call_selected_tool)
        cl.addWidget(QLabel("Tool:"))
        cl.addWidget(self.call_tool_combo, 1)
        cl.addWidget(QLabel("topic_id:"))
        cl.addWidget(self.call_topic_combo, 1)
        cl.addWidget(self.call_btn)
        lay.addWidget(self.call_grp)

        self.status_lbl = QLabel("")
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setObjectName("Muted")
        self.status_lbl.setTextFormat(Qt.TextFormat.PlainText)
        lay.addWidget(self.status_lbl)
        self.refresh_table()

    def set_lang(self, _lang: str = "en") -> None:
        self._lang = "en"
        self.builtin_note.setText(
            "Built-in 5 read-only in-memory MCP tools always run locally over SQLite.\n"
            f"External Streamable HTTP MCP (pinned {MCP_PROTOCOL_VERSION}) connections are OFF by default, "
            "restricted to PUBLIC_HELP mode, never auto-run tools, and require explicit per-tool grants.\n"
            "Local stdio MCP launch is DISABLED (OS-level containment unverified). "
            "Resources, prompts, sampling, and elicitation are marked unavailable."
        )
        self.form_grp.setTitle("Add / Edit Streamable HTTP MCP Connection")
        self.call_grp.setTitle("Invoke Permitted Public Tool (Explicit Approval Required)")
        self.token_lbl.setText("Optional Bearer Token (Credential Manager):")
        self.save_token_btn.setText("Store Token")
        self.del_token_btn.setText("Delete Token")
        self.table.setHorizontalHeaderLabels(["Name", "URL", "Enabled", "Granted Tools"])
        self.add_btn.setText("Add")
        self.update_btn.setText("Update Selected")
        self.toggle_btn.setText("Toggle Enable")
        self.discover_btn.setText("Discover Tools")
        self.remove_btn.setText("Remove")
        self.call_btn.setText("Preview & Call Public Tool")

    def _on_selection_changed(self) -> None:
        self._loading = True
        try:
            row = self.table.currentRow()
            conns = self._get_settings().mcp_connections
            self.call_tool_combo.clear()
            if 0 <= row < len(conns):
                c = conns[row]
                self.name_edit.setText(str(c.get("name", "")))
                self.url_edit.setText(str(c.get("url", "")))
                self.tools_edit.setText(", ".join(c.get("approved_tools", [])))
                for tname in c.get("approved_tools", []):
                    self.call_tool_combo.addItem(str(tname), str(tname))
        finally:
            self._loading = False
        self.sync_action_state()

    def sync_action_state(self) -> None:
        row = self.table.currentRow()
        conns = self._get_settings().mcp_connections
        selected_enabled = 0 <= row < len(conns) and bool(conns[row].get("enabled", False))
        is_pub = self._session_state.mode == SessionMode.PUBLIC_HELP and not self._session_state.transitioning
        busy = self._runner.is_running()
        self.discover_btn.setEnabled(is_pub and selected_enabled and not busy)
        has_tool = bool(self.call_tool_combo.currentData())
        self.call_btn.setEnabled(is_pub and selected_enabled and has_tool and not busy)

    def refresh_table(self) -> None:
        conns = self._get_settings().mcp_connections
        self.table.setRowCount(len(conns))
        for i, c in enumerate(conns):
            self.table.setItem(i, 0, QTableWidgetItem(str(c.get("name", ""))))
            self.table.setItem(i, 1, QTableWidgetItem(str(c.get("url", ""))))
            self.table.setItem(i, 2, QTableWidgetItem("Yes" if c.get("enabled") else "No"))
            self.table.setItem(i, 3, QTableWidgetItem(", ".join(c.get("approved_tools", [])) or "—"))
        self.sync_action_state()

    def _sync_flags(self) -> None:
        conns = self._get_settings().mcp_connections
        self._revoke_and_cancel()
        self._session_state.set_integration_flags(
            mcp={str(c.get("conn_id")): bool(c.get("enabled", False)) for c in conns}
        )

    def _add_conn(self) -> None:
        name = self.name_edit.text().strip()
        url = self.url_edit.text().strip()
        if not name or not url or not canonical_origin(url):
            self.status_lbl.setText("Enter both connection name and a valid Streamable HTTP URL.")
            return
        tools = [t.strip() for t in self.tools_edit.text().split(",") if t.strip()]
        settings = self._get_settings()
        settings.mcp_connections.append(
            {
                "conn_id": "mcp_" + secrets.token_hex(4),
                "name": name,
                "url": url,
                "enabled": False,
                "timeout_seconds": 20,
                "approved_tools": tools,
            }
        )
        save_settings(settings, self._work)
        self._sync_flags()
        self.name_edit.clear()
        self.url_edit.clear()
        self.tools_edit.clear()
        self.refresh_table()
        self.status_lbl.setText(f"Added connection '{name}' (disabled by default).")
        self._on_changed()

    def _update_selected(self) -> None:
        row = self.table.currentRow()
        settings = self._get_settings()
        if not (0 <= row < len(settings.mcp_connections)):
            self.status_lbl.setText("Select an MCP connection to update.")
            return
        name = self.name_edit.text().strip()
        url = self.url_edit.text().strip()
        if not name or not canonical_origin(url):
            self.status_lbl.setText("Enter a valid connection name and URL.")
            return
        cur = settings.mcp_connections[row]
        old_origin = canonical_origin(str(cur.get("url", "")))
        cur["name"] = name
        cur["url"] = url
        cur["approved_tools"] = [t.strip() for t in self.tools_edit.text().split(",") if t.strip()]
        save_settings(settings, self._work)
        self._sync_flags()
        self.refresh_table()
        msg = f"Updated connection '{name}' (previous approvals revoked)."
        if old_origin != canonical_origin(url):
            msg += " Re-save Bearer token to bind to the new origin."
        self.status_lbl.setText(msg)
        self._on_changed()

    def _store_token(self) -> None:
        row = self.table.currentRow()
        settings = self._get_settings()
        if not (0 <= row < len(settings.mcp_connections)):
            self.status_lbl.setText("Select an MCP connection first.")
            return
        tok = self.token_edit.text().strip()
        if not tok:
            self.status_lbl.setText("Enter a non-empty bearer token first.")
            return
        cur = settings.mcp_connections[row]
        credentials.set_secret(f"mcp_{cur['conn_id']}", tok, bound_endpoint=str(cur["url"]))
        self._revoke_and_cancel()
        self.token_edit.clear()
        self.status_lbl.setText("Stored origin-bound bearer token in Windows Credential Manager.")

    def _delete_token(self) -> None:
        row = self.table.currentRow()
        settings = self._get_settings()
        if 0 <= row < len(settings.mcp_connections):
            cur = settings.mcp_connections[row]
            credentials.delete_secret(f"mcp_{cur['conn_id']}")
            self._revoke_and_cancel()
            self.status_lbl.setText("Deleted bearer token from Windows Credential Manager.")

    def _toggle_selected(self) -> None:
        row = self.table.currentRow()
        settings = self._get_settings()
        if 0 <= row < len(settings.mcp_connections):
            cur = settings.mcp_connections[row]
            cur["enabled"] = not bool(cur.get("enabled"))
            save_settings(settings, self._work)
            self._sync_flags()
            self.refresh_table()
            self._on_changed()

    def _discover_selected(self) -> None:
        row = self.table.currentRow()
        settings = self._get_settings()
        if not (0 <= row < len(settings.mcp_connections)):
            self.status_lbl.setText("Select an MCP connection first.")
            return
        cur = settings.mcp_connections[row]
        if self._session_state.mode != SessionMode.PUBLIC_HELP or self._session_state.transitioning:
            record_audit(
                self._work,
                mode=self._session_state.mode,
                purpose="mcp_http",
                decision="BLOCKED",
                reason="MCP discover blocked outside active PUBLIC_HELP session",
                method="GUI",
                transport_outcome="not_dispatched",
            )
            self.status_lbl.setText("Blocked: enter Separate Public Help mode first.")
            return
        if not bool(cur.get("enabled", False)):
            record_audit(
                self._work,
                mode=self._session_state.mode,
                purpose="mcp_http",
                decision="BLOCKED",
                reason="MCP connection is disabled in settings",
                method="GUI",
                transport_outcome="not_dispatched",
            )
            self.status_lbl.setText("Blocked: enable this MCP connection before discovering tools.")
            return
        timeout = int(cur.get("timeout_seconds", 20))
        grant = self._session_state.issue_grant(
            operation="mcp_http",
            url=cur["url"],
            timeout_seconds=timeout,
            max_uses=3,
            ttl_seconds=60,
            allowed_sequence=("initialize", "notifications/initialized", "tools/list"),
        )
        snapshot = self._session_state.snapshot(grant=grant, consume=True)
        self.status_lbl.setText(f"Discovering tools over Streamable HTTP ({MCP_PROTOCOL_VERSION})...")
        if self._on_receipt is not None:
            self._on_receipt(
                {"scope": "mcp_discover", "decision": "PENDING", "destination": cur["url"], "transport_outcome": "pending", "bytes_sent": "unknown", "bytes_received": "unknown"}
            )
        self._runner.start(
            "mcp_discover",
            work=str(self._work),
            conn_id=cur["conn_id"],
            url=cur["url"],
            timeout=timeout,
            session_snapshot=snapshot,
        )

    def _call_selected_tool(self, *, skip_dialog_for_test: bool = False) -> None:
        row = self.table.currentRow()
        settings = self._get_settings()
        if not (0 <= row < len(settings.mcp_connections)):
            self.status_lbl.setText("Select an MCP connection first.")
            return
        cur = settings.mcp_connections[row]
        tool_name = str(self.call_tool_combo.currentData() or "")
        topic_id = str(self.call_topic_combo.currentData() or "roc_auc")
        approved = [str(t) for t in cur.get("approved_tools", [])]
        if self._session_state.mode != SessionMode.PUBLIC_HELP or self._session_state.transitioning:
            record_audit(
                self._work,
                mode=self._session_state.mode,
                purpose="mcp_http",
                decision="BLOCKED",
                reason="MCP tool call blocked outside active PUBLIC_HELP session",
                method="GUI",
                transport_outcome="not_dispatched",
            )
            self.status_lbl.setText("Blocked: enter Separate Public Help mode first.")
            return
        if not bool(cur.get("enabled", False)) or tool_name not in approved:
            record_audit(
                self._work,
                mode=self._session_state.mode,
                purpose="mcp_http",
                decision="BLOCKED",
                reason="MCP connection disabled or tool not explicitly granted",
                method="GUI",
                transport_outcome="not_dispatched",
            )
            self.status_lbl.setText("Blocked: enable connection and grant the tool explicitly first.")
            return
        arguments = {"topic_id": topic_id}
        if not skip_dialog_for_test:
            msg = (
                f"Session Generation: #{self._session_state.generation}\n"
                f"Protocol: {MCP_PROTOCOL_VERSION} (initialize -> initialized -> tools/call)\n"
                f"Destination: {cur['url']}\n"
                f"Tool: {tool_name} (unverified external capability)\n"
                f"Exact closed arguments:\n{json.dumps(arguments, indent=2)}\n\n"
                "Expires in 60s. No workspace data, logs, counts, or hashes are included."
            )
            ans = QMessageBox.question(
                self,
                "Approve External Public MCP Tool Call",
                msg,
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                if self._on_receipt is not None:
                    self._on_receipt(
                        {"scope": "mcp_call", "decision": "DECLINED", "destination": cur["url"], "transport_outcome": "user_cancelled", "bytes_sent": 0, "bytes_received": 0}
                    )
                record_audit(
                    self._work,
                    mode=self._session_state.mode,
                    purpose="mcp_http",
                    decision="BLOCKED",
                    reason="User declined external MCP tool call approval",
                    method="POST",
                    transport_outcome="user_cancelled",
                )
                return
        timeout = int(cur.get("timeout_seconds", 20))
        grant = self._session_state.issue_grant(
            operation="mcp_http",
            url=cur["url"],
            timeout_seconds=timeout,
            max_uses=3,
            ttl_seconds=60,
            allowed_tools=(tool_name,),
            allowed_sequence=("initialize", "notifications/initialized", "tools/call"),
        )
        record_audit(
            self._work,
            mode=self._session_state.mode,
            purpose="mcp_http",
            decision="APPROVED",
            reason=f"Ordered grant issued for MCP tool {tool_name}",
            method="POST",
            grant_id=grant.grant_id,
            transport_outcome="approved_pending_send",
        )
        snapshot = self._session_state.snapshot(grant=grant, consume=True)
        self.status_lbl.setText(f"Calling approved public tool '{tool_name}'...")
        if self._on_receipt is not None:
            self._on_receipt(
                {"scope": "mcp_call", "decision": "PENDING", "destination": cur["url"], "transport_outcome": "pending", "bytes_sent": "unknown", "bytes_received": "unknown"}
            )
        self._runner.start(
            "mcp_call",
            work=str(self._work),
            conn_id=cur["conn_id"],
            url=cur["url"],
            tool_name=tool_name,
            arguments=arguments,
            approved_tools=approved,
            timeout=timeout,
            session_snapshot=snapshot,
        )

    def _remove_selected(self) -> None:
        row = self.table.currentRow()
        settings = self._get_settings()
        if 0 <= row < len(settings.mcp_connections):
            removed = settings.mcp_connections.pop(row)
            credentials.delete_secret(f"mcp_{removed['conn_id']}")
            save_settings(settings, self._work)
            self._sync_flags()
            self.refresh_table()
            self.status_lbl.setText(f"Removed connection '{removed['name']}'.")
            self._on_changed()

    def show_status(self, text: str) -> None:
        self.status_lbl.setText(text)
