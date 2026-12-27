"""Local mock HTTP contract tests for Model Providers and External Streamable HTTP MCP 2025-11-25."""

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import tempfile
import threading
import unittest
from pathlib import Path

from aegis.mcp_client import (
    MCP_PROTOCOL_VERSION,
    StdioContainmentError,
    call_http_tool,
    discover_http_tools,
    launch_local_stdio_mcp,
)
from aegis.privacy import NetworkPolicy, PrivacyError, SessionMode
from aegis.providers import ask_public_topic, discover_models, test_connection


class IntegrationContractTests(unittest.TestCase):
    def test_ollama_and_mcp_http_local_contract(self):
        sessions: dict[str, bool] = {}

        class _MockHandler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    body = {"models": [{"name": "llama3.2:latest"}]}
                else:
                    body = {"data": [{"id": "local-model-1"}]}
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(body).encode("utf-8"))

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0"))
                req = json.loads(self.rfile.read(length).decode("utf-8"))
                extra_headers: dict[str, str] = {}
                if self.path == "/api/generate":
                    out = {"response": "Deterministic mock reply", "prompt_eval_count": 10, "eval_count": 5}
                elif self.path == "/mcp":
                    method = req.get("method")
                    if method == "initialize":
                        sid = "sess-v121-test"
                        sessions[sid] = False
                        extra_headers["Mcp-Session-Id"] = sid
                        out = {
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {"protocolVersion": MCP_PROTOCOL_VERSION, "capabilities": {"tools": {}}},
                        }
                    elif method == "notifications/initialized":
                        sid = self.headers.get("Mcp-Session-Id", "")
                        sessions[sid] = True
                        self.send_response(202)
                        self.end_headers()
                        return
                    elif method == "tools/list":
                        sid = self.headers.get("Mcp-Session-Id", "")
                        if not sessions.get(sid):
                            self.send_response(400)
                            self.end_headers()
                            return
                        out = {
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {"tools": [{"name": "glossary_lookup", "description": "Glossary"}]},
                        }
                    elif method == "tools/call":
                        sid = self.headers.get("Mcp-Session-Id", "")
                        if not sessions.get(sid):
                            self.send_response(400)
                            self.end_headers()
                            return
                        out = {
                            "jsonrpc": "2.0",
                            "id": req["id"],
                            "result": {"content": [{"type": "text", "text": "AUC definition"}]},
                        }
                    else:
                        self.send_response(400)
                        self.end_headers()
                        return
                else:
                    out = {"choices": [{"message": {"content": "OpenAI-style mock"}}], "usage": {"total_tokens": 12}}
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                for hk, hv in extra_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                self.wfile.write(json.dumps(out).encode("utf-8"))

            def log_message(self, *_args) -> None:
                return

        srv = HTTPServer(("127.0.0.1", 0), _MockHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            with tempfile.TemporaryDirectory() as td:
                pol = NetworkPolicy(mode=SessionMode.PUBLIC_HELP, private_workspace_active=False, work=Path(td))
                base = f"http://127.0.0.1:{port}"

                # Ollama discovery, test, and closed-topic query
                self.assertEqual(discover_models("ollama", base, pol), ["llama3.2:latest"])
                self.assertTrue(test_connection("ollama", base, pol)["ok"])
                ans = ask_public_topic("ollama", base, "llama3.2:latest", "roc_auc", pol)
                self.assertEqual(ans["untrusted_remote_text"], "Deterministic mock reply")
                self.assertEqual(ans["usage"]["eval_count"], 5)

                # LM Studio OpenAI-compatible path
                self.assertEqual(discover_models("lmstudio", base, pol), ["local-model-1"])
                ans2 = ask_public_topic("lmstudio", base, "local-model-1", "capacity_vs_ranking", pol)
                self.assertEqual(ans2["usage"]["total_tokens"], 12)

                # Streamable HTTP MCP 2025-11-25 discovery + explicit per-tool grant + closed arg schema
                tools = discover_http_tools("test_conn", f"{base}/mcp", pol)
                self.assertEqual(tools[0]["name"], "glossary_lookup")
                self.assertTrue(tools[0]["unverified_external_capability"])
                with self.assertRaises(PrivacyError):
                    call_http_tool("test_conn", f"{base}/mcp", "glossary_lookup", {}, approved_tools=[], policy=pol)
                with self.assertRaises(PrivacyError):
                    call_http_tool(
                        "test_conn",
                        f"{base}/mcp",
                        "glossary_lookup",
                        {"arbitrary_private": "secret"},
                        approved_tools=["glossary_lookup"],
                        policy=pol,
                    )
                res = call_http_tool(
                    "test_conn",
                    f"{base}/mcp",
                    "glossary_lookup",
                    {"topic_id": "roc_auc"},
                    approved_tools=["glossary_lookup"],
                    policy=pol,
                )
                self.assertEqual(res["source"], "remote_mcp_http")
                self.assertEqual(res["protocol_version"], MCP_PROTOCOL_VERSION)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_local_stdio_mcp_explicitly_disabled(self):
        with self.assertRaises(StdioContainmentError):
            launch_local_stdio_mcp("cmd.exe")
