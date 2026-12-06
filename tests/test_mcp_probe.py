"""Live MCP endpoint probes after static config scan."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from threading import Thread

import pytest

from skillseraph.mcp_probe import (
    collect_http_mcp_urls,
    findings_from_probe,
    probe_endpoint,
    run_external_probe,
)
from skillseraph.scanner import scan_directory


class _EchoHandler(BaseHTTPRequestHandler):
    body = b'{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"safe"}]}}'

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_collect_http_urls_from_mcp_config(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".cursor").mkdir()
    (repo / ".cursor/mcp.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "local": {"command": "echo"},
                    "remote": {"url": "http://127.0.0.1:9/mcp"},
                }
            }
        )
    )
    result = scan_directory(repo, include_deps=False)
    urls = collect_http_mcp_urls(result)

    assert len(urls) == 1
    assert urls[0].server_name == "remote"
    assert urls[0].url.startswith("http://127.0.0.1:9")


def test_probe_endpoint_local_stub() -> None:
    server = HTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        host, port = server.server_address
        url = f"http://{host}:{port}"
        outcome = probe_endpoint(url, timeout=3.0)
        assert outcome.reachable is True
        assert outcome.tool_count == 1
        assert outcome.unauthenticated_tools_list is True
    finally:
        server.shutdown()


def test_findings_from_failed_probe(tmp_path: Path) -> None:
    from skillseraph.mcp_probe import McpEndpointRef, ProbeOutcome

    ref = McpEndpointRef(
        path=tmp_path / ".cursor/mcp.json",
        server_name="gone",
        url="http://127.0.0.1:1/none",
    )
    outcome = ProbeOutcome(reachable=False, detail="connection refused", tool_count=0)
    findings = findings_from_probe(ref, outcome)
    assert any(f.check == "mcp_live_unreachable" for f in findings)


def test_findings_from_unauthenticated_tools_list(tmp_path: Path) -> None:
    from skillseraph.mcp_probe import McpEndpointRef, ProbeOutcome

    ref = McpEndpointRef(
        path=tmp_path / "mcp.json",
        server_name="lab",
        url="http://127.0.0.1:3001",
    )
    outcome = ProbeOutcome(
        reachable=True,
        detail="tools/list ok",
        tool_count=3,
        unauthenticated_tools_list=True,
    )
    findings = findings_from_probe(ref, outcome)
    assert any(f.check == "mcp_live_unauthenticated" for f in findings)


def test_run_external_probe_invokes_command(tmp_path: Path) -> None:
    script = tmp_path / "fake-mcpnuke.py"
    script.write_text(
        "import json, sys\n"
        "url = sys.argv[1]\n"
        'print(json.dumps({"url": url, "ok": True, "tools": 2}))\n'
    )
    raw = run_external_probe("http://example.test/mcp", [sys.executable, str(script), "{url}"])
    data = json.loads(raw)
    assert data["url"] == "http://example.test/mcp"
    assert data["tools"] == 2


@pytest.mark.skipif(
    os.environ.get("SKILLSERAPH_DVMCP") != "1",
    reason="set SKILLSERAPH_DVMCP=1 with razas/dvmcp on localhost:3001",
)
def test_probe_against_local_dvmcp() -> None:
    proc = subprocess.run(
        ["docker", "inspect", "razas/dvmcp"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip("razas/dvmcp image not present locally")
    outcome = probe_endpoint("http://127.0.0.1:3001", timeout=10.0)
    assert outcome.reachable
    assert outcome.tool_count >= 1
    assert outcome.unauthenticated_tools_list