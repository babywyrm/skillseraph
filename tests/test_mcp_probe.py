"""Live MCP endpoint probes after static config scan."""

from __future__ import annotations

import json
import os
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
        outcome = probe_endpoint(url, timeout=3.0, allow_private=True)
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


DVMCP_URL = os.environ.get("SKILLSERAPH_DVMCP_URL", "")


@pytest.mark.skipif(not DVMCP_URL, reason="set SKILLSERAPH_DVMCP_URL to a running DVMCP challenge, e.g. http://127.0.0.1:9001/mcp")
def test_probe_against_local_dvmcp() -> None:
    assert probe_endpoint(DVMCP_URL, timeout=10.0).reachable is False
    outcome = probe_endpoint(DVMCP_URL, timeout=10.0, allow_private=True)
    assert outcome.reachable
    assert outcome.tool_count >= 1
    assert outcome.unauthenticated_tools_list

# --mcp-probe-cmd with {json}: import an mcpnuke JSON report

def _nuke_target(transport: str, tools: int, authenticated: bool, findings: list[dict[str, object]]) -> dict[str, object]:
    return {"url": "x", "inventory": {"transport": transport, "authenticated": authenticated,
                                      "tools": {"count": tools, "sha256": "0" * 64}},
            "findings": findings}


def _run_with_nuke(tmp_path: Path, report: object, exit_code: int = 1, write: bool = True) -> list[dict[str, object]]:
    from click.testing import CliRunner

    from skillseraph.cli import main

    repo = tmp_path / "repo"
    (repo / ".cursor").mkdir(parents=True)
    (repo / ".cursor/mcp.json").write_text(json.dumps({"mcpServers": {"lab": {"url": "http://127.0.0.1:9001/mcp"}}}))
    canned = tmp_path / "canned.json"
    canned.write_text(json.dumps(report))
    fake = tmp_path / "fake_nuke.py"
    copy = f"shutil.copy({str(canned)!r}, sys.argv[2]); " if write else ""
    fake.write_text(f"import shutil, sys\n{copy}sys.stderr.write('boom'); sys.exit({exit_code})\n")
    out = tmp_path / "r.json"
    result = CliRunner().invoke(main, [
        str(repo), "--mcp-probe", "--mcp-probe-allow-private", "--fail-on", "none", "-q", "-j", str(out),
        "--mcp-probe-cmd", f"{sys.executable} {fake} {{url}} {{json}}",
    ])
    assert result.exit_code == 0, result.output
    findings = json.loads(out.read_text())["findings"]
    return [f for f in findings if f["check"].startswith(("mcpnuke_", "mcp_live_"))]


def test_mcpnuke_report_findings_are_imported(tmp_path: Path) -> None:
    report = {"targets": [_nuke_target("HTTP", 2, False, [
        {"check": "auth", "severity": "HIGH", "title": "Unauthenticated MCP initialize accepted",
         "detail": "accepted", "evidence": "Authorization: Bearer abcdef0123456789abcdef", "taxonomy_id": ""},
        {"check": "schema_risk", "severity": "MEDIUM", "title": "Unbounded string param", "detail": "d",
         "evidence": "", "taxonomy_id": "MCP-T03"},
    ])]}
    got = {f["check"]: f for f in _run_with_nuke(tmp_path, report)}
    assert set(got) == {"mcpnuke_auth", "mcpnuke_schema_risk", "mcp_live_unauthenticated"}
    assert got["mcpnuke_auth"]["severity"] == "high"
    assert got["mcpnuke_schema_risk"]["severity"] == "medium"
    assert got["mcpnuke_schema_risk"]["taxonomy_id"] == "MCP-T03"
    assert got["mcpnuke_auth"]["taxonomy_id"] == "MCP-T07"
    assert "abcdef0123456789" not in got["mcpnuke_auth"]["evidence"]


def test_mcpnuke_unreachable_target_imports_nothing(tmp_path: Path) -> None:
    report = {"targets": [_nuke_target("none", 0, False, [
        {"check": "transport", "severity": "HIGH", "title": "No MCP endpoint found", "detail": "", "evidence": ""},
    ])]}
    assert [f["check"] for f in _run_with_nuke(tmp_path, report, exit_code=0)] == ["mcp_live_unreachable"]


def test_mcpnuke_report_is_sanitized_and_capped(tmp_path: Path) -> None:
    noisy = [{"check": "../Weird Name!", "severity": "BOGUS", "title": "t" * 5000, "detail": "d", "evidence": ""}] * 500
    got = _run_with_nuke(tmp_path, {"targets": [_nuke_target("HTTP", 0, True, noisy)]})
    imported = [f for f in got if f["check"].startswith("mcpnuke_")]
    assert len(imported) == 100
    assert {f["check"] for f in imported} == {"mcpnuke_weird_name"}
    assert {f["severity"] for f in imported} == {"low"}
    assert max(len(f["title"]) for f in imported) <= 200


def test_mcp_probe_cmd_failure_without_report_is_unreachable(tmp_path: Path) -> None:
    got = _run_with_nuke(tmp_path, {}, exit_code=2, write=False)
    assert [f["check"] for f in got] == ["mcp_live_unreachable"]
    assert "boom" in got[0]["detail"]


def test_external_command_gets_a_scanner_sized_timeout(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import subprocess

    seen: list[float] = []
    real_run = subprocess.run

    def recording(*args: object, **kwargs: object) -> object:
        seen.append(float(str(kwargs["timeout"])))
        return real_run(*args, **kwargs)

    monkeypatch.setattr(subprocess, "run", recording)
    _run_with_nuke(tmp_path, {"targets": [_nuke_target("HTTP", 0, True, [])]}, exit_code=0)
    assert seen and min(seen) >= 300
