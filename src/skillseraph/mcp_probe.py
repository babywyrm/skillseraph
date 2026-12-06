"""Optional live checks for HTTP MCP servers declared in static config."""

from __future__ import annotations

import json
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlparse

from .checks.mcp_servers import URL_FIELDS, server_entries
from .models import Finding, Platform, ScanResult, Severity
from .scanner import read_capped

_TOOLS_LIST = json.dumps({"jsonrpc": "2.0", "method": "tools/list", "id": 1}).encode()


@dataclass(frozen=True)
class McpEndpointRef:
    path: Path
    server_name: str
    url: str


@dataclass(frozen=True)
class ProbeOutcome:
    reachable: bool
    detail: str
    tool_count: int = 0
    unauthenticated_tools_list: bool = False


def _http_url(server: dict[str, object]) -> str:
    for key in URL_FIELDS:
        value = server.get(key)
        if isinstance(value, str) and value.lower().startswith(("http://", "https://")):
            return value
    return ""


def collect_http_mcp_urls(result: ScanResult) -> list[McpEndpointRef]:
    refs: list[McpEndpointRef] = []
    seen: set[tuple[str, str]] = set()
    for path in sorted(set(result.scanned_paths)):
        try:
            content, _ = read_capped(path)
        except OSError:
            continue
        for name, server in server_entries(path, content):
            url = _http_url(server)
            if not url:
                continue
            key = (path.as_posix(), name)
            if key in seen:
                continue
            seen.add(key)
            refs.append(McpEndpointRef(path=path, server_name=name, url=url))
    return refs


def _post_once(target: str, timeout: float) -> tuple[dict[str, object] | None, str]:
    request = urllib.request.Request(
        target,
        data=_TOOLS_LIST,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body = response.read(1_048_576)
    except urllib.error.HTTPError as exc:
        return None, f"HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return None, str(exc.reason)
    except TimeoutError:
        return None, "timeout"
    try:
        data = json.loads(body)
    except json.JSONDecodeError:
        return None, "invalid JSON"
    if not isinstance(data, dict):
        return None, "unexpected payload"
    return data, "ok"


def _post_tools_list(url: str, timeout: float) -> tuple[dict[str, object] | None, str]:
    base = url.rstrip("/")
    candidates = [base]
    if urlparse(base).path in {"", "/"}:
        candidates.append(urljoin(base + "/", "mcp"))
    last = "unreachable"
    for target in candidates:
        data, detail = _post_once(target, timeout)
        if data is not None:
            return data, detail
        last = detail
    return None, last


def probe_endpoint(url: str, *, timeout: float = 5.0) -> ProbeOutcome:
    data, detail = _post_tools_list(url, timeout)
    if data is None:
        return ProbeOutcome(reachable=False, detail=detail)
    result = data.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    count = len(tools) if isinstance(tools, list) else 0
    return ProbeOutcome(
        reachable=True,
        detail=detail,
        tool_count=count,
        unauthenticated_tools_list=count > 0 or isinstance(tools, list),
    )


def run_external_probe(url: str, command: list[str], *, timeout: float = 30.0) -> str:
    argv = [part.format(url=url) for part in command]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"probe command failed: {proc.returncode}")
    return proc.stdout


def findings_from_probe(ref: McpEndpointRef, outcome: ProbeOutcome) -> list[Finding]:
    findings: list[Finding] = []
    if not outcome.reachable:
        findings.append(
            Finding(
                path=ref.path,
                check="mcp_live_unreachable",
                severity=Severity.LOW,
                title="Configured MCP HTTP endpoint did not respond to tools/list",
                detail=(
                    f"Server '{ref.server_name}' at {ref.url} could not be probed: {outcome.detail}. "
                    "Static config may still be risky; the endpoint may be down or blocked from this host."
                ),
                evidence=ref.url[:200],
                platform=Platform.GENERIC,
                taxonomy_id="MCP-T07",
                atlas_id="I3",
                confidence="high",
            ),
        )
        return findings
    if outcome.unauthenticated_tools_list:
        findings.append(
            Finding(
                path=ref.path,
                check="mcp_live_unauthenticated",
                severity=Severity.MEDIUM,
                title="MCP HTTP endpoint answered tools/list without authentication",
                detail=(
                    f"Server '{ref.server_name}' at {ref.url} returned {outcome.tool_count} tool(s) "
                    "to an unauthenticated tools/list request."
                ),
                evidence=ref.url[:200],
                platform=Platform.GENERIC,
                taxonomy_id="MCP-T07",
                atlas_id="I3",
                confidence="high",
            ),
        )
    return findings


def enrich_with_live_probes(
    result: ScanResult,
    *,
    command: list[str] | None = None,
    timeout: float = 5.0,
) -> list[Finding]:
    findings: list[Finding] = []
    for ref in collect_http_mcp_urls(result):
        if command:
            try:
                raw = run_external_probe(ref.url, command, timeout=timeout)
                data = json.loads(raw)
            except (OSError, json.JSONDecodeError, RuntimeError, subprocess.TimeoutExpired) as exc:
                outcome = ProbeOutcome(reachable=False, detail=str(exc))
            else:
                tools = data.get("tools") if isinstance(data, dict) else 0
                count = int(tools) if isinstance(tools, int) else 0
                outcome = ProbeOutcome(
                    reachable=bool(data.get("ok", True)) if isinstance(data, dict) else True,
                    detail="external probe",
                    tool_count=count,
                    unauthenticated_tools_list=count > 0,
                )
        else:
            outcome = probe_endpoint(ref.url, timeout=timeout)
        findings.extend(findings_from_probe(ref, outcome))
    return findings