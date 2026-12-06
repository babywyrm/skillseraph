"""Optional live checks for HTTP MCP servers declared in static config.

The URLs come from the scanned files, so they are untrusted. Private,
loopback, link-local, and reserved addresses are refused unless the caller
opts in, and redirects are never followed.
"""

from __future__ import annotations

import ipaddress
import json
import socket
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urljoin, urlparse

from . import __version__
from .checks import redact
from .checks.mcp_servers import URL_FIELDS, server_entries
from .models import Finding, Platform, ScanResult, Severity
from .scanner import read_capped

_ACCEPT = "application/json, text/event-stream"
_PROTOCOL_VERSION = "2025-06-18"
_MAX_BODY = 1_048_576
_AUTH_STATUSES = {401, 403}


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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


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
            key = (path.as_posix(), name)
            if url and key not in seen:
                seen.add(key)
                refs.append(McpEndpointRef(path=path, server_name=name, url=url))
    return refs


def bare_url(url: str) -> str:
    """*url* without userinfo, query, or fragment.

    The probe asks whether the endpoint answers without credentials, so it
    never sends the ones a config embeds, and reports never repeat them.
    """
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    try:
        port = f":{parsed.port}" if parsed.port else ""
    except ValueError:
        port = ""
    return f"{parsed.scheme}://{host}{port}{parsed.path}"


def blocked_reason(url: str) -> str | None:
    """Why *url* must not be probed without --mcp-probe-allow-private, or None.

    ponytail: resolves once and connects separately, so DNS rebinding can
    still swap the address between the check and the request. Pinning the
    resolved address in the connection would close that gap.
    """
    parsed = urlparse(url)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        return "not an http(s) URL with a host"
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (OSError, ValueError) as exc:
        return f"cannot resolve host: {exc}"
    for info in infos:
        ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        if not ip.is_global or ip.is_multicast:
            return f"private or reserved address {ip}"
    return None


def _parse_body(body: bytes, content_type: str) -> dict[str, object] | None:
    texts = [body.decode("utf-8", errors="replace")]
    if "text/event-stream" in content_type:
        texts = [line[5:].strip() for line in texts[0].splitlines() if line.startswith("data:")]
    for text in texts:
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            continue
        if isinstance(data, dict) and "id" in data:
            return data
    return None


def _rpc(
    url: str, payload: dict[str, object], session: str, timeout: float,
) -> tuple[dict[str, object] | None, int, str]:
    """POST one JSON-RPC message; returns (reply, HTTP status or 0, session id)."""
    headers = {"Content-Type": "application/json", "Accept": _ACCEPT}
    if session:
        headers["Mcp-Session-Id"] = session
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            body = response.read(_MAX_BODY)
            session = response.headers.get("Mcp-Session-Id") or session
            return _parse_body(body, response.headers.get("Content-Type", "")), response.status, session
    except urllib.error.HTTPError as exc:
        return None, exc.code, session
    except (urllib.error.URLError, OSError):
        return None, 0, session


def _probe_target(url: str, timeout: float) -> ProbeOutcome:
    init = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "skillseraph", "version": __version__},
        },
    }
    reply, status, session = _rpc(url, init, "", timeout)
    if status in _AUTH_STATUSES:
        return ProbeOutcome(reachable=True, detail=f"HTTP {status}")
    if reply is not None and "result" in reply:
        _rpc(url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session, timeout)
    reply, status, _ = _rpc(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session, timeout)
    if status in _AUTH_STATUSES:
        return ProbeOutcome(reachable=True, detail=f"HTTP {status}")
    if reply is None:
        return ProbeOutcome(reachable=False, detail=f"HTTP {status}" if status else "no response")
    result = reply.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    count = len(tools) if isinstance(tools, list) else 0
    return ProbeOutcome(reachable=True, detail="tools/list", tool_count=count, unauthenticated_tools_list=count > 0)


def probe_endpoint(url: str, *, timeout: float = 5.0, allow_private: bool = False) -> ProbeOutcome:
    if not allow_private and (reason := blocked_reason(url)):
        return ProbeOutcome(reachable=False, detail=f"not probed: {reason}")
    base = bare_url(url).rstrip("/")
    targets = [base]
    if urlparse(base).path in {"", "/"}:
        targets.append(urljoin(base + "/", "mcp"))
    outcome = ProbeOutcome(reachable=False, detail="no response")
    for target in targets:
        outcome = _probe_target(target, timeout)
        if outcome.reachable:
            break
    return outcome


def run_external_probe(url: str, command: list[str], *, timeout: float = 30.0) -> str:
    argv = [part.replace("{url}", url) for part in command]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"probe command failed: {proc.returncode}")
    return proc.stdout


def _external_outcome(url: str, command: list[str], timeout: float) -> ProbeOutcome:
    try:
        data = json.loads(run_external_probe(url, command, timeout=timeout))
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        return ProbeOutcome(reachable=False, detail=redact(str(exc))[:200])
    if not isinstance(data, dict):
        return ProbeOutcome(reachable=False, detail="external probe returned no JSON object")
    tools = data.get("tools")
    count = tools if isinstance(tools, int) else len(tools) if isinstance(tools, list) else 0
    return ProbeOutcome(
        reachable=bool(data.get("ok", True)),
        detail="external probe",
        tool_count=count,
        unauthenticated_tools_list=count > 0,
    )


def findings_from_probe(ref: McpEndpointRef, outcome: ProbeOutcome) -> list[Finding]:
    url = redact(bare_url(ref.url))[:200]
    name = redact(ref.server_name)
    if not outcome.reachable:
        check, severity = "mcp_live_unreachable", Severity.LOW
        title = "Configured MCP HTTP endpoint did not answer the probe"
        detail = (
            f"Server '{name}' at {url} could not be probed: {redact(outcome.detail)}. "
            "The static config still applies; the endpoint may be down, blocked, or not probed by policy."
        )
    elif outcome.unauthenticated_tools_list:
        check, severity = "mcp_live_unauthenticated", Severity.MEDIUM
        title = "MCP HTTP endpoint listed tools without authentication"
        detail = f"Server '{name}' at {url} returned {outcome.tool_count} tool(s) to an unauthenticated tools/list."
    else:
        return []
    return [Finding(
        path=ref.path, check=check, severity=severity, title=title, detail=detail, evidence=url,
        platform=Platform.GENERIC, taxonomy_id="MCP-T07", atlas_id="I3", confidence="high",
    )]


def enrich_with_live_probes(
    result: ScanResult,
    *,
    command: list[str] | None = None,
    timeout: float = 5.0,
    allow_private: bool = False,
) -> list[Finding]:
    findings: list[Finding] = []
    for ref in collect_http_mcp_urls(result):
        if not allow_private and (reason := blocked_reason(ref.url)):
            outcome = ProbeOutcome(reachable=False, detail=f"not probed: {reason}")
        elif command:
            outcome = _external_outcome(bare_url(ref.url), command, timeout)
        else:
            outcome = probe_endpoint(ref.url, timeout=timeout, allow_private=True)
        findings.extend(findings_from_probe(ref, outcome))
    return findings
