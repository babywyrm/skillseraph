"""Optional live checks for HTTP MCP servers declared in static config.

The URLs come from the scanned files, so they are untrusted. Private,
loopback, link-local, and reserved addresses are refused unless the caller
opts in, redirects are never followed, and proxies are never used. The host
is resolved once and the connection goes to that vetted address, so a DNS
answer that changes between check and connect cannot redirect the probe.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import tempfile
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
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
_SEVERITIES = {s.name: s for s in Severity}
_MAX_IMPORTED = 100
_MAX_REPORT = 16 * 1024 * 1024
_EXTERNAL_TIMEOUT = 300.0
_MAX_PAGES = 20
_MAX_TOOLS = 1000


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
    tools_sha256: str = ""
    tool_digests: dict[str, str] = field(default_factory=dict)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class _PinnedConnection(http.client.HTTPConnection):
    """Dials one vetted address; the Host header and TLS name stay the URL host."""

    address = ""
    tls: ssl.SSLContext | None = None

    def connect(self) -> None:
        sock = socket.create_connection((self.address, self.port), self.timeout)
        self.sock = self.tls.wrap_socket(sock, server_hostname=self.host) if self.tls else sock


class _PinnedTLSConnection(_PinnedConnection):
    default_port = 443


class _PinnedHandler(urllib.request.HTTPSHandler, urllib.request.HTTPHandler):
    def __init__(self, address: str) -> None:
        super().__init__()
        self.address = address

    def _dialer(self, cls: type[_PinnedConnection], tls: ssl.SSLContext | None) -> Callable[..., http.client.HTTPConnection]:
        def dial(host: str, /, *, timeout: float, **_: object) -> http.client.HTTPConnection:
            conn = cls(host, timeout=timeout)
            conn.address, conn.tls = self.address, tls
            return conn

        return dial

    def http_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(self._dialer(_PinnedConnection, None), req)

    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        tls = ssl.create_default_context()
        tls.set_alpn_protocols(["http/1.1"])
        return self.do_open(self._dialer(_PinnedTLSConnection, tls), req)


def _opener(address: str) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_PinnedHandler(address), _NoRedirect, urllib.request.ProxyHandler({}))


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


def _host_error(host: str) -> str | None:
    """Refuse hosts no DNS name can contain; some getaddrinfo builds stop at a NUL and resolve a prefix."""
    if any(ord(c) <= 0x20 or ord(c) == 0x7F for c in host):
        return "host contains a control character or space"
    return None


def _resolve(url: str) -> tuple[str, str | None, str | None]:
    """(first resolved address, why the URL cannot be probed, why it needs --mcp-probe-allow-private).

    ponytail: dials only the first address, with no fallback to the others;
    loop over the vetted list in _PinnedConnection if that ever matters.
    """
    parsed = urlparse(url)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        return "", "not an http(s) URL with a host", None
    if error := _host_error(host):
        return "", error, None
    try:
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except (OSError, ValueError) as exc:
        return "", f"cannot resolve host: {exc}", None
    if not infos:
        return "", "cannot resolve host: no addresses", None
    for info in infos:
        ip = ipaddress.ip_address(str(info[4][0]).split("%", 1)[0])
        mapped = getattr(ip, "ipv4_mapped", None)
        if mapped is not None:
            ip = mapped
        if not ip.is_global or ip.is_multicast:
            return str(infos[0][4][0]), None, f"private or reserved address {ip}"
    return str(infos[0][4][0]), None, None


def blocked_reason(url: str) -> str | None:
    """Why *url* must not be probed without --mcp-probe-allow-private, or None."""
    _, error, private = _resolve(url)
    return error or private


def tool_surface_digest(tools: list[object]) -> str:
    """SHA-256 over tool names, descriptions, and input schemas, independent of order.

    Same canonical form as mcpnuke's tool-surface hash, so digests from either
    tool compare. A changed description or schema is the rug-pull signal.
    """
    entries = [t for t in tools if isinstance(t, dict)]
    canonical = json.dumps(
        [
            {"name": str(t.get("name", "")), "description": str(t.get("description", "")),
             "inputSchema": t.get("inputSchema", {})}
            for t in sorted(entries, key=lambda t: str(t.get("name", "")))
        ],
        sort_keys=True,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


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
    opener: urllib.request.OpenerDirector, url: str, payload: dict[str, object], session: str, timeout: float,
) -> tuple[dict[str, object] | None, int, str]:
    """POST one JSON-RPC message; returns (reply, HTTP status or 0, session id)."""
    headers = {"Content-Type": "application/json", "Accept": _ACCEPT}
    if session:
        headers["Mcp-Session-Id"] = session
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers, method="POST")
    try:
        with opener.open(request, timeout=timeout) as response:
            body = response.read(_MAX_BODY)
            session = response.headers.get("Mcp-Session-Id") or session
            return _parse_body(body, response.headers.get("Content-Type", "")), response.status, session
    except urllib.error.HTTPError as exc:
        return None, exc.code, session
    except (urllib.error.URLError, OSError):
        return None, 0, session


def _probe_target(opener: urllib.request.OpenerDirector, url: str, timeout: float) -> ProbeOutcome:
    init = {
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {
            "protocolVersion": _PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "skillseraph", "version": __version__},
        },
    }
    reply, status, session = _rpc(opener, url, init, "", timeout)
    if status in _AUTH_STATUSES:
        return ProbeOutcome(reachable=True, detail=f"HTTP {status}")
    if reply is not None and "result" in reply:
        _rpc(opener, url, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session, timeout)
    reply, status, _ = _rpc(opener, url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, session, timeout)
    if status in _AUTH_STATUSES:
        return ProbeOutcome(reachable=True, detail=f"HTTP {status}")
    if reply is None:
        return ProbeOutcome(reachable=False, detail=f"HTTP {status}" if status else "no response")
    tools, complete = _all_tools(opener, url, reply, session, timeout)
    if tools is None:
        return ProbeOutcome(reachable=True, detail="tools/list")
    return ProbeOutcome(
        reachable=True, detail="tools/list", tool_count=len(tools), unauthenticated_tools_list=bool(tools),
        tools_sha256=tool_surface_digest(tools) if complete else "",
        tool_digests=_per_tool_digests(tools) if complete else {},
    )


def _all_tools(
    opener: urllib.request.OpenerDirector, url: str, reply: dict[str, object] | None, session: str, timeout: float,
) -> tuple[list[object] | None, bool]:
    """Tools from every tools/list page, starting at *reply*; (None, False) if the first page has none.

    The server picks the cursors, so pages and tools are capped. A list cut
    short is not complete, and gets no digest: it can neither pass as
    unchanged nor flag drift.
    """
    tools: list[object] = []
    for page in range(_MAX_PAGES):
        result = reply.get("result") if reply else None
        batch = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(result, dict) or not isinstance(batch, list):
            return (None, False) if page == 0 else (tools, False)
        tools.extend(batch)
        cursor = result.get("nextCursor")
        if not isinstance(cursor, str) or not cursor:
            return tools, True
        if len(tools) >= _MAX_TOOLS or page + 1 == _MAX_PAGES:
            break
        message = {"jsonrpc": "2.0", "id": 3 + page, "method": "tools/list", "params": {"cursor": cursor}}
        reply, _, _ = _rpc(opener, url, message, session, timeout)
    return tools, False


def _per_tool_digests(tools: list[object]) -> dict[str, str]:
    """Digest per tool name, so drift can name the tool that changed."""
    return {
        redact(str(t.get("name", "")))[:100]: tool_surface_digest([t]) for t in tools if isinstance(t, dict)
    }


def probe_endpoint(url: str, *, timeout: float = 5.0, allow_private: bool = False) -> ProbeOutcome:
    address, error, private = _resolve(url)
    if reason := error or (None if allow_private else private):
        return ProbeOutcome(reachable=False, detail=f"not probed: {reason}")
    opener = _opener(address)
    base = bare_url(url).rstrip("/")
    targets = [base]
    if urlparse(base).path in {"", "/"}:
        targets.append(urljoin(base + "/", "mcp"))
    outcome = ProbeOutcome(reachable=False, detail="no response")
    for target in targets:
        outcome = _probe_target(opener, target, timeout)
        if outcome.reachable:
            break
    return outcome


def run_external_probe(url: str, command: list[str], *, timeout: float = 30.0) -> str:
    """Run *command* with {url} replaced; the command resolves the host itself.

    ponytail: the private-address check runs first, but the external tool
    does its own DNS lookup, so it is not protected against rebinding.
    """
    argv = [part.replace("{url}", url) for part in command]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"probe command failed: {proc.returncode}")
    return proc.stdout


def _external_report(url: str, command: list[str], timeout: float) -> object:
    """JSON from the command: the {json} report file when the command names one, else stdout.

    A report file is read even on a non-zero exit, since scanners such as
    mcpnuke exit 1 when they have findings.
    """
    if not any("{json}" in part for part in command):
        return json.loads(run_external_probe(url, command, timeout=timeout))
    with tempfile.TemporaryDirectory() as tmp:
        report = Path(tmp, "report.json")
        try:
            run_external_probe(url, [part.replace("{json}", str(report)) for part in command], timeout=timeout)
        except RuntimeError:
            if not report.is_file():
                raise
        if report.stat().st_size > _MAX_REPORT:
            raise ValueError("external probe report is larger than 16 MiB")
        return json.loads(report.read_bytes())


def _imported_finding(ref: McpEndpointRef, item: dict[str, object]) -> Finding:
    """One mcpnuke finding as a skillseraph finding; every field is untrusted server-echoed text."""
    check = re.sub(r"[^a-z0-9]+", "_", str(item.get("check", "")).lower()).strip("_")[:40] or "finding"
    taxonomy = str(item.get("taxonomy_id", ""))
    url = redact(bare_url(ref.url))[:200]

    def text(key: str, limit: int) -> str:
        return redact(str(item.get(key, "")))[:limit]

    return Finding(
        path=ref.path, check=f"mcpnuke_{check}",
        severity=_SEVERITIES.get(str(item.get("severity", "")).upper(), Severity.LOW),
        title=text("title", 200), detail=f"Server '{redact(ref.server_name)}' at {url}: {text('detail', 500)}",
        evidence=text("evidence", 200), platform=Platform.GENERIC,
        taxonomy_id=taxonomy if re.fullmatch(r"MCP-T\d{2}", taxonomy) else "MCP-T07",
        atlas_id="I3", confidence="medium",
    )


def _mcpnuke_outcome(ref: McpEndpointRef, targets: list[object]) -> tuple[ProbeOutcome, list[Finding]]:
    """Outcome and imported findings from an mcpnuke JSON report for one URL."""
    target = next((t for t in targets if isinstance(t, dict)), {})
    inventory = target.get("inventory")
    inventory = inventory if isinstance(inventory, dict) else {}
    if inventory.get("transport") in {None, "none"}:
        return ProbeOutcome(reachable=False, detail="mcpnuke found no MCP endpoint"), []
    tools = inventory.get("tools")
    tools = tools if isinstance(tools, dict) else {}
    count = tools.get("count")
    count = count if isinstance(count, int) else 0
    digest = str(tools.get("sha256", ""))
    outcome = ProbeOutcome(
        reachable=True, detail="mcpnuke", tool_count=count,
        unauthenticated_tools_list=count > 0 and inventory.get("authenticated") is not True,
        tools_sha256=digest if re.fullmatch(r"[0-9a-f]{64}", digest) else "",
    )
    raw = target.get("findings")
    items = [f for f in raw if isinstance(f, dict)][:_MAX_IMPORTED] if isinstance(raw, list) else []
    return outcome, [_imported_finding(ref, item) for item in items]


def _external_outcome(ref: McpEndpointRef, command: list[str], timeout: float) -> tuple[ProbeOutcome, list[Finding]]:
    try:
        data = _external_report(bare_url(ref.url), command, timeout)
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        return ProbeOutcome(reachable=False, detail=redact(str(exc))[:200]), []
    if not isinstance(data, dict):
        return ProbeOutcome(reachable=False, detail="external probe returned no JSON object"), []
    targets = data.get("targets")
    if isinstance(targets, list):
        return _mcpnuke_outcome(ref, targets)
    tools = data.get("tools")
    count = tools if isinstance(tools, int) else len(tools) if isinstance(tools, list) else 0
    return ProbeOutcome(
        reachable=bool(data.get("ok", True)),
        detail="external probe",
        tool_count=count,
        unauthenticated_tools_list=count > 0,
        tools_sha256=tool_surface_digest(tools) if isinstance(tools, list) else "",
    ), []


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
    """Live findings for each HTTP MCP endpoint in *result*; records tool digests on it.

    *timeout* bounds each built-in HTTP request. An external *command* is a
    full scanner run, so it gets five minutes per endpoint instead.
    """
    findings: list[Finding] = []
    for ref in collect_http_mcp_urls(result):
        if not command:
            outcome = probe_endpoint(ref.url, timeout=timeout, allow_private=allow_private)
        elif reason := (_host_error(urlparse(ref.url).hostname or "") if allow_private else blocked_reason(ref.url)):
            outcome = ProbeOutcome(reachable=False, detail=f"not probed: {reason}")
        else:
            outcome, imported = _external_outcome(ref, command, _EXTERNAL_TIMEOUT)
            findings.extend(imported)
        if outcome.tools_sha256:
            result.tool_digests[(ref.path, ref.server_name)] = outcome.tools_sha256
            result.per_tool_digests[(ref.path, ref.server_name)] = outcome.tool_digests
        findings.extend(findings_from_probe(ref, outcome))
    return findings
