"""Fleet exposure reporting over a directory of repository checkouts."""

from __future__ import annotations

import json
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path

from .models import Finding, ScanResult, Severity
from .rules_engine import Rule
from .scanner import scan_directory


@dataclass(frozen=True)
class OrgRepoEntry:
    name: str
    path: Path
    finding_count: int
    max_severity: Severity
    error: str = ""


@dataclass(frozen=True)
class OrgScanReport:
    parent: Path
    entries: list[OrgRepoEntry]
    repos_scanned: int

    def failing_repos(self, threshold: Severity) -> list[str]:
        return [
            entry.name
            for entry in self.entries
            if entry.error == ""
            and entry.finding_count > 0
            and entry.max_severity.score >= threshold.score
        ]

    def to_json(self) -> str:
        payload = {
            "parent": str(self.parent),
            "repos_scanned": self.repos_scanned,
            "entries": [
                {
                    **{
                        k: (
                            v.value
                            if isinstance(v, Severity)
                            else str(v)
                            if isinstance(v, Path)
                            else v
                        )
                        for k, v in asdict(entry).items()
                    },
                }
                for entry in self.entries
            ],
        }
        return json.dumps(payload, indent=2)


def _max_severity(findings: list[Finding]) -> Severity:
    if not findings:
        return Severity.INFO
    return min(findings, key=lambda item: item.severity.score).severity


def _threshold_findings(result: ScanResult, threshold: Severity) -> list[Finding]:
    return [f for f in result.findings if f.severity.score >= threshold.score]


def scan_org_directory(
    parent: Path,
    *,
    fail_on_severity: Severity = Severity.HIGH,
    include_deps: bool = False,
    extra_rules: list[Rule] | None = None,
    mcp_probe: bool = False,
    mcp_probe_command: list[str] | None = None,
    extension_manifest: Path | None = None,
) -> OrgScanReport:
    """Scan each immediate child directory as an independent repository."""
    from .extension_integrity import (
        findings_from_integrity,
        load_digest_manifest,
        scan_installed_extension_digests,
    )
    from .mcp_probe import enrich_with_live_probes

    parent = parent.resolve()
    entries: list[OrgRepoEntry] = []
    manifest = load_digest_manifest(extension_manifest.read_text()) if extension_manifest else None

    for child in sorted(parent.iterdir()):
        if not child.is_dir():
            continue
        try:
            result = scan_directory(
                child,
                include_deps=include_deps,
                extra_rules=extra_rules,
            )
            findings = list(result.findings)
            if mcp_probe:
                findings.extend(
                    enrich_with_live_probes(result, command=mcp_probe_command),
                )
            if manifest is not None:
                ext_root = child / ".vscode" / "extensions"
                if ext_root.is_dir():
                    findings.extend(
                        findings_from_integrity(
                            scan_installed_extension_digests(ext_root, manifest),
                        ),
                    )
            at_threshold = _threshold_findings(
                ScanResult(target=child, findings=findings),
                fail_on_severity,
            )
            entries.append(
                OrgRepoEntry(
                    name=child.name,
                    path=child,
                    finding_count=len(at_threshold),
                    max_severity=_max_severity(findings),
                ),
            )
        except OSError as exc:
            entries.append(
                OrgRepoEntry(
                    name=child.name,
                    path=child,
                    finding_count=0,
                    max_severity=Severity.INFO,
                    error=str(exc),
                ),
            )

    return OrgScanReport(parent=parent, entries=entries, repos_scanned=len(entries))


def gh_list_org_repos(org: str) -> list[str]:
    """Return ``owner/name`` entries for a GitHub organization (requires ``gh``)."""
    proc = subprocess.run(
        ["gh", "repo", "list", org, "--limit", "1000", "--json", "nameWithOwner", "-q", ".[].nameWithOwner"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"gh repo list {org} failed")
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def scan_org_github(
    org: str,
    workspace: Path,
    *,
    shallow_clone: bool = True,
    fail_on_severity: Severity = Severity.HIGH,
    include_deps: bool = False,
    extra_rules: list[Rule] | None = None,
    mcp_probe: bool = False,
    mcp_probe_command: list[str] | None = None,
    extension_manifest: Path | None = None,
) -> OrgScanReport:
    """Clone missing org repos under *workspace* then scan the workspace."""
    workspace.mkdir(parents=True, exist_ok=True)
    for full_name in gh_list_org_repos(org):
        slug = full_name.split("/", 1)[-1]
        dest = workspace / slug
        if not dest.exists():
            cmd = ["gh", "repo", "clone", full_name, str(dest)]
            if shallow_clone:
                cmd.extend(["--", "--depth", "1"])
            proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip() or f"clone {full_name} failed")
    return scan_org_directory(
        workspace,
        fail_on_severity=fail_on_severity,
        include_deps=include_deps,
        extra_rules=extra_rules,
        mcp_probe=mcp_probe,
        mcp_probe_command=mcp_probe_command,
        extension_manifest=extension_manifest,
    )