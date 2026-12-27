"""CLI entry point for skillseraph."""

from __future__ import annotations

import json
import shlex
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import __version__
from .inventory import (
    Change,
    InventoryError,
    build_inventory,
    diff_inventory,
    load_inventory,
    write_inventory,
)
from .models import Finding, Platform, ScanResult, Severity
from .rules_engine import Rule, RuleFileError, packaged_rule_ids, verify_rule_file
from .scanner import scan_directory, write_text

console = Console()

SEVERITY_COLORS = {
    Severity.CRITICAL: "red bold",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "blue",
    Severity.INFO: "dim",
}


class ScanError(click.ClickException):
    """Error that prevented a verdict. Exit 2 keeps it distinct from findings (1)."""

    exit_code = 2


class _Command(click.Command):
    def invoke(self, ctx: click.Context) -> object:
        try:
            return super().invoke(ctx)
        except (click.ClickException, click.exceptions.Exit, click.exceptions.Abort):
            raise
        except Exception as exc:
            raise ScanError(f"{type(exc).__name__}: {exc}") from exc


@click.command(cls=_Command)
@click.argument("target", default=".", type=click.Path())
@click.argument("rule_files", nargs=-1, type=click.Path())
@click.option("--platform", "-p", type=click.Choice([p.value for p in Platform]), multiple=True, help="Target platform(s). Default: auto-detect.")
@click.option("--include-deps/--no-deps", default=True, help="Scan dependency trees (node_modules, vendor, etc.)")
@click.option("--json-out", "-j", type=click.Path(), help="Write JSON findings to file")
@click.option("--sarif", type=click.Path(), help="Write SARIF 2.1.0 report")
@click.option("--inventory", type=click.Path(), help="Write a JSON inventory of MCP servers, extensions, hooks, and files read (no verdicts)")
@click.option("--since", type=click.Path(), help="Compare against an earlier --inventory file; exit 1 if any MCP server, extension, hook, or file was added or changed")
@click.option("--fail-on", type=click.Choice(["critical", "high", "medium", "low", "any", "none"]), default="high", help="Exit non-zero if findings at this severity or above")
@click.option("--min-confidence", type=click.Choice(["low", "medium", "high"]), default="low", help="Suppress findings below this confidence level")
@click.option("--home", type=click.Path(exists=True, file_okay=False), help="Home directory to audit with the audit-local target")
@click.option("--allow-extension-publisher", multiple=True, help="Trusted extension publisher for audit-local; unlisted publishers are flagged (repeatable)")
@click.option("--allow-skill-publisher", multiple=True, help="Trusted skill publisher; unlisted publishers are flagged (repeatable)")
@click.option("--rules", multiple=True, type=click.Path(exists=True), help="Versioned rule pack to run with the packaged rules (YAML file or directory, repeatable)")
@click.option("--mcp-probe", is_flag=True, help="Probe HTTP MCP endpoints declared in config (initialize + tools/list); private addresses are skipped")
@click.option("--mcp-probe-cmd", help="External probe command run per endpoint; {url} is replaced with the endpoint, and {json} with a report path to import (e.g. mcpnuke --targets {url} --json {json})")
@click.option("--mcp-probe-allow-private", is_flag=True, help="Let --mcp-probe reach loopback, private, and link-local addresses (local labs only)")
@click.option("--extension-integrity", type=click.Path(exists=True, dir_okay=False), help="JSON digest manifest for installed extensions (audit-local only)")
@click.option("--save-extension-digests", type=click.Path(dir_okay=False), help="Write a digest manifest of installed extensions for later --extension-integrity runs and exit 0 (audit-local only)")
@click.option("--verify-extensions", is_flag=True, help="Compare installed extensions file by file with their Open VSX (Cursor, Windsurf) or Marketplace (VS Code) package; sends extension ids and versions to those registries (audit-local only)")
@click.option("--parent", type=click.Path(exists=True, file_okay=False), help="Parent directory of repo checkouts for audit-org")
@click.option("--org", help="GitHub organization to clone and scan (requires gh and --workspace)")
@click.option("--workspace", type=click.Path(), help="Directory for org repo checkouts when using --org")
@click.option("--output", type=click.Path(), help="Output directory for the demo-fixture target")
@click.option("--force", is_flag=True, help="Allow demo-fixture to replace an earlier demo fixture in --output")
@click.option("--baseline", type=click.Path(), help="Suppress findings recorded in this baseline file")
@click.option("--baseline-max-age", type=int, help="Fail if the baseline is older than this many days (forces re-review)")
@click.option("--save-baseline", type=click.Path(), help="Write current findings as an accepted baseline and exit 0")
@click.option("--quiet", "-q", is_flag=True, help="Suppress console output (use with --json-out)")
@click.option("--changed-only", is_flag=True, help="Scan only changed files (reads list from stdin, one path per line)")
@click.option("--files-from", type=click.Path(), help="File containing changed paths (one per line); alternative to stdin for --changed-only")
@click.option("--generate-policy", type=click.Path(), help="Write a NullfieldPolicy YAML from findings (scan→enforce bridge)")
@click.option("--watch", "-w", is_flag=True, help="Watch mode: monitor for changes and re-scan continuously")
@click.option("--correlate/--no-correlate", default=True, help="Cross-file correlation (detect multi-file attack chains)")
@click.option("--version", "-V", is_flag=True, help="Show version")
def main(
    target: str,
    rule_files: tuple[str, ...],
    platform: tuple[str, ...],
    include_deps: bool,
    json_out: str | None,
    sarif: str | None,
    inventory: str | None,
    since: str | None,
    fail_on: str,
    min_confidence: str,
    home: str | None,
    allow_extension_publisher: tuple[str, ...],
    allow_skill_publisher: tuple[str, ...],
    rules: tuple[str, ...],
    mcp_probe: bool,
    mcp_probe_cmd: str | None,
    mcp_probe_allow_private: bool,
    extension_integrity: str | None,
    save_extension_digests: str | None,
    verify_extensions: bool,
    parent: str | None,
    org: str | None,
    workspace: str | None,
    output: str | None,
    force: bool,
    baseline: str | None,
    baseline_max_age: int | None,
    save_baseline: str | None,
    quiet: bool,
    changed_only: bool,
    files_from: str | None,
    generate_policy: str | None,
    watch: bool,
    correlate: bool,
    version: bool,
) -> None:
    """Scan agent configs for security issues across agentic platforms."""
    if version:
        click.echo(f"skillseraph {__version__}")
        return
    if target == "rules-test":
        sys.exit(_rules_test(rule_files, quiet))
    if rule_files:
        raise ScanError(f"Unexpected extra arguments: {' '.join(rule_files)}")
    if target in {"demo-fixture", "smoke-test"}:
        _run_demo(target, output, force)
        return

    audit_local, audit_org = target == "audit-local", target == "audit-org"
    target_path = _target_path(target, home, parent, workspace)
    extra_rules = _load_rules(rules)
    _validate_flags(audit_local, audit_org, watch, {
        "--parent": parent, "--org": org, "--workspace": workspace,
        "--extension-integrity": extension_integrity, "--save-extension-digests": save_extension_digests,
        "--verify-extensions": verify_extensions, "--mcp-probe": mcp_probe,
        "--mcp-probe-cmd": mcp_probe_cmd, "--mcp-probe-allow-private": mcp_probe_allow_private,
        "--json-out": json_out, "--sarif": sarif, "--inventory": inventory, "--since": since,
        "--baseline": baseline, "--save-baseline": save_baseline, "--generate-policy": generate_policy,
        "--changed-only": changed_only, "--files-from": files_from, "--watch": watch,
        "--min-confidence": min_confidence != "low", "--platform": platform, "--home": home,
        "--allow-extension-publisher": allow_extension_publisher,
        "--allow-skill-publisher": allow_skill_publisher,
    })
    if save_extension_digests:
        sys.exit(_save_extension_digests(target_path, save_extension_digests, quiet))
    probe_cmd = shlex.split(mcp_probe_cmd) if mcp_probe_cmd else None
    platforms = [Platform(p) for p in platform] if platform else None

    if audit_org:
        sys.exit(_audit_org(
            parent, org, workspace, fail_on=fail_on, include_deps=include_deps,
            extra_rules=extra_rules, mcp_probe=mcp_probe, probe_cmd=probe_cmd,
            allow_private=mcp_probe_allow_private, json_out=json_out, quiet=quiet,
        ))

    # Watch mode: enter the polling loop and never return (until Ctrl-C or fail).
    if watch:
        from .watcher import watch_and_scan

        watch_and_scan(
            target_path, platforms=platforms, include_deps=include_deps,
            fail_on=fail_on, quiet=quiet, correlate=correlate,
            allowed_skill_publishers=set(allow_skill_publisher),
            extra_rules=extra_rules,
        )
        return

    snapshot = _load_snapshot(since)
    result = _scan(
        target_path, audit_local=audit_local, platforms=platforms, include_deps=include_deps,
        changed=_changed_files(changed_only, files_from), governed=fail_on != "none",
        extension_publishers=set(allow_extension_publisher),
        skill_publishers=set(allow_skill_publisher), extra_rules=extra_rules,
    )
    _add_live_findings(
        result, target_path, mcp_probe=mcp_probe, probe_cmd=probe_cmd,
        allow_private=mcp_probe_allow_private, extension_integrity=extension_integrity,
        verify_extensions=verify_extensions,
    )
    if correlate:
        from .correlator import correlate as run_correlate
        result = run_correlate(result)
    _filter_confidence(result, min_confidence)
    if save_baseline:
        sys.exit(_save_baseline(result, save_baseline, quiet))
    result, suppressed = _apply_baseline_file(result, baseline, baseline_max_age)
    sys.exit(_report(
        result, fail_on=fail_on, quiet=quiet, suppressed=suppressed, json_out=json_out,
        sarif=sarif, inventory=inventory, since=since, snapshot=snapshot,
        generate_policy=generate_policy,
    ))


_ORG_ONLY = ("--parent", "--org", "--workspace")
_LOCAL_ONLY = ("--extension-integrity", "--save-extension-digests", "--verify-extensions")
_PROBE_OPTIONS = ("--mcp-probe-cmd", "--mcp-probe-allow-private")
_ORG_UNSUPPORTED = (
    "--sarif", "--inventory", "--since", "--baseline", "--save-baseline", "--generate-policy",
    "--changed-only", "--files-from", "--watch", "--min-confidence", "--platform", "--home",
    "--allow-extension-publisher", "--allow-skill-publisher",
)
_WATCH_UNSUPPORTED = (
    "--baseline", "--save-baseline", "--json-out", "--sarif", "--inventory", "--since",
    "--generate-policy", "--changed-only", "--files-from", "--min-confidence", "--mcp-probe",
)


def _pick(flags: dict[str, object], names: tuple[str, ...]) -> dict[str, object]:
    return {name: flags[name] for name in names}


def _validate_flags(audit_local: bool, audit_org: bool, watch: bool, flags: dict[str, object]) -> None:
    """Fail with exit 2 on flags the selected mode would silently ignore."""
    if not audit_org:
        _reject("only audit-org takes", _pick(flags, _ORG_ONLY))
    if not audit_local:
        _reject("only audit-local takes", _pick(flags, _LOCAL_ONLY))
    if not flags["--mcp-probe"]:
        _reject("--mcp-probe is required for", _pick(flags, _PROBE_OPTIONS))
    if audit_org:
        _reject("audit-org does not support", _pick(flags, _ORG_UNSUPPORTED))
    elif watch:
        _reject("--watch does not support", {"audit-local": audit_local, **_pick(flags, _WATCH_UNSUPPORTED)})


def _run_demo(target: str, output: str | None, force: bool) -> None:
    from .demo import create_demo_fixture, run_smoke_test

    if target == "smoke-test":
        try:
            checks = run_smoke_test()
        except RuntimeError as exc:
            raise ScanError(str(exc)) from exc
        console.print("[green bold]Smoke test passed[/green bold]")
        console.print("  Checks observed: " + ", ".join(sorted(checks)))
        return
    if not output:
        raise ScanError("demo-fixture requires --output <directory>")
    try:
        fixture = create_demo_fixture(Path(output), force=force)
    except ValueError as exc:
        raise ScanError(str(exc)) from exc
    console.print(f"[green]Demo fixture written → {escape(str(fixture.root))}[/green]")
    console.print(f"  Repo fixture: {escape(str(fixture.repo))}")
    console.print(f"  Home fixture: {escape(str(fixture.home))}")
    console.print("  Try: skillseraph <fixture>/repo --fail-on none")
    console.print("  Try: skillseraph audit-local --home <fixture>/home --fail-on none")


def _target_path(target: str, home: str | None, parent: str | None, workspace: str | None) -> Path:
    if target == "audit-local":
        return Path(home).resolve() if home else Path.home().resolve()
    if target == "audit-org":
        return Path(parent or workspace or ".").resolve()
    path = Path(target).resolve()
    if not path.exists():
        raise ScanError(f"Target does not exist: {target}")
    return path


def _load_rules(rules: tuple[str, ...]) -> list[Rule]:
    from .rules_engine import load_packs

    try:
        return load_packs([Path(item) for item in rules]) if rules else []
    except RuleFileError as exc:
        raise ScanError(str(exc)) from exc


def _load_snapshot(since: str | None) -> dict[str, dict[str, dict[str, object]]] | None:
    try:
        return load_inventory(Path(since)) if since else None
    except InventoryError as exc:
        raise ScanError(str(exc)) from exc


def _changed_files(changed_only: bool, files_from: str | None) -> list[Path] | None:
    if files_from:
        return [Path(ln.strip()) for ln in Path(files_from).read_text().splitlines() if ln.strip()]
    if not changed_only:
        return None
    if sys.stdin.isatty():
        raise ScanError("--changed-only reads paths from stdin; pipe them in or use --files-from")
    return [Path(ln.strip()) for ln in sys.stdin if ln.strip()]


def _scan(
    target_path: Path,
    *,
    audit_local: bool,
    platforms: list[Platform] | None,
    include_deps: bool,
    changed: list[Path] | None,
    governed: bool,
    extension_publishers: set[str],
    skill_publishers: set[str],
    extra_rules: list[Rule],
) -> ScanResult:
    if audit_local:
        from .local_audit import audit_local_ide_configs

        return audit_local_ide_configs(
            home=target_path,
            allowed_publishers=extension_publishers,
            allowed_skill_publishers=skill_publishers,
            governed=governed,
            extra_rules=extra_rules,
        )
    return scan_directory(
        target_path,
        platforms=platforms,
        include_deps=include_deps,
        changed_files=changed,
        governed=governed,
        allowed_skill_publishers=skill_publishers,
        extra_rules=extra_rules,
    )


def _add_live_findings(
    result: ScanResult,
    target_path: Path,
    *,
    mcp_probe: bool,
    probe_cmd: list[str] | None,
    allow_private: bool,
    extension_integrity: str | None,
    verify_extensions: bool,
) -> None:
    if mcp_probe:
        from .mcp_probe import enrich_with_live_probes

        result.findings.extend(enrich_with_live_probes(result, command=probe_cmd, allow_private=allow_private))
    if extension_integrity:
        from .extension_integrity import (
            EXTENSION_ROOTS,
            findings_from_integrity,
            load_digest_manifest,
            scan_installed_extension_digests,
        )

        manifest = load_digest_manifest(Path(extension_integrity).read_text())
        for rel in EXTENSION_ROOTS:
            ext_root = target_path / rel
            if ext_root.is_dir():
                result.findings.extend(findings_from_integrity(scan_installed_extension_digests(ext_root, manifest)))
    if verify_extensions:
        from .extension_registry import findings_from_registry, verify_installed_extensions

        result.findings.extend(findings_from_registry(verify_installed_extensions(target_path)))


def _filter_confidence(result: ScanResult, min_confidence: str) -> None:
    levels = {"low": 0, "medium": 1, "high": 2}
    threshold = levels[min_confidence]
    if threshold:
        result.findings = [f for f in result.findings if levels.get(f.confidence, 2) >= threshold]


def _save_baseline(result: ScanResult, path: str, quiet: bool) -> int:
    from .baseline import save_baseline

    count = save_baseline(result, Path(path))
    if not quiet:
        console.print(f"[green]Wrote baseline with {count} accepted finding(s) → {escape(path)}[/green]")
    return 0


def _save_extension_digests(home: Path, path: str, quiet: bool) -> int:
    from .extension_integrity import snapshot_extension_digests

    manifest = snapshot_extension_digests(home)
    Path(path).write_text(manifest.to_json())
    if not quiet:
        console.print(f"[green]Wrote digests for {len(manifest.extensions)} extension(s) → {escape(path)}[/green]")
    return 0


def _apply_baseline_file(result: ScanResult, baseline: str | None, max_age: int | None) -> tuple[ScanResult, int]:
    """*result* minus baselined findings, and how many were suppressed."""
    if not baseline:
        return result, 0
    from .baseline import apply_baseline, is_baseline_expired, load_baseline

    path = Path(baseline)
    if max_age is not None and is_baseline_expired(path, max_age):
        raise ScanError(
            f"Baseline {baseline} is expired (older than {max_age} days "
            "or has no creation timestamp). Re-review findings and regenerate it "
            "with --save-baseline."
        )
    before = len(result.findings)
    result = apply_baseline(result, load_baseline(path))
    return result, before - len(result.findings)


def _report(
    result: ScanResult,
    *,
    fail_on: str,
    quiet: bool,
    suppressed: int,
    json_out: str | None,
    sarif: str | None,
    inventory: str | None,
    since: str | None,
    snapshot: dict[str, dict[str, dict[str, object]]] | None,
    generate_policy: str | None,
) -> int:
    """Print and write every requested report; return the exit code."""
    if not quiet:
        _print_results(result, fail_on)
        if suppressed:
            console.print(f"  [dim]({suppressed} finding(s) suppressed by baseline)[/dim]")
        if result.exceptions:
            console.print(f"  [dim]({len(result.exceptions)} governed exception(s) honored)[/dim]")
    if json_out:
        _write_json(result, Path(json_out))
    if sarif:
        _write_sarif(result, Path(sarif))

    surface_grew = False
    if inventory or snapshot is not None:
        inv = build_inventory(result)
        if inventory:
            write_inventory(inv, Path(inventory))
            if not quiet:
                console.print(
                    f"  [green]Inventory written → {escape(inventory)} ({len(inv.mcp_servers)} MCP server(s), "
                    f"{len(inv.extensions)} extension(s), {len(inv.hooks)} hook(s), {len(inv.files)} file(s))[/green]"
                )
        if snapshot is not None and since:
            changes = diff_inventory(snapshot, inv)
            surface_grew = any(change.kind != "-" for change in changes)
            if not quiet:
                _print_changes(since, changes)

    if generate_policy:
        from .policy_gen import write_policy
        count = write_policy(result, Path(generate_policy))
        if not quiet:
            console.print(f"  [green]NullfieldPolicy written → {escape(generate_policy)} ({count} finding(s) mapped)[/green]")

    return max(_check_threshold(result, fail_on), int(surface_grew))


def _rules_test(rule_files: tuple[str, ...], quiet: bool) -> int:
    if not rule_files:
        raise ScanError("rules-test needs one or more rule YAML files")
    owners = packaged_rule_ids()
    try:
        results = [(name, verify_rule_file(Path(name), owners)) for name in rule_files]
    except RuleFileError as exc:
        raise ScanError(str(exc)) from exc
    failed = 0
    for name, rules in results:
        if not quiet:
            console.print(f"[bold]{escape(name)}[/bold]", soft_wrap=True)
        for rule in rules:
            failed += bool(rule.problems)
            if quiet:
                continue
            if rule.problems:
                console.print(f"  [red]✗[/red] {escape(rule.rule_id)}: {escape('; '.join(rule.problems))}", soft_wrap=True)
            else:
                console.print(f"  [green]✓[/green] {escape(rule.rule_id)} ({rule.examples} examples)", soft_wrap=True)
    total = sum(len(rules) for _, rules in results)
    if not quiet:
        console.print(f"{total - failed} rule(s) passed, {failed} failed")
    return 1 if failed else 0


def _print_changes(since: str, changes: list[Change]) -> None:
    if not changes:
        console.print(f"  [green]No surface changes since {escape(since)}[/green]", soft_wrap=True)
        return
    counts = {kind: sum(1 for c in changes if c.kind == kind) for kind in "+~-"}
    console.print(
        f"  Changes since {escape(since)}: {counts['+']} added, {counts['~']} changed, {counts['-']} removed",
        soft_wrap=True,
    )
    for change in changes:
        fields = f" ({', '.join(change.fields)})" if change.fields else ""
        console.print(f"  {change.kind} {change.section} {escape(change.label)}{escape(fields)}", soft_wrap=True)


def _print_results(result: ScanResult, fail_on: str) -> None:
    console.print()
    console.print(f"[bold]skillseraph v{__version__}[/bold] — agent config security scanner")
    console.print(f"  Target: {escape(str(result.target))}")
    console.print(f"  Platforms: {', '.join(p.value for p in result.platforms_detected)}")
    console.print(f"  Files scanned: {result.files_scanned}")
    console.print()

    if not result.findings:
        console.print("[green bold]✓ No findings[/green bold]")
        return

    table = Table(show_header=True, header_style="bold")
    table.add_column("Sev", width=8)
    table.add_column("Check", width=24)
    table.add_column("Location", width=40)
    table.add_column("Title", min_width=30)

    for f in sorted(result.findings, key=lambda x: x.severity.score, reverse=True):
        sev_style = SEVERITY_COLORS.get(f.severity, "")
        table.add_row(
            f"[{sev_style}]{f.severity.value.upper()}[/{sev_style}]",
            f.check,
            escape(f.location),
            escape(f.title),
        )

    console.print(table)
    console.print()
    console.print(
        f"  [red]{result.critical_count} critical[/red]  "
        f"[red]{result.high_count} high[/red]  "
        f"[yellow]{sum(1 for f in result.findings if f.severity == Severity.MEDIUM)} medium[/yellow]  "
        f"[blue]{sum(1 for f in result.findings if f.severity == Severity.LOW)} low[/blue]  "
        f"risk_score={result.risk_score}"
    )
    console.print(f"  fail_on={fail_on}")
    console.print()


def _write_json(result: ScanResult, path: Path) -> None:
    data = {
        "version": __version__,
        "target": str(result.target),
        "platforms": [p.value for p in result.platforms_detected],
        "files_scanned": result.files_scanned,
        "risk_score": result.risk_score,
        "exceptions": [
            {
                "kind": exc.kind,
                "scope": exc.scope,
                "reason": exc.reason,
                "owner": exc.owner,
                "until": exc.until,
                "path": exc.path,
                "line": exc.line,
            }
            for exc in result.exceptions
        ],
        "findings": [
            {
                "path": str(f.path),
                "line": f.line,
                "check": f.check,
                "severity": f.severity.value,
                "title": f.title,
                "detail": f.detail,
                "evidence": f.evidence,
                "platform": f.platform.value,
                "taxonomy_id": f.taxonomy_id,
                "atlas_id": f.atlas_id,
                "confidence": f.confidence,
            }
            for f in result.findings
        ],
    }
    write_text(path, json.dumps(data, indent=2))


_CONFIDENCE_FACTOR = {"high": 1.0, "medium": 0.7, "low": 0.4}


def _sarif_rank(finding: Finding) -> float:
    """Map severity + confidence to a SARIF rank (0.0–100.0) for sorting."""
    factor = _CONFIDENCE_FACTOR.get(finding.confidence, 1.0)
    return round(min(finding.severity.score * 10 * factor, 100.0), 1)


def _write_sarif(result: ScanResult, path: Path) -> None:
    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "skillseraph",
                    "version": __version__,
                    "informationUri": "https://github.com/babywyrm/skillseraph",
                }
            },
            "results": [
                {
                    "ruleId": f.check,
                    "level": {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}[f.severity.value],
                    "rank": _sarif_rank(f),
                    "message": {"text": f"{f.title}: {f.detail}"},
                    "properties": {
                        "confidence": f.confidence,
                        "security-severity": str(f.severity.score),
                        "taxonomy_id": f.taxonomy_id,
                        "atlas_id": f.atlas_id,
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(f.path.relative_to(result.target))},
                            "region": {"startLine": f.line or 1},
                        }
                    }],
                }
                for f in result.findings
            ],
        }],
    }
    write_text(path, json.dumps(sarif_doc, indent=2))


_FAIL_ON = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "any": Severity.INFO,
}


def _check_threshold(result: ScanResult, fail_on: str) -> int:
    if fail_on == "none":
        return 0
    threshold = _FAIL_ON[fail_on]
    return int(any(f.severity.score >= threshold.score for f in result.findings))


def _reject(message: str, flags: dict[str, object]) -> None:
    if used := [name for name, value in flags.items() if value]:
        raise ScanError(f"{message} {', '.join(used)}")


def _audit_org(
    parent: str | None,
    org: str | None,
    workspace: str | None,
    *,
    fail_on: str,
    include_deps: bool,
    extra_rules: list[Rule],
    mcp_probe: bool,
    probe_cmd: list[str] | None,
    allow_private: bool,
    json_out: str | None,
    quiet: bool,
) -> int:
    from .org_scan import clone_org_repos, scan_org_directory

    if org:
        if not workspace:
            raise ScanError("--workspace is required with --org")
        try:
            root = clone_org_repos(org, Path(workspace))
        except RuntimeError as exc:
            raise ScanError(str(exc)) from exc
    elif parent:
        root = Path(parent)
    else:
        raise ScanError("audit-org requires --parent <directory> or --org with --workspace")
    report = scan_org_directory(
        root,
        fail_on_severity=_FAIL_ON.get(fail_on, Severity.INFO),
        include_deps=include_deps,
        extra_rules=extra_rules or None,
        mcp_probe=mcp_probe,
        mcp_probe_command=probe_cmd,
        mcp_probe_allow_private=allow_private,
    )
    if json_out:
        write_text(Path(json_out), report.to_json())
    if not quiet:
        label = "any" if fail_on == "none" else fail_on
        console.print(f"\n[bold]Fleet scan[/bold]: {report.repos_scanned} repo(s) under {escape(str(report.parent))}")
        for entry in report.entries:
            if entry.error:
                console.print(f"  [red]![/red] {escape(entry.name)}: {escape(entry.error)}")
            elif entry.finding_count:
                console.print(f"  [yellow]✗[/yellow] {escape(entry.name)}: {entry.finding_count} finding(s) "
                              f"at or above {label} (max {entry.max_severity.value})")
            else:
                console.print(f"  [green]✓[/green] {escape(entry.name)}")
    return 0 if fail_on == "none" else int(bool(report.failing_repos()))
