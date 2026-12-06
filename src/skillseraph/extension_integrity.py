"""Compare installed extension directories against recorded content digests."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from .checks.extensions import extension_entries
from .models import Finding, Platform, Severity
from .scanner import read_capped

# Only hash runtime files; manifests change on update while payload may not.
_SKIP_DIGEST_NAMES = frozenset({"package.json", "package-lock.json", ".package-lock.json"})


@dataclass(frozen=True)
class DigestManifest:
    extensions: dict[str, str]


@dataclass(frozen=True)
class IntegrityMismatch:
    extension_id: str
    path: Path
    expected: str
    actual: str


def load_digest_manifest(text: str) -> DigestManifest:
    data = json.loads(text)
    if not isinstance(data, dict):
        raise TypeError("manifest must be a JSON object")
    raw = data.get("extensions", data)
    if not isinstance(raw, dict):
        raise TypeError("manifest.extensions must be an object")
    extensions = {str(key): str(value) for key, value in raw.items() if isinstance(value, str)}
    return DigestManifest(extensions=extensions)


def digest_extension_tree(ext_dir: Path) -> str:
    """SHA-256 over sorted relative paths and file hashes under *ext_dir*."""
    digest = hashlib.sha256()
    if not ext_dir.is_dir():
        return digest.hexdigest()
    files = sorted(
        path
        for path in ext_dir.rglob("*")
        if path.is_file() and path.name not in _SKIP_DIGEST_NAMES
    )
    for path in files:
        rel = path.relative_to(ext_dir).as_posix().encode()
        digest.update(rel)
        digest.update(path.read_bytes())
    return digest.hexdigest()


def scan_installed_extension_digests(
    extensions_root: Path,
    manifest: DigestManifest,
) -> list[IntegrityMismatch]:
    mismatches: list[IntegrityMismatch] = []
    if not extensions_root.is_dir():
        return mismatches
    for manifest_path in sorted(extensions_root.glob("*/package.json")):
        try:
            content, _ = read_capped(manifest_path)
        except OSError:
            continue
        entries = extension_entries(manifest_path, content)
        if not entries:
            continue
        ext_id = entries[0][0]
        expected = manifest.extensions.get(ext_id)
        if expected is None:
            continue
        actual = digest_extension_tree(manifest_path.parent)
        if actual != expected:
            mismatches.append(
                IntegrityMismatch(
                    extension_id=ext_id,
                    path=manifest_path,
                    expected=expected,
                    actual=actual,
                ),
            )
    return mismatches


def findings_from_integrity(mismatches: list[IntegrityMismatch]) -> list[Finding]:
    findings: list[Finding] = []
    for item in mismatches:
        findings.append(
            Finding(
                path=item.path,
                check="ext_integrity_mismatch",
                severity=Severity.HIGH,
                title="Installed extension content does not match recorded digest",
                detail=(
                    f"Extension '{item.extension_id}' on disk differs from the integrity manifest. "
                    "This can indicate post-install tampering or an unexpected update."
                ),
                evidence=f"expected={item.expected[:16]}… actual={item.actual[:16]}…",
                platform=Platform.VSCODE,
                taxonomy_id="MCP-T08",
                atlas_id="D3",
                confidence="high",
            ),
        )
    return findings