"""Compare installed extension directories against recorded content digests."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path

from .checks.extensions import extension_entries
from .models import Finding, Platform, Severity
from .scanner import read_capped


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
    """SHA-256 over every file and symlink under *ext_dir*, manifest included.

    Each entry is length-prefixed so path and content bytes cannot shift
    between entries. Symlinks are recorded by target and never followed;
    other non-regular files are skipped.
    """
    entries: list[tuple[bytes, bytes]] = []
    for root, dirs, files in os.walk(ext_dir):
        for name in (*dirs, *files):
            path = Path(root, name)
            rel = path.relative_to(ext_dir).as_posix().encode()
            if path.is_symlink():
                entries.append((rel, b"L" + os.fsencode(os.readlink(path))))
            elif path.is_file():
                with path.open("rb") as handle:
                    entries.append((rel, b"F" + hashlib.file_digest(handle, "sha256").digest()))
    digest = hashlib.sha256()
    for rel, value in sorted(entries):
        for part in (rel, value):
            digest.update(len(part).to_bytes(8, "big"))
            digest.update(part)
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