"""Compare installed extension directories against recorded content digests."""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

from .checks.extensions import extension_entries
from .models import Finding, Platform, Severity
from .scanner import read_capped

EXTENSION_ROOTS = (".vscode/extensions", ".cursor/extensions", ".windsurf/extensions")


@dataclass(frozen=True)
class DigestManifest:
    """Accepted tree digests per extension id; editors can hold different builds of one id."""

    extensions: dict[str, frozenset[str]]

    def to_json(self) -> str:
        return json.dumps({"extensions": {k: sorted(v) for k, v in sorted(self.extensions.items())}}, indent=2) + "\n"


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
    extensions: dict[str, frozenset[str]] = {}
    for key, value in raw.items():
        listed = [value] if isinstance(value, str) else value if isinstance(value, list) else []
        if digests := frozenset(d for d in listed if isinstance(d, str)):
            extensions[str(key)] = digests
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


def installed_extensions(extensions_root: Path) -> Iterator[tuple[str, str, Path]]:
    """(extension id, version, package.json path) for each extension under *extensions_root*."""
    if not extensions_root.is_dir():
        return
    for manifest_path in sorted(extensions_root.glob("*/package.json")):
        try:
            content, _ = read_capped(manifest_path)
        except OSError:
            continue
        if entries := extension_entries(manifest_path, content):
            yield entries[0][0], entries[0][1], manifest_path


def snapshot_extension_digests(home: Path) -> DigestManifest:
    """Digest every extension installed under *home*'s editor extension roots."""
    digests: dict[str, set[str]] = {}
    for rel in EXTENSION_ROOTS:
        for ext_id, _, manifest_path in installed_extensions(home / rel):
            digests.setdefault(ext_id, set()).add(digest_extension_tree(manifest_path.parent))
    return DigestManifest(extensions={k: frozenset(v) for k, v in digests.items()})


def scan_installed_extension_digests(
    extensions_root: Path,
    manifest: DigestManifest,
) -> list[IntegrityMismatch]:
    mismatches: list[IntegrityMismatch] = []
    for ext_id, _, manifest_path in installed_extensions(extensions_root):
        expected = manifest.extensions.get(ext_id)
        if expected is None:
            continue
        actual = digest_extension_tree(manifest_path.parent)
        if actual not in expected:
            mismatches.append(
                IntegrityMismatch(
                    extension_id=ext_id,
                    path=manifest_path,
                    expected=", ".join(sorted(expected)),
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