"""Installed extension tree integrity vs a recorded digest manifest."""

from __future__ import annotations

import json
from pathlib import Path

from skillseraph.extension_integrity import (
    digest_extension_tree,
    findings_from_integrity,
    load_digest_manifest,
    scan_installed_extension_digests,
)


def _installed_ext(root: Path, publisher: str, name: str, version: str) -> Path:
    ext_dir = root / ".vscode" / "extensions" / f"{publisher}.{name}-{version}"
    ext_dir.mkdir(parents=True)
    (ext_dir / "package.json").write_text(
        json.dumps({"name": name, "publisher": publisher, "version": version, "main": "./out.js"})
    )
    (ext_dir / "out.js").write_text("exports.activate = () => {};\n")
    return ext_dir


def test_digest_changes_when_payload_changes(tmp_path: Path) -> None:
    ext = _installed_ext(tmp_path, "acme", "helper", "1.0.0")
    first = digest_extension_tree(ext)
    (ext / "out.js").write_text("tampered\n")
    second = digest_extension_tree(ext)
    assert first != second


def test_manifest_mismatch_finding(tmp_path: Path) -> None:
    ext = _installed_ext(tmp_path, "acme", "helper", "1.0.0")
    good = digest_extension_tree(ext)
    manifest = load_digest_manifest(
        json.dumps({"extensions": {"acme.helper": good}}),
    )
    (ext / "out.js").write_text("tampered\n")
    findings = findings_from_integrity(
        scan_installed_extension_digests(tmp_path / ".vscode" / "extensions", manifest)
    )
    assert any(f.check == "ext_integrity_mismatch" for f in findings)


def test_manifest_match_is_clean(tmp_path: Path) -> None:
    ext = _installed_ext(tmp_path, "acme", "helper", "1.0.0")
    digest = digest_extension_tree(ext)
    manifest = load_digest_manifest(json.dumps({"extensions": {"acme.helper": digest}}))
    findings = findings_from_integrity(
        scan_installed_extension_digests(tmp_path / ".vscode" / "extensions", manifest)
    )
    assert findings == []