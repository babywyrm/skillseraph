"""Installed extension tree integrity vs a recorded digest manifest."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from skillseraph.cli import main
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

def _audit_local(*args: str) -> tuple[int, str]:
    result = CliRunner().invoke(main, ["audit-local", *args])
    return result.exit_code, result.output


def test_saved_digests_round_trip_and_catch_tampering(tmp_path: Path) -> None:
    ext = _installed_ext(tmp_path, "acme", "helper", "1.0.0")
    manifest, report = tmp_path / "digests.json", tmp_path / "r.json"
    code, _ = _audit_local("--home", str(tmp_path), "--save-extension-digests", str(manifest), "-q")
    assert code == 0
    assert json.loads(manifest.read_text()) == {"extensions": {"acme.helper": [digest_extension_tree(ext)]}}

    clean = ["--home", str(tmp_path), "--extension-integrity", str(manifest), "--fail-on", "none", "-q"]
    _audit_local(*clean, "-j", str(report))
    assert not [f for f in json.loads(report.read_text())["findings"] if f["check"] == "ext_integrity_mismatch"]

    (ext / "out.js").write_text("tampered\n")
    _audit_local(*clean, "-j", str(report))
    assert [f for f in json.loads(report.read_text())["findings"] if f["check"] == "ext_integrity_mismatch"]


def test_saved_digests_keep_every_installed_copy(tmp_path: Path) -> None:
    vscode = _installed_ext(tmp_path, "acme", "helper", "1.0.0")
    cursor = tmp_path / ".cursor" / "extensions" / "acme.helper-2.0.0"
    cursor.mkdir(parents=True)
    (cursor / "package.json").write_text(json.dumps({"name": "helper", "publisher": "acme", "version": "2.0.0"}))
    manifest = tmp_path / "digests.json"
    _audit_local("--home", str(tmp_path), "--save-extension-digests", str(manifest), "-q")
    saved = load_digest_manifest(manifest.read_text())
    assert saved.extensions["acme.helper"] == {digest_extension_tree(vscode), digest_extension_tree(cursor)}
    for root in (".vscode/extensions", ".cursor/extensions"):
        assert scan_installed_extension_digests(tmp_path / root, saved) == []


def test_manifest_accepts_a_digest_list(tmp_path: Path) -> None:
    manifest = load_digest_manifest(json.dumps({"extensions": {"a.b": ["d1", "d2"], "c.d": "d3", "e.f": 7}}))
    assert manifest.extensions == {"a.b": {"d1", "d2"}, "c.d": {"d3"}}


def test_save_extension_digests_needs_audit_local(tmp_path: Path) -> None:
    result = CliRunner().invoke(main, [str(tmp_path), "--save-extension-digests", str(tmp_path / "d.json")])
    assert result.exit_code == 2
    assert "only audit-local takes" in result.output
