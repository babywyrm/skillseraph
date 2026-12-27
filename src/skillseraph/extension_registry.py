"""Compare installed extensions file by file with the package their registry serves.

VS Code installs from the Visual Studio Marketplace, Cursor from its own
gallery and then Open VSX, and Windsurf from Open VSX. One id and version
can be different code on two registries, so each editor's extensions are
checked only against the sources that editor uses, in its order. At install
the editor adds a .vsixmanifest, signature files, and a __metadata key in
package.json; those are ignored, and every other file must match.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import tempfile
import urllib.error
import urllib.request
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from http.client import HTTPMessage
from pathlib import Path
from typing import IO

from . import __version__
from .checks import redact
from .extension_integrity import installed_extensions
from .models import Finding, Platform, Severity
from .scanner import read_capped

OPEN_VSX = "Open VSX"
MARKETPLACE = "Visual Studio Marketplace"
CURSOR_MARKETPLACE = "Cursor Marketplace"
_ROOTS = (
    (".vscode/extensions", (MARKETPLACE,), Platform.VSCODE),
    (".cursor/extensions", (CURSOR_MARKETPLACE, OPEN_VSX), Platform.CURSOR),
    (".windsurf/extensions", (OPEN_VSX,), Platform.WINDSURF),
)
_OPEN_VSX_API = "https://open-vsx.org/api"
_GALLERIES = {
    MARKETPLACE: "https://marketplace.visualstudio.com/_apis/public/gallery/publishers",
    CURSOR_MARKETPLACE: "https://marketplace.cursorapi.com/_apis/public/gallery/publishers",
}
_INSTALL_ARTIFACTS = {".vsixmanifest", ".signature.package.json", ".signature.sigzip"}
_MAX_PACKAGE = 256 * 1024 * 1024
_MAX_UNPACKED = 1024 * 1024 * 1024
_MAX_ENTRIES = 50_000
_MAX_META = 1024 * 1024
_SPOOL = 16 * 1024 * 1024
_TIMEOUT = 60.0
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]*")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z.+-]*")
_TARGET_PLATFORM = re.compile(r'TargetPlatform="([a-z0-9-]+)"')

Fetch = Callable[[str, int], IO[bytes]]


class RegistryError(Exception):
    """A registry lookup or package that cannot be used for comparison."""


@dataclass(frozen=True)
class RegistryCheck:
    extension_id: str
    version: str
    path: Path
    registry: str
    platform: Platform
    changed: tuple[str, ...] = ()
    added: tuple[str, ...] = ()
    missing: tuple[str, ...] = ()
    error: str = ""


class _HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self, req: urllib.request.Request, fp: IO[bytes], code: int, msg: str, headers: HTTPMessage, newurl: str,
    ) -> urllib.request.Request | None:
        if not newurl.startswith("https://"):
            raise RegistryError("registry redirected to a non-https URL")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_opener = urllib.request.build_opener(_HttpsOnlyRedirect)


def _fetch(url: str, limit: int) -> IO[bytes]:
    """Body of *url*, at most *limit* bytes, spooled to disk past 16 MiB."""
    request = urllib.request.Request(url, headers={"User-Agent": f"skillseraph/{__version__}"})
    out = tempfile.SpooledTemporaryFile(max_size=_SPOOL)  # noqa: SIM115 - returned open; the caller closes it
    try:
        with _opener.open(request, timeout=_TIMEOUT) as response:
            gzipped = response.headers.get("Content-Encoding") == "gzip"
            body = gzip.GzipFile(fileobj=response) if gzipped else response
            total = 0
            while chunk := body.read(1 << 20):
                total += len(chunk)
                if total > limit:
                    raise RegistryError(f"response larger than {limit} bytes")
                out.write(chunk)
    except urllib.error.HTTPError as exc:
        out.close()
        raise RegistryError(f"HTTP {exc.code}") from exc
    except (urllib.error.URLError, OSError, EOFError) as exc:
        out.close()
        raise RegistryError(f"cannot fetch {url}: {exc}") from exc
    except RegistryError:
        out.close()
        raise
    out.seek(0)
    return out


def _canonical_manifest(data: bytes) -> bytes:
    """package.json without the editor's __metadata key, so install-time edits compare equal."""
    try:
        manifest = json.loads(data)
    except (ValueError, UnicodeDecodeError):
        return data
    if not isinstance(manifest, dict):
        return data
    manifest.pop("__metadata", None)
    return json.dumps(manifest, sort_keys=True).encode()


def _sha256(handle: IO[bytes]) -> str:
    digest = hashlib.sha256()
    while chunk := handle.read(1 << 20):
        digest.update(chunk)
    return digest.hexdigest()


def _digest(rel: str, handle: IO[bytes]) -> str:
    if rel == "package.json":
        return hashlib.sha256(_canonical_manifest(handle.read())).hexdigest()
    return _sha256(handle)


def _package_files(package: IO[bytes]) -> dict[str, str]:
    """Digest per file under extension/ in a .vsix, bounded by entry count and declared size."""
    with zipfile.ZipFile(package) as archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if len(infos) > _MAX_ENTRIES:
            raise RegistryError(f"package has more than {_MAX_ENTRIES} entries")
        if sum(info.file_size for info in infos) > _MAX_UNPACKED:
            raise RegistryError(f"package is larger than {_MAX_UNPACKED} bytes unpacked")
        files: dict[str, str] = {}
        for info in infos:
            if info.filename.startswith("extension/"):
                rel = info.filename.removeprefix("extension/")
                with archive.open(info) as handle:
                    files[rel] = _digest(rel, handle)
        return files


def _installed_files(ext_dir: Path) -> dict[str, str]:
    """Digest per file on disk; symlinks never match a package file, so they show up as added or changed."""
    files: dict[str, str] = {}
    for root, dirs, names in os.walk(ext_dir):
        for name in (*dirs, *names):
            path = Path(root, name)
            rel = path.relative_to(ext_dir).as_posix()
            if path.is_symlink():
                files[rel] = "symlink:" + os.readlink(path)
            elif path.is_file() and rel not in _INSTALL_ARTIFACTS:
                with path.open("rb") as handle:
                    files[rel] = _digest(rel, handle)
    return files


def _open_vsx_package(publisher: str, name: str, version: str, target: str, fetch: Fetch) -> IO[bytes]:
    with fetch(f"{_OPEN_VSX_API}/{publisher}/{name}/{target or 'universal'}/{version}", _MAX_META) as meta_body:
        meta = json.load(meta_body)
    files = meta.get("files") if isinstance(meta, dict) else None
    download = files.get("download") if isinstance(files, dict) else None
    checksum = files.get("sha256") if isinstance(files, dict) else None
    if not (isinstance(download, str) and isinstance(checksum, str)
            and download.startswith("https://") and checksum.startswith("https://")):
        raise RegistryError("Open VSX gave no https download and sha256 URLs")
    with fetch(checksum, 1024) as checksum_body:
        expected = checksum_body.read().decode("ascii", errors="replace").split()[:1]
    package = fetch(download, _MAX_PACKAGE)
    if [_sha256(package)] != expected:
        package.close()
        raise RegistryError("package does not match the Open VSX checksum")
    package.seek(0)
    return package


def _package(registry: str, publisher: str, name: str, version: str, target: str, fetch: Fetch) -> IO[bytes]:
    if registry == OPEN_VSX:
        return _open_vsx_package(publisher, name, version, target, fetch)
    query = f"?targetPlatform={target}" if target else ""
    return fetch(f"{_GALLERIES[registry]}/{publisher}/vsextensions/{name}/{version}/vspackage{query}", _MAX_PACKAGE)


def _target_platform(ext_dir: Path) -> str:
    try:
        content, _ = read_capped(ext_dir / ".vsixmanifest")
    except OSError:
        return ""
    match = _TARGET_PLATFORM.search(content)
    return match.group(1) if match else ""


def _check(
    ext_id: str, version: str, manifest_path: Path, sources: tuple[str, ...], platform: Platform, fetch: Fetch,
) -> RegistryCheck:
    """Compare with the first source that serves the package; unverified if none does."""
    publisher, _, name = ext_id.partition(".")
    if not (_NAME.fullmatch(publisher) and _NAME.fullmatch(name) and _VERSION.fullmatch(version)):
        return RegistryCheck(ext_id, version, manifest_path, " or ".join(sources), platform,
                             error="id or version is not a registry name; not looked up")
    ext_dir = manifest_path.parent
    target = _target_platform(ext_dir)
    errors: list[str] = []
    for registry in sources:
        try:
            with _package(registry, publisher, name, version, target, fetch) as package:
                expected = _package_files(package)
            break
        except (RegistryError, ValueError, zipfile.BadZipFile, OSError) as exc:
            errors.append(f"{registry}: {exc}")
    else:
        return RegistryCheck(ext_id, version, manifest_path, " or ".join(sources), platform, error="; ".join(errors))
    actual = _installed_files(ext_dir)
    return RegistryCheck(
        ext_id, version, manifest_path, registry, platform,
        changed=tuple(sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])),
        added=tuple(sorted(actual.keys() - expected.keys())),
        missing=tuple(sorted(expected.keys() - actual.keys())),
    )


def verify_installed_extensions(home: Path, *, fetch: Fetch | None = None) -> list[RegistryCheck]:
    """Check each extension installed under *home* against its editor's registry."""
    fetch = fetch or _fetch
    return [
        _check(ext_id, version, manifest_path, sources, platform, fetch)
        for rel, sources, platform in _ROOTS
        for ext_id, version, manifest_path in installed_extensions(home / rel)
    ]


def _paths(paths: tuple[str, ...]) -> str:
    return redact(", ".join(paths[:5]) + (f", +{len(paths) - 5} more" if len(paths) > 5 else ""))[:300]


def findings_from_registry(checks: list[RegistryCheck]) -> list[Finding]:
    findings: list[Finding] = []
    for item in checks:
        name = f"'{redact(item.extension_id)}' {redact(item.version)}"
        if item.error:
            check, severity = "ext_registry_unverified", Severity.LOW
            title = "Installed extension could not be checked against its registry"
            detail = (f"Extension {name} was not verified against {item.registry}: {redact(item.error)[:200]}. "
                      "Extensions missing from the registry were sideloaded or come from another source.")
            evidence = item.registry
        elif item.changed or item.added:
            check, severity = "ext_registry_mismatch", Severity.HIGH
            title = "Installed extension differs from its registry package"
            detail = (f"Extension {name} does not match the {item.registry} package: "
                      f"{len(item.changed)} changed and {len(item.added)} added file(s). "
                      "Code changed after install runs with the editor's privileges.")
            evidence = _paths(item.changed + item.added)
        elif item.missing:
            check, severity = "ext_registry_missing_files", Severity.INFO
            title = "Installed extension is missing files from its registry package"
            detail = f"Extension {name} lacks {len(item.missing)} file(s) that the {item.registry} package ships."
            evidence = _paths(item.missing)
        else:
            continue
        findings.append(Finding(
            path=item.path, check=check, severity=severity, title=title, detail=detail, evidence=evidence,
            platform=item.platform, taxonomy_id="MCP-T08", atlas_id="D3", confidence="high",
        ))
    return findings
