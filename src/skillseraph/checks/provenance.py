"""Skill and rule provenance.

A skill or rule that names a remote origin and carries no digest, signature,
or commit can change under the next fetch. Local files with no remote origin
are not flagged. Publisher checks run only when the caller passes an allowlist.
"""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from ..models import Finding, Severity
from . import load_jsonc

_PIN_KEYS = frozenset({
    "integrity", "digest", "sha256", "sha", "signature", "sig",
    "rev", "commit", "computedhash", "hash",
})
_SOURCE_KEYS = frozenset({"source", "repository", "repo", "git"})
_LOCAL_TYPES = frozenset({"local", "path", "relative", "file"})
_REMOTE_PREFIXES = ("https://", "http://", "git://", "ssh://", "git@")
# A full commit embedded in a URL. Short hashes belong in a pin field.
_URL_PIN = re.compile(r"(?:@|#|/)([0-9a-f]{40}|[0-9a-f]{64})(?![0-9a-f])", re.IGNORECASE)
_HEX_PIN = re.compile(r"[0-9a-f]{7,64}", re.IGNORECASE)
_DIGEST_PIN = re.compile(r"(?:sha256-|sha384-|sha512-)[A-Za-z0-9+/=_-]{20,}")
_LONG_PIN = re.compile(r"[A-Za-z0-9+/=_-]{40,}")
_OWNER = re.compile(r"[A-Za-z0-9][\w-]*")

_DETAIL = (
    "The file names a remote skill or rule and records no digest, signature, "
    "or commit. The next fetch can change what the agent reads. A pin belongs "
    "in integrity, digest, sha256, signature, rev, commit, or computedHash, "
    "or as a full commit in the source URL."
)


def _is_skill_or_rule(path: Path) -> bool:
    name = path.name
    if name in {"SKILL.md", "skills-lock.json", "AGENTS.md", "CLAUDE.md", "GEMINI.md"}:
        return True
    if path.suffix == ".mdc":
        return True
    return name.endswith(".md") and path.parent.name in {"rules", "skills"}


def _is_skill_package(path: Path) -> bool:
    return path.name in {"SKILL.md", "skills-lock.json"}


def _pin_value(value: object) -> bool:
    if isinstance(value, bool) or value is None:
        return False
    text = str(value).strip() if isinstance(value, (int, str)) else ""
    if not text:
        return False
    return (
        _HEX_PIN.fullmatch(text) is not None
        or _DIGEST_PIN.fullmatch(text) is not None
        or _LONG_PIN.fullmatch(text) is not None
    )


def _as_record(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None
    return {key: item for key, item in value.items() if isinstance(key, str)}


def _has_pin(record: dict[str, object]) -> bool:
    return any(key.lower() in _PIN_KEYS and _pin_value(value) for key, value in record.items())


def _remote(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.strip()
    if text.startswith(_REMOTE_PREFIXES):
        return text
    # ponytail: "owner/repo" has no dot in the repo segment. A repo whose name
    # contains a dot is treated as a file path. Upgrade: require sourceType.
    owner, sep, repo = text.partition("/")
    if sep and "/" not in repo and "." not in repo and _OWNER.fullmatch(owner):
        return text
    return None


def _unpinned_sources(record: dict[str, object], *, inherited_pin: bool = False) -> list[str]:
    kind = record.get("sourceType", record.get("source_type"))
    if isinstance(kind, str) and kind.lower() in _LOCAL_TYPES:
        return []
    pinned = inherited_pin or _has_pin(record)
    sources: list[str] = []
    for key, value in record.items():
        if key.lower() not in _SOURCE_KEYS:
            continue
        remote = _remote(value)
        if remote and not pinned and _URL_PIN.search(remote) is None:
            sources.append(remote)
    nested = _as_record(record.get("metadata"))
    if nested is not None:
        sources.extend(_unpinned_sources(nested, inherited_pin=pinned))
    return sources


def _line_of(content: str, needle: str) -> int | None:
    for number, line in enumerate(content.splitlines(), 1):
        if needle in line:
            return number
    return None


def _frontmatter(content: str) -> dict[str, object] | None:
    if not content.startswith("---"):
        return None
    end = content.find("\n---", 3)
    if end == -1:
        return None
    try:
        loaded: object = yaml.safe_load(content[3:end])
    except yaml.YAMLError:
        return None
    return loaded if isinstance(loaded, dict) else None


def _records(path: Path, content: str) -> list[tuple[str | None, dict[str, object]]]:
    if path.name == "skills-lock.json":
        data = load_jsonc(content)
        if not isinstance(data, dict):
            return []
        skills = data.get("skills")
        if not isinstance(skills, dict):
            return []
        records: list[tuple[str | None, dict[str, object]]] = []
        for name, entry in skills.items():
            record = _as_record(entry)
            if isinstance(name, str) and record is not None:
                records.append((name, record))
        return records
    meta = _frontmatter(content)
    return [(None, meta)] if meta else []


def _unpinned_finding(path: Path, content: str, name: str | None, source: str) -> Finding:
    evidence = f"{name}: {source}" if name else source
    return Finding(
        path=path,
        check="skill_source_unpinned",
        severity=Severity.MEDIUM,
        title="Skill or rule names a remote source with no integrity pin",
        detail=_DETAIL,
        line=_line_of(content, source),
        evidence=evidence[:150],
        taxonomy_id="MCP-T04",
        atlas_id="D3",
    )


def check_provenance(path: Path, content: str) -> list[Finding]:
    """Flag remote skill or rule origins that record no integrity pin."""
    if not _is_skill_or_rule(path):
        return []
    findings: list[Finding] = []
    for name, record in _records(path, content):
        sources = _unpinned_sources(record)
        if sources:
            findings.append(_unpinned_finding(path, content, name, sources[0]))
    return findings


def _owner(source: str) -> str | None:
    text = source.strip().removesuffix(".git")
    if text.startswith("git@"):
        owner, sep, _repo = text.split(":", 1)[-1].partition("/")
        return owner if sep and owner else None
    if "://" in text:
        segments = [seg for seg in text.split("://", 1)[1].split("/") if seg]
        return segments[1] if len(segments) >= 3 else None
    owner, sep, repo = text.partition("/")
    if sep and owner and repo and "/" not in repo and "." not in repo:
        return owner
    return None


def _publisher(record: dict[str, object]) -> str | None:
    for key in ("publisher", "author"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    meta = _as_record(record.get("metadata"))
    if meta is not None:
        for key in ("publisher", "author"):
            value = meta.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
    source = record.get("source")
    if isinstance(source, str):
        return _owner(source)
    return None


def check_unknown_skill_publisher(
    path: Path, content: str, allowed_publishers: set[str]
) -> list[Finding]:
    """Flag skill packages whose publisher is not on the trusted allowlist.

    Opt-in: an empty allowlist produces no findings. Rules that are not skill
    packages are not compared, because they rarely name a publisher.
    """
    if not allowed_publishers or not _is_skill_package(path):
        return []
    allowed = {name.lower() for name in allowed_publishers}
    findings: list[Finding] = []
    records = _records(path, content)
    if path.name == "SKILL.md" and not records:
        records = [(None, {})]
    for name, record in records:
        publisher = _publisher(record) or "<missing>"
        if publisher.lower() in allowed:
            continue
        label = name or path.name
        findings.append(Finding(
            path=path,
            check="skill_unknown_publisher",
            severity=Severity.INFO,
            title="Skill from a non-allowlisted publisher",
            detail=(
                f"Skill '{label}' is from '{publisher}', which is not in the trusted "
                "publisher allowlist. Review whether this skill was intentionally "
                "installed."
            ),
            line=_line_of(content, publisher) if publisher != "<missing>" else None,
            evidence=f"publisher: {publisher}"[:150],
            taxonomy_id="MCP-T04",
            atlas_id="D3",
            confidence="low",
        ))
    return findings
