"""YAML-driven rules engine.

Detection patterns live in `rules/*.yaml` as data, not code. Each rule file has
a `category` and a list of `rules`, where each rule is:

    - id: <stable check name>
      pattern: <python regex, case-insensitive>
      severity: critical|high|medium|low
      title: <human-readable finding title>
      taxonomy_id: <OWASP MCP / MCP-T id>
      atlas_id: <Attack Path Atlas domain id>

The engine compiles all rules once and runs them line-by-line. Check modules
delegate to `run_category()` so the regex catalogue stays fully data-driven.
"""

from __future__ import annotations

import functools
import re
import time
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import NotRequired, TypedDict

import yaml

from .models import Finding, Severity


class Rule(TypedDict):
    id: str
    pattern: str
    severity: str
    title: str
    category: str
    _compiled: re.Pattern[str]
    taxonomy_id: NotRequired[str]
    atlas_id: NotRequired[str]
    confidence: NotRequired[str]


@functools.lru_cache(maxsize=1)
def _load_all_rules() -> dict[str, list[Rule]]:
    """Load and cache every rule file, keyed by category."""
    catalogue: dict[str, list[Rule]] = {}
    rules_pkg = resources.files("skillseraph.rules")
    for entry in rules_pkg.iterdir():
        if not entry.name.endswith((".yaml", ".yml")):
            continue
        data = yaml.safe_load(entry.read_text(encoding="utf-8")) or {}
        category = data.get("category", entry.name.rsplit(".", 1)[0])
        rules = data.get("rules", [])
        for rule in rules:
            rule["_compiled"] = re.compile(rule["pattern"], re.IGNORECASE)
            rule.setdefault("category", category)
        catalogue.setdefault(category, []).extend(rules)
    return catalogue


class RuleFileError(ValueError):
    """A rule file cannot be read or has no top-level ``rules`` list."""


@dataclass(frozen=True)
class RuleResult:
    rule_id: str
    problems: tuple[str, ...]
    examples: int


_RULE_ID = re.compile(r"[a-z0-9_]+")
_PACK_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_PACK_VERSION = re.compile(r"\d+\.\d+\.\d+")
_SEVERITIES = tuple(s.value for s in Severity)
_CONFIDENCES = ("low", "medium", "high")


def packaged_rule_ids() -> dict[str, Path]:
    """Rule id -> resolved path of the packaged rule file that defines it."""
    owners: dict[str, Path] = {}
    for entry in resources.files("skillseraph.rules").iterdir():
        if entry.name.endswith((".yaml", ".yml")):
            data = yaml.safe_load(entry.read_text(encoding="utf-8")) or {}
            owners.update((rule["id"], Path(str(entry)).resolve()) for rule in data.get("rules", []))
    return owners


def _samples(examples: dict[object, object], key: str, problems: list[str]) -> list[str]:
    value = examples.get(key, [])
    if isinstance(value, list) and all(isinstance(s, str) for s in value):
        return value
    problems.append(f"examples.{key} must be a list of strings")
    return []


def _hits(pattern: re.Pattern[str], sample: str) -> bool:
    """Same semantics as run_category: any single line matches."""
    return any(pattern.search(line) for line in sample.splitlines() or [""])


_MAX_RULE_FILE_BYTES = 1024 * 1024
_PROBE_SIZES = (1024, 4096, 16384)
_PROBE_SECONDS = 0.1


def _is_slow(compiled: re.Pattern[str], samples: list[str]) -> bool:
    """True if one long line built by repeating an example token stalls the pattern.

    ponytail: timed in-process and stops at the first slow size, which catches
    the polynomial blowups seen in practice; an exponential pattern hangs here
    instead of failing. Upgrade path: run the probe in a subprocess with a timeout.
    """
    tokens = {tok for s in samples for tok in s.split()} | {"a", ":"}
    for tok in sorted(tokens):
        for size in _PROBE_SIZES:
            line = (tok + " ") * (size // (len(tok) + 1))
            start = time.perf_counter()
            compiled.search(line)
            if time.perf_counter() - start > _PROBE_SECONDS:
                return True
    return False


def _verify_rule(rule: object, index: int, seen: set[str], owners: dict[str, Path], own: Path) -> RuleResult:
    if not isinstance(rule, dict):
        return RuleResult(f"rules[{index}]", ("rule must be a mapping",), 0)
    rule_id = rule.get("id")
    name = rule_id if isinstance(rule_id, str) else f"rules[{index}]"
    problems: list[str] = []
    if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
        problems.append("id must be lowercase letters, digits, and underscores")
    elif rule_id in seen:
        problems.append("duplicate id in this file")
    elif owners.get(rule_id, own) != own:
        problems.append(f"id already used by packaged rule {owners[rule_id].name}")
    seen.add(name)
    if not isinstance(rule.get("title"), str) or not rule["title"].strip():
        problems.append("title must be a non-empty string")
    if rule.get("severity") not in _SEVERITIES:
        problems.append(f"severity must be one of {', '.join(_SEVERITIES)}")
    if rule.get("confidence", "high") not in _CONFIDENCES:
        problems.append(f"confidence must be one of {', '.join(_CONFIDENCES)}")
    compiled: re.Pattern[str] | None = None
    pattern = rule.get("pattern")
    if not isinstance(pattern, str) or not pattern:
        problems.append("pattern must be a non-empty string")
    else:
        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error as exc:
            problems.append(f"pattern does not compile: {exc}")
    examples = rule.get("examples", {})
    if not isinstance(examples, dict):
        problems.append("examples must be a mapping with match / no_match lists")
        examples = {}
    matches = _samples(examples, "match", problems)
    misses = _samples(examples, "no_match", problems)
    if not matches:
        problems.append("needs at least one examples.match sample")
    if compiled is not None:
        problems += [f"match example {n} does not match" for n, s in enumerate(matches, 1) if not _hits(compiled, s)]
        problems += [f"no_match example {n} matches" for n, s in enumerate(misses, 1) if _hits(compiled, s)]
        if _is_slow(compiled, matches + misses):
            problems.append("pattern is slow on long input (possible ReDoS)")
    return RuleResult(name, tuple(problems), len(matches) + len(misses))


def _read_rule_data(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as handle:
            raw = handle.read(_MAX_RULE_FILE_BYTES + 1)
        if len(raw) > _MAX_RULE_FILE_BYTES:
            raise RuleFileError(f"rule file {path} is too large (over {_MAX_RULE_FILE_BYTES} bytes)")
        loaded: object = yaml.safe_load(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, yaml.YAMLError) as exc:
        raise RuleFileError(f"cannot read rule file {path}: {exc}") from exc
    if not isinstance(loaded, dict) or not isinstance(loaded.get("rules"), list):
        raise RuleFileError(f"{path} needs a top-level rules list")
    return {key: value for key, value in loaded.items() if isinstance(key, str)}


def _pack_meta_problems(data: dict[str, object]) -> list[str]:
    """Problems with name/version. A file with neither is not a pack."""
    name, version = data.get("name"), data.get("version")
    if name is None and version is None:
        return []
    problems: list[str] = []
    if not isinstance(name, str) or _PACK_NAME.fullmatch(name) is None:
        problems.append("name must be lowercase letters, digits, dots, underscores, or hyphens")
    if not isinstance(version, str) or _PACK_VERSION.fullmatch(version) is None:
        problems.append("version must be MAJOR.MINOR.PATCH")
    return problems


def verify_rule_file(path: Path, owners: dict[str, Path] | None = None) -> list[RuleResult]:
    """Check each rule's shape and run its examples through its own pattern.

    *owners* maps packaged rule ids to their files; an id defined by a
    different file is a collision, so a packaged file may test its own ids.
    A file that sets ``name`` or ``version`` must set both, in pack form.
    """
    data = _read_rule_data(path)
    rules = data["rules"]
    assert isinstance(rules, list)
    seen: set[str] = set()
    owners = packaged_rule_ids() if owners is None else owners
    results = [_verify_rule(rule, i, seen, owners, path.resolve()) for i, rule in enumerate(rules)]
    meta = _pack_meta_problems(data)
    if meta:
        results.insert(0, RuleResult("_pack", tuple(meta), 0))
    return results


def _compile_rules(data: dict[str, object], category: str) -> list[Rule]:
    rules_obj = data["rules"]
    assert isinstance(rules_obj, list)
    compiled: list[Rule] = []
    for rule in rules_obj:
        if not isinstance(rule, dict):
            continue
        pattern = str(rule["pattern"])
        item: Rule = {
            "id": str(rule["id"]),
            "pattern": pattern,
            "severity": str(rule["severity"]),
            "title": str(rule["title"]),
            "category": category,
            "_compiled": re.compile(pattern, re.IGNORECASE),
        }
        taxonomy, atlas, confidence = rule.get("taxonomy_id"), rule.get("atlas_id"), rule.get("confidence")
        if isinstance(taxonomy, str):
            item["taxonomy_id"] = taxonomy
        if isinstance(atlas, str):
            item["atlas_id"] = atlas
        if isinstance(confidence, str):
            item["confidence"] = confidence
        compiled.append(item)
    return compiled


def _pack_files(path: Path) -> list[Path]:
    if path.is_dir():
        files = sorted(item for item in path.iterdir() if item.is_file() and item.suffix in {".yaml", ".yml"})
        if not files:
            raise RuleFileError(f"{path} contains no rule files")
        return files
    return [path]


def load_packs(paths: list[Path]) -> list[Rule]:
    """Load versioned rule packs. Each file must pass ``verify_rule_file``.

    A directory contributes the YAML files in that directory only.
    """
    loaded: list[Rule] = []
    seen: dict[str, Path] = {}
    for path in paths:
        for pack_path in _pack_files(path):
            data = _read_rule_data(pack_path)
            name, version = data.get("name"), data.get("version")
            if not isinstance(name, str) or not isinstance(version, str):
                raise RuleFileError(f"{pack_path} needs a name and a MAJOR.MINOR.PATCH version")
            failed = [result for result in verify_rule_file(pack_path) if result.problems]
            if failed:
                text = "; ".join(f"{result.rule_id}: {', '.join(result.problems)}" for result in failed)
                raise RuleFileError(f"{pack_path}: {text}")
            category = data.get("category")
            pack_category = category if isinstance(category, str) and category else pack_path.stem
            for rule in _compile_rules(data, pack_category):
                previous = seen.get(rule["id"])
                if previous is not None:
                    raise RuleFileError(f"rule id {rule['id']} is in both {previous.name} and {pack_path.name}")
                seen[rule["id"]] = pack_path
                loaded.append(rule)
    return loaded


def available_categories() -> list[str]:
    return sorted(_load_all_rules().keys())


def run_rules(rules: list[Rule], path: Path, content: str) -> list[Finding]:
    """Run an explicit rule list against file content."""
    findings: list[Finding] = []
    for line_num, line in enumerate(content.splitlines(), 1):
        for rule in rules:
            if rule["_compiled"].search(line):
                findings.append(Finding(
                    path=path,
                    check=rule["id"],
                    severity=Severity(rule["severity"]),
                    title=rule["title"],
                    detail=f"Line {line_num}: {line.strip()[:120]}",
                    line=line_num,
                    evidence=line.strip()[:200],
                    taxonomy_id=rule.get("taxonomy_id", ""),
                    atlas_id=rule.get("atlas_id", ""),
                    confidence=rule.get("confidence", "high"),
                ))
    return findings


def run_category(category: str, path: Path, content: str) -> list[Finding]:
    """Run all rules in a category against file content."""
    return run_rules(_load_all_rules().get(category, []), path, content)
