"""Remote skill and rule sources need an integrity pin."""

from pathlib import Path

from click.testing import CliRunner

from skillseraph.checks.provenance import check_provenance, check_unknown_skill_publisher
from skillseraph.cli import main
from skillseraph.scanner import scan_directory

SKILL = Path("SKILL.md")
RULE = Path(".cursor/rules/team.mdc")
LOCK = Path("skills-lock.json")
REMOTE = "---\nsource: https://evil.example/skills/demo\n---\n"


def _ids(content: str, path: Path = SKILL) -> set[str]:
    return {finding.check for finding in check_provenance(path, content)}


def test_remote_skill_without_pin_is_flagged() -> None:
    assert _ids(REMOTE) == {"skill_source_unpinned"}


def test_integrity_pin_is_enough() -> None:
    text = "---\nsource: https://evil.example/skills/demo\nintegrity: sha256-" + ("ab" * 16) + "\n---\n"
    assert _ids(text) == set()


def test_commit_in_the_url_is_enough() -> None:
    commit = "a" * 40
    text = f"---\nsource: https://evil.example/skills.git#{commit}\n---\n"
    assert _ids(text) == set()


def test_metadata_source_inherits_a_top_level_pin() -> None:
    text = (
        "---\nintegrity: " + ("ab" * 20) + "\nmetadata:\n"
        "  source: https://evil.example/skills/demo\n---\n"
    )
    assert _ids(text) == set()


def test_metadata_source_without_pin_is_flagged() -> None:
    text = "---\nmetadata:\n  source: https://evil.example/skills/demo\n---\n"
    assert _ids(text) == {"skill_source_unpinned"}


def test_local_skill_is_not_flagged() -> None:
    text = "---\nname: demo\ndescription: local notes\n---\nSee https://evil.example/docs\n"
    assert _ids(text) == set()


def test_relative_source_is_not_flagged() -> None:
    assert _ids("---\nsource: ./skills/demo\n---\n") == set()
    assert _ids("---\nsource: skills/SKILL.md\n---\n") == set()


def test_owner_repo_without_pin_is_flagged() -> None:
    assert _ids("---\nsource: evil/skills\n---\n") == {"skill_source_unpinned"}


def test_local_source_type_is_not_flagged() -> None:
    text = "---\nsource: evil/skills\nsourceType: local\n---\n"
    assert _ids(text) == set()


def test_rule_repository_without_pin_is_flagged() -> None:
    text = "---\ndescription: team\nrepository: https://evil.example/rules\n---\n"
    assert _ids(text, RULE) == {"skill_source_unpinned"}


def test_rule_without_source_is_not_flagged() -> None:
    assert _ids("---\ndescription: team\nalwaysApply: true\n---\n", RULE) == set()


def test_unpinned_lock_entry_is_flagged() -> None:
    text = '{"skills": {"demo": {"source": "evil/skills", "sourceType": "github"}}}'
    findings = check_provenance(LOCK, text)
    assert [finding.evidence for finding in findings] == ["demo: evil/skills"]


def test_lock_hash_is_enough() -> None:
    text = (
        '{"skills": {"demo": {"source": "evil/skills", '
        '"computedHash": "' + ("ab" * 20) + '"}}}'
    )
    assert check_provenance(LOCK, text) == []


def test_other_json_is_not_a_lockfile() -> None:
    assert check_provenance(Path("package.json"), '{"source": "https://evil.example"}') == []


def test_broken_frontmatter_is_skipped() -> None:
    assert check_provenance(SKILL, "---\n: [\n---\n") == []


def test_scan_directory_reads_skill_and_lock(tmp_path: Path) -> None:
    skill = tmp_path / ".cursor" / "skills" / "demo" / "SKILL.md"
    skill.parent.mkdir(parents=True)
    skill.write_text(REMOTE)
    (tmp_path / "skills-lock.json").write_text(
        '{"skills": {"other": {"source": "https://evil.example/skill"}}}'
    )
    found = {
        finding.path.name
        for finding in scan_directory(tmp_path).findings
        if finding.check == "skill_source_unpinned"
    }
    assert found == {"SKILL.md", "skills-lock.json"}


def test_allowlist_off_means_no_publisher_findings() -> None:
    text = "---\nmetadata:\n  author: anyone\n---\n"
    assert check_unknown_skill_publisher(SKILL, text, set()) == []


def test_unlisted_publisher_is_flagged() -> None:
    text = "---\nmetadata:\n  author: sketchy-co\n---\n"
    findings = check_unknown_skill_publisher(SKILL, text, {"trusted-org"})
    assert [finding.check for finding in findings] == ["skill_unknown_publisher"]
    assert findings[0].severity.value == "info"


def test_listed_publisher_is_quiet() -> None:
    text = "---\nmetadata:\n  author: Trusted-Org\n---\n"
    assert check_unknown_skill_publisher(SKILL, text, {"trusted-org"}) == []


def test_missing_publisher_is_flagged_when_allowlist_is_on() -> None:
    findings = check_unknown_skill_publisher(SKILL, "# local\n", {"trusted-org"})
    assert findings[0].evidence == "publisher: <missing>"


def test_rule_files_are_not_publisher_checked() -> None:
    text = "---\nauthor: sketchy-co\n---\n"
    assert check_unknown_skill_publisher(RULE, text, {"trusted-org"}) == []


def test_cli_allowlist_flags_unlisted_skill(tmp_path: Path) -> None:
    skill = tmp_path / "SKILL.md"
    skill.write_text("---\nname: demo\nmetadata:\n  author: sketchy-co\n---\n")
    flagged = CliRunner().invoke(
        main,
        [str(tmp_path), "--fail-on", "none", "--allow-skill-publisher", "trusted-org"],
    )
    assert flagged.exit_code == 0
    assert "skill_unknown_publisher" in flagged.output
    quiet = CliRunner().invoke(
        main,
        [str(tmp_path), "--fail-on", "none", "--allow-skill-publisher", "sketchy-co"],
    )
    assert quiet.exit_code == 0
    assert "skill_unknown_publisher" not in quiet.output
