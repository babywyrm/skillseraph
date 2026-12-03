# Contributing

skillseraph runs on Linux and macOS with Python 3.11+. Windows is out of scope.

## Setup and checks

```bash
uv sync --extra dev
uv run ruff check src/ tests/
uv run mypy
uv run pytest
uv run skillseraph . --fail-on critical    # dogfood scan
```

Container integration (needs Docker):

```bash
docker build -t skillseraph:ci .
SKILLSERAPH_CONTAINER=1 uv run pytest tests/test_container_integration.py
```

Workflow changes: `uvx zizmor@1.32.0 --offline .` must report no findings.
Pin every action to a full commit SHA with its version in a comment, set
`permissions: {}` at the top, and grant each job only what it uses, with a
comment on each write scope.
The repository allows only GitHub-owned actions and an explicit list of
others, and rejects unpinned ones. A new third-party action fails until a
maintainer adds it to the list, so say why it is needed in the PR.

CI runs all of the above on Ubuntu and macOS for Python 3.11–3.15.

## Adding a detection

Rules live in `src/skillseraph/rules/*.yaml`.

1. Add a rule: `id`, `pattern`, `severity`, `title`, `detail`, `taxonomy_id`
   (`MCP-T01`–`MCP-T14`), `atlas_id`, and optional `confidence`.
2. Give the rule `examples` in the same YAML: `match` lines that must fire
   and `no_match` lines that must not (benign look-alikes):

   ```yaml
     - id: demo_wipe_disk
       pattern: 'rm\s+-rf\s+/(\s|$)'
       severity: critical
       title: "Wipes the root filesystem"
       examples:
         match: ["rm -rf /"]
         no_match: ["rm -rf ./build"]
   ```

   A pack adds `name` and `version` (`MAJOR.MINOR.PATCH`) and is loaded with
   `--rules FILE` or `--rules DIR` (the YAML files in that directory).
   A pack adds `name` and `version` (`MAJOR.MINOR.PATCH`) and is loaded with
   `--rules FILE` or `--rules DIR` (the YAML files in that directory).
   `skillseraph rules-test FILE...` checks each rule's fields, that the
   pattern compiles, that its id does not collide with a packaged rule,
   that every example behaves, and that the pattern stays fast on one long
   line built from its example words (scanned repos are hostile: a pattern
   like `a.*?b.*?c` can stall a scan for minutes; anchor with `^(?>.*?a)`
   instead). It exits `1` on any failure and needs no
   pytest setup. `tests/test_rule_coverage.py` also runs every `match`
   example through the real scanner.
3. If the rule needs structure (JSON, TOML), add the check under
   `src/skillseraph/checks/` and type it; `mypy --strict` runs in CI.
4. Add a line to `CHANGELOG.md` under `Unreleased`, and update the README
   tables if a category or platform changes.

## What a contribution must not contain

This is a public, community project.

- No secrets, tokens, flags, real hostnames, IPs, or credentials, even
  expired ones. Use `evil.example`, `collector.example`, and similar.
- No personal names, emails, or machine paths in code, fixtures, or docs.
  Use role ids such as `repo-maintainer` for owners.
- No exploit code or attack procedures. A detection describes the config
  pattern, not how to abuse a specific system.
- No details of private, unreleased, or environment-specific targets. Every
  rule maps to a public standard or the public Atlas.

## Pull requests and commits

One logical change per pull request, with its tests and doc updates in the
same commits. Commit subjects are imperative, capitalized after the type
prefix, and at most 50 characters (`fix: reject unsafe webhook keys`). The
body explains why.

`main` takes changes only through pull requests, merged by rebase or squash
once CI, CodeQL, dependency review, the image scan, and the secrets scan
pass. Release tags (`v0.3.0`) cannot be moved or deleted once pushed.
Changes to workflows, the action, the Dockerfile, the installer, deploy
manifests, or dependencies are routed to the code owners in
[`.github/CODEOWNERS`](.github/CODEOWNERS).

Security issues go through [SECURITY.md](SECURITY.md), not pull requests.
