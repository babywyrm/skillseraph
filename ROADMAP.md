# Roadmap

Where skillseraph is going. Items are grouped by horizon, not hard dates.
Coverage targets track the agentic-sec
[Attack Path Atlas](https://github.com/babywyrm/agentic-sec/blob/main/docs/attack-path-atlas.md)
Domain J (config & automation).

## Maturity at a glance

| Area | State |
|------|-------|
| Multi-platform detection (22 platforms incl. VS Code, JetBrains, Zed, Gemini CLI, opencode, Roo Code, Kiro, Amazon Q, Aider, Goose, A2A agent cards) | **Strong** |
| Data-driven YAML rules (20 packs) | **Strong** — all regex categories YAML-driven |
| Supply-chain / runtime-escape / approver-manipulation / monitoring coverage | **Strong** — config-plane detections mapped to Atlas D3/J4/J2/J3 |
| Structural (non-regex) parsers | **Strong** — extension manifests, extensions.json, mcp.json env/allowlist fields, and devcontainer/hooks lifecycle commands |
| Confidence scores + `--min-confidence` | **Strong** — every rule pack carries calibrated confidence; filterable + SARIF rank |
| Baseline / allowlist / ignores | **Strong** — baselines with expiry, inline ignores, `.skillseraphignore`, governed exceptions on any failing gate |
| Local developer self-check (`audit-local`) | **Strong** — VS Code, Cursor, Windsurf, Codex, Claude, Continue, Copilot CLI, Gemini CLI, Zed, and opencode user configs on Linux and macOS, installed extension manifests, opt-in publisher allowlist |
| Demo / smoke-test flows | **Done** — `demo-fixture` + `smoke-test` |
| Output (console / JSON / SARIF) | **Strong** — JSON includes confidence |
| CI integration (Action + workflow + PR diff mode) | **Strong** |
| Distribution (PyPI, container image, installer) | **Thin** — `install.sh` and git installs work; GHCR `latest` is publicly pullable and the Kubernetes examples use it; PyPI still needs a trusted publisher, so `v0` is the June `v0.2.0` commit |
| Kubernetes gating | **Strong** — init-container + admission webhook (opt-in) |
| Policy generation (nullfield) | **Done** |
| Atlas Domain J coverage | **Strong** — J1–J8 done |
| Cross-domain (static) coverage | **Medium** — C1 sleeper, I3 tool-schema and A2A card text, D1/D3/D4 supply chain |

---

> **Supported platforms:** Linux and macOS are the primary (and only planned)
> targets. Windows `%APPDATA%` support is intentionally out of scope.

## Near-term

- **Cut the release.** Register the PyPI trusted publisher (owner
  `babywyrm`, repo `skillseraph`, workflow `publish.yml`, environment
  `pypi`), then tag the release that moves `v0`.

## Horizon

- **Marketplace extension digests** — check installed extensions against
  Open VSX / Marketplace packages instead of a local snapshot
  (`--save-extension-digests`). Needs per-file comparison and handling for
  extensions whose id differs in meaning between registries.
- **Deeper MCP live checks** — compare live tool metadata (mcpnuke's
  tool-surface digest) against the configured server across runs, beyond
  importing mcpnuke findings.
### Shipped (previously roadmap items)

- ~~Inline ignores + `.skillseraphignore`~~
- ~~Confidence scores + `--min-confidence`~~
- ~~Watch mode~~ (`--watch`)
- ~~Atlas J3/J5~~, ~~nullfield policy generation~~, ~~diff mode~~
- ~~VS Code-compatible IDE scanning + `audit-local` + extension manifest auditing~~
- ~~Structural parsers for MCP configs + devcontainer/hooks lifecycle commands~~
- ~~Extension publisher allowlist (`--allow-extension-publisher`)~~
- ~~JetBrains `.idea` run configuration / external tool coverage~~
- ~~SARIF confidence mapping (`rank` + confidence properties)~~
- ~~Rule confidence tuning pass across all packs~~
- ~~Baseline expiry (`--baseline-max-age`)~~
- ~~Governed exceptions (reason, role, expiry) on failing gates, with JSON evidence~~
- ~~Agent permission modes (Claude, Codex, Gemini CLI, Cursor CLI)~~
- ~~Hooks in client settings (Claude, Gemini CLI, Codex), including HTTP hooks~~
- ~~MCP server version pinning~~
- ~~Roo Code, Kiro, Amazon Q Developer, Aider, and Goose~~
- ~~Redacted reports and literal-secret detection in MCP configs~~
- ~~Inventory output (`--inventory`)~~
- ~~pre-commit hook (`.pre-commit-hooks.yaml`)~~
- ~~A2A agent cards~~
- ~~Change-only `audit-local` (`--since`)~~
- ~~Rule test command (`rules-test`)~~
- ~~Hidden Unicode (tag characters, bidi controls, zero-width, Cyrillic homoglyphs)~~
- ~~Provenance pins for remote skills and rules, plus `--allow-skill-publisher`~~
- ~~Versioned rule packs (`--rules`)~~
- ~~Org-wide scanning (`audit-org`, `--org` + `gh`)~~
- ~~MCP config live cross-check (`--mcp-probe`, `--mcp-probe-cmd`)~~
- ~~Extension integrity manifest (`--extension-integrity`)~~

---

## Contributing detections

See [CONTRIBUTING.md](CONTRIBUTING.md).
