"""Platform registry — defines file patterns for each agentic platform."""

from __future__ import annotations

from .models import Platform, PlatformSpec

PLATFORMS: dict[Platform, PlatformSpec] = {
    Platform.CURSOR: PlatformSpec(
        name=Platform.CURSOR,
        description="Cursor IDE agent configs (rules, skills, hooks, MCP, automations)",
        file_patterns=[
            ".cursor/rules/**/*.md",
            ".cursor/rules/**/*.mdc",
            ".cursor/skills/**/*.md",
            ".cursor/hooks.json",
            ".cursor/mcp.json",
            ".cursor/cli.json",
            ".cursor/automations/**",
            "**/SKILL.md",
            "**/skills-lock.json",
            "AGENTS.md",
            "AGENTS.override.md",
        ],
        dep_plant_paths=[
            "node_modules/**/AGENTS.md",
            "node_modules/**/.cursor/",
            "vendor/**/AGENTS.md",
            ".venv/**/AGENTS.md",
        ],
    ),
    Platform.VSCODE: PlatformSpec(
        name=Platform.VSCODE,
        description="VS Code-compatible workspace configs (settings, tasks, launch, extensions)",
        file_patterns=[
            ".vscode/settings.json",
            ".vscode/tasks.json",
            ".vscode/launch.json",
            ".vscode/extensions.json",
            "**/.vscode/settings.json",
            "**/.vscode/tasks.json",
            "**/.vscode/launch.json",
            "**/.vscode/extensions.json",
            "*.code-workspace",
            "**/*.code-workspace",
            ".devcontainer/devcontainer.json",
            ".devcontainer/**/*.json",
            "**/.devcontainer/devcontainer.json",
            "**/.devcontainer/**/*.json",
        ],
        dep_plant_paths=[
            "node_modules/**/.vscode/settings.json",
            "node_modules/**/.vscode/tasks.json",
            "node_modules/**/.vscode/launch.json",
            "vendor/**/.vscode/settings.json",
            "packages/**/.vscode/settings.json",
        ],
    ),
    Platform.JETBRAINS: PlatformSpec(
        name=Platform.JETBRAINS,
        description="JetBrains IDE project configs (run configurations, external tools)",
        file_patterns=[
            ".idea/*.xml",
            ".idea/**/*.xml",
            "**/.idea/*.xml",
            "**/.idea/**/*.xml",
            "*.iml",
            "**/*.iml",
        ],
        dep_plant_paths=[],
    ),
    Platform.CODEX: PlatformSpec(
        name=Platform.CODEX,
        description="OpenAI Codex / ChatGPT agent configs",
        file_patterns=[
            "AGENTS.md",
            ".codex/**",
            "codex.json",
            "codex.yaml",
        ],
        dep_plant_paths=[
            "node_modules/**/AGENTS.md",
        ],
    ),
    Platform.COPILOT: PlatformSpec(
        name=Platform.COPILOT,
        description="GitHub Copilot instructions, prompts, agents, and MCP config",
        file_patterns=[
            ".github/copilot-instructions.md",
            ".github/copilot/**",
            ".github/instructions/**",
            ".github/prompts/**",
            ".github/chatmodes/**",
            ".github/agents/**",
            ".github/mcp.json",
            ".vscode/mcp.json",
        ],
        dep_plant_paths=[],
    ),
    Platform.GEMINI: PlatformSpec(
        name=Platform.GEMINI,
        description="Gemini CLI context, settings, commands, and extensions",
        file_patterns=[
            "GEMINI.md",
            "**/GEMINI.md",
            ".gemini/**",
        ],
        dep_plant_paths=[
            "node_modules/**/GEMINI.md",
        ],
    ),
    Platform.OPENCODE: PlatformSpec(
        name=Platform.OPENCODE,
        description="opencode config, agents, and commands",
        file_patterns=[
            "opencode.json",
            "opencode.jsonc",
            ".opencode/**",
        ],
        dep_plant_paths=[],
    ),
    Platform.ZED: PlatformSpec(
        name=Platform.ZED,
        description="Zed project settings (context servers) and rules",
        file_patterns=[
            ".zed/settings.json",
            ".zed/tasks.json",
            ".rules",
        ],
        dep_plant_paths=[],
    ),
    Platform.CLAUDE: PlatformSpec(
        name=Platform.CLAUDE,
        description="Anthropic Claude Code / Desktop configs",
        file_patterns=[
            "CLAUDE.md",
            ".claude/**",
            "claude_desktop_config.json",
            ".mcp.json",
        ],
        dep_plant_paths=[
            "node_modules/**/CLAUDE.md",
        ],
    ),
    Platform.WINDSURF: PlatformSpec(
        name=Platform.WINDSURF,
        description="Windsurf IDE rules and MCP configs",
        file_patterns=[
            ".windsurfrules",
            ".windsurf/rules/**",
            ".windsurf/mcp.json",
        ],
        dep_plant_paths=[],
    ),
    Platform.CLINE: PlatformSpec(
        name=Platform.CLINE,
        description="Cline / Continue extension configs",
        file_patterns=[
            ".clinerules",
            ".cline/**",
            ".continue/**",
            ".continue/config.json",
        ],
        dep_plant_paths=[],
    ),
    Platform.ROO: PlatformSpec(
        name=Platform.ROO,
        description="Roo Code rules, modes, and MCP servers",
        file_patterns=[".roo/**", ".roomodes", ".roorules"],
        dep_plant_paths=[],
    ),
    Platform.KIRO: PlatformSpec(
        name=Platform.KIRO,
        description="Kiro steering, agents, and MCP servers",
        file_patterns=[".kiro/steering/**", ".kiro/agents/**", ".kiro/settings/mcp.json"],
        dep_plant_paths=[],
    ),
    Platform.AMAZONQ: PlatformSpec(
        name=Platform.AMAZONQ,
        description="Amazon Q Developer rules, agents, and MCP servers",
        file_patterns=[
            ".amazonq/rules/**",
            ".amazonq/cli-agents/*.json",
            ".amazonq/mcp.json",
            ".amazonq/default.json",
            "AmazonQ.md",
        ],
        dep_plant_paths=[],
    ),
    Platform.AIDER: PlatformSpec(
        name=Platform.AIDER,
        description="Aider config",
        file_patterns=[".aider.conf.yml"],
        dep_plant_paths=[],
    ),
    Platform.GOOSE: PlatformSpec(
        name=Platform.GOOSE,
        description="Goose hints",
        file_patterns=[".goosehints", "**/.goosehints"],
        dep_plant_paths=[],
    ),
    Platform.A2A: PlatformSpec(
        name=Platform.A2A,
        description="A2A agent cards",
        file_patterns=["**/.well-known/agent-card.json", "**/.well-known/agent.json"],
        dep_plant_paths=[],
    ),
    Platform.DEVIN: PlatformSpec(
        name=Platform.DEVIN,
        description="Devin / Cognition agent configs",
        file_patterns=[
            "devin.md",
            ".devin/**",
        ],
        dep_plant_paths=[],
    ),
    Platform.BEDROCK: PlatformSpec(
        name=Platform.BEDROCK,
        description="AWS Bedrock agent definitions",
        file_patterns=[
            "**/bedrock-agent*.json",
            "**/bedrock-agent*.yaml",
            "**/knowledge-base*.json",
        ],
        dep_plant_paths=[],
    ),
    Platform.LANGCHAIN: PlatformSpec(
        name=Platform.LANGCHAIN,
        description="LangChain / LangGraph agent YAML configs",
        file_patterns=[
            "**/agents.yaml",
            "**/agents.yml",
            "**/tools.yaml",
            "**/prompts/**/*.yaml",
            "**/langgraph.json",
        ],
        dep_plant_paths=[],
    ),
    Platform.CREWAI: PlatformSpec(
        name=Platform.CREWAI,
        description="CrewAI / AutoGPT crew and task configs",
        file_patterns=[
            "**/agents.yaml",
            "**/tasks.yaml",
            "**/crew.yaml",
            "autogpt/**/*.yaml",
        ],
        dep_plant_paths=[],
    ),
    Platform.GENERIC: PlatformSpec(
        name=Platform.GENERIC,
        description="Generic agent instruction files",
        file_patterns=[
            "**/AGENTS.md",
            "**/SYSTEM_PROMPT*.md",
            "**/system-prompt*.md",
            "**/.agent*",
        ],
        dep_plant_paths=[
            "node_modules/**/AGENTS.md",
            "vendor/**/AGENTS.md",
            ".venv/**/AGENTS.md",
            "packages/**/AGENTS.md",
        ],
    ),
}


def detect_platforms(target_path: str) -> list[Platform]:
    """Auto-detect which platforms have configs in the target path."""
    from pathlib import Path

    root = Path(target_path)
    detected: list[Platform] = []

    for platform, spec in PLATFORMS.items():
        if platform == Platform.GENERIC:
            continue
        for pattern in spec.file_patterns:
            if list(root.glob(pattern)):
                detected.append(platform)
                break

    if not detected:
        detected.append(Platform.GENERIC)

    return detected


def get_all_patterns(platforms: list[Platform]) -> list[str]:
    """Get combined file patterns for a set of platforms."""
    patterns: list[str] = []
    for p in platforms:
        spec = PLATFORMS[p]
        patterns.extend(spec.file_patterns)
        patterns.extend(spec.dep_plant_paths)
    return list(set(patterns))
