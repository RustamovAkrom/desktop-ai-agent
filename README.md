# SecAgent

A CLI-first, local-first AI assistant for authorized security assessment on Kali Linux and Kali Linux on WSL2.

## Requirements

- Kali Linux (native or WSL2)
- Python 3.12+
- uv
- Google AI Studio API key for Gemini chat

## Setup

```bash
git clone https://github.com/RustamovAkrom/desktop-ai-agent.git
cd desktop-ai-agent
git switch dev
uv sync --all-groups
cp .env.example .env
```

Edit .env and set GOOGLE_API_KEY. Do not commit the real .env file.

## Commands

```bash
uv run secagent --help
uv run secagent doctor
uv run secagent config
uv run secagent plugins list
uv run secagent chat
uv run pytest
uv run ruff check .
```

- doctor inspects the Linux/Kali runtime and detects installed security tools without executing them.
- config displays non-secret settings and whether the Gemini key is configured.
- chat starts an interactive Gemini conversation with an in-memory session.
- plugins list discovers optional local plugins.

## Agent tools

The Gemini agent currently has one read-only function tool: get_security_tool_inventory. It checks whether the fixed supported tool names (Nmap, Nuclei, WhatWeb and httpx) are discoverable on the local PATH. It does not execute those programs or perform network activity.

No scanner, exploit framework or arbitrary shell command is exposed to the model. Active assessment tools will be added only behind deterministic scope validation, argument validation, execution limits and audit logging.

## Runtime

Run Kali-specific system operations from inside Kali Linux. Running doctor in Windows PowerShell reports an unsupported operating system; it does not mean package installation failed.

For WSL2, open your Kali distribution first:

```powershell
wsl -l -v
wsl -d kali-linux
```

Use the exact distribution name shown by wsl -l -v. Keep the repository in the Linux filesystem for Kali tool integrations.

## Architecture

```text
src/secagent/
├── actions/       # Required application operations
├── core/          # Plugin contract, registry and loader
├── plugins/       # Optional integrations
├── providers/     # AI provider adapters
├── prompt.txt     # Packaged system instructions
└── cli.py         # CLI entry point
```

## AI provider security

The project uses the Microsoft Agent Framework core and its separate Gemini provider package. It intentionally does not install the agent-framework meta-package.

Pinned versions:
- agent-framework-core==1.26.0
- agent-framework-gemini==1.0.0b261112

Do not replace these with unpinned latest versions. Microsoft reported malicious PyPI releases agent-framework 1.26.1 and 1.26.2; those versions are not used here.

## Security boundaries

- Test only systems for which you have explicit authorization.
- Scope validation is exact-host by default; wildcards are not supported.
- Tool detection checks executable availability only; it does not run tools.
- Future active tool integrations must use argument arrays (never shell=True), explicit timeouts, scope checks and audit records.
- Do not place API keys, passwords, tokens or target secrets in prompts or logs.
