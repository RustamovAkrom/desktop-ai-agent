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

Edit .env and set GOOGLE_API_KEY. Keep GOOGLE_GENAI_API_VERSION=v1beta for Gemini function calling. Do not commit the real .env file.

## Commands

```bash
uv run secagent --help
uv run secagent doctor
uv run secagent config
uv run secagent plugins list
uv run secagent scope --help
uv run secagent chat
uv run pytest
uv run ruff check .
```

- doctor inspects the Linux/Kali runtime and detects installed security tools without executing them.
- config displays non-secret settings and whether the Gemini and optional NVD keys are configured.
- chat starts an interactive Gemini conversation with an in-memory session.
- plugins list discovers optional local plugins.
- scope set/show/clear manages the local explicit target allowlist.

## Target scope

Set an exact authorized scope before any future active assessment. The CLI requires an interactive authorization confirmation:

```bash
uv run secagent scope set --target example.com --target 192.0.2.10 --duration-hours 8
uv run secagent scope show
uv run secagent scope clear
```

Targets are exact hostnames, individual IP addresses, or explicitly entered IP CIDR ranges. Wildcards and implicit subdomains are not supported. Scope expires after 24 hours by default; the allowed duration is 1-168 hours. The scope is stored in the user's SecAgent data directory, written atomically, and restricted to the current user on POSIX systems.

The Gemini agent can read the active scope and validate a requested target, but it cannot configure or change scope. These functions do not perform network activity. A missing, invalid, or expired scope must fail closed. The execution engine independently reloads and validates scope immediately before every tool launch.

## Agent tools

The Gemini agent currently has three read-only function tools:
- get_security_tool_inventory checks whether Nmap, Nuclei, WhatWeb and httpx are discoverable on the local PATH.
- get_active_scope reads the configured allowlist and expiry.
- validate_target_in_active_scope checks a requested host or IP against that allowlist.

No scanner, exploit framework or arbitrary shell command is exposed to Gemini. The local execution engine is used by the Nmap, HTTPX and WhatWeb CLI adapters described below; it accepts only registered executable paths and adapter-built argv arrays, never invokes a shell, enforces exact active scope, requires approval for active tools, applies hard timeouts and bounded stdout/stderr capture, and writes execution audit events.

## Approved scanning

Scanner execution is available through the local CLI, not through Gemini function calling. Every scan requires an active exact target scope and an interactive confirmation immediately before execution. A missing, expired, invalid, or out-of-scope target is rejected.

```bash
uv run secagent scan --help
uv run secagent scan nmap --target example.com --profile top-100
uv run secagent scan nmap --target example.com --profile top-1000
uv run secagent scan httpx --target example.com
uv run secagent scan whatweb --target example.com
uv run secagent scan web --target example.com
uv run secagent scan web --target example.com --output reports/example.json
uv run secagent scan web --target example.com --output reports/example.md --format markdown
uv run secagent scan web --target example.com --output reports/example.json --cpe 'cpe:2.3:a:nginx:nginx:1.26.0:*:*:*:*:*:*:*'
uv run secagent intel --help
uv run secagent intel cve --cpe 'cpe:2.3:a:nginx:nginx:1.26.0:*:*:*:*:*:*:*'
```

- Nmap uses TCP connect scanning (`-sT`), light service detection, fixed top-100/top-1000 port profiles, a bounded rate and a hard timeout. It emits XML which SecAgent parses into hosts, ports and service metadata.
- HTTPX collects HTTP status, page title and technology metadata for one target. Request concurrency and rate are limited; redirect following is disabled.
- WhatWeb performs low-aggression technology fingerprinting for one target, with one worker and redirects disabled. JSON output is parsed into structured plugin metadata.
- `scan web` runs HTTPX and WhatWeb concurrently against the same authorized target after one explicit operator confirmation.
- After parsing scanner output, SecAgent generates evidence-backed observations: open services, HTTP response metadata and technology fingerprints. The web command correlates HTTPX and WhatWeb technology evidence.
- `scan web` and `scan nmap` can export a unified assessment report with `--output PATH`; JSON is the default and `--format markdown` creates a readable report. Existing files are never overwritten, and report files are created with owner-only permissions where supported.
- Add `--cpe 'CPE 2.3 name'` with `--output` to include a separate NVD candidate section. The CPE is operator-supplied; the report never promotes CVE candidates to confirmed findings.
- Every observation includes a stable ID, asset, evidence source and locator, confidence, informational severity rationale, impact context and remediation guidance. Scanner output is treated as untrusted data and bounded before analysis.
- An open port, HTTP status, product banner or technology fingerprint is not a vulnerability verdict. No vulnerability is marked confirmed by scan analysis.
- Analysis is performed by the local CLI only. The current Gemini agent does not receive scan reports or run this analysis through function calling.
- These commands do not run exploit modules, brute force credentials, perform denial of service, or execute arbitrary shell commands.
- Install Nmap and WhatWeb in Kali using the Kali package manager. Install ProjectDiscovery HTTPX from its official project documentation; avoid confusing it with the Python `httpx` library.

## Vulnerability intelligence

SecAgent can query the NIST National Vulnerability Database (NVD) for CVE candidates associated with an operator-supplied concrete CPE 2.3 name:

```bash
uv run secagent intel cve --cpe 'cpe:2.3:a:nginx:nginx:1.26.0:*:*:*:*:*:*:*' --limit 20
```

- The CPE must explicitly identify the part, vendor, product and version. SecAgent does not guess CPEs from scanner banners.
- The query uses NVD's CVE API with the `cpeName`, `isVulnerable` and `noRejected` filters. Results include CVE status, English description, NVD-provided CVSS metrics and up to five HTTPS references.
- Set the optional `NVD_API_KEY` in `.env` to use your NVD API key. Without it, the public API rate limit applies. The client performs one bounded request, uses a 15-second timeout and caps response size at 2 MiB.
- Returned CVEs are intelligence candidates, not proof that a scanned host is affected. Review the full NVD applicability statement, product identity, vendor advisory and deployment context before assigning a vulnerability finding or severity.
- This lookup is a local CLI operation. Gemini cannot invoke it, and it does not perform scans or change the target scope.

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
├── core/          # Plugins, tool contracts, policy and execution engine
├── plugins/       # Optional integrations
├── providers/     # AI provider adapters
├── prompt.txt     # Packaged system instructions
└── cli.py         # CLI entry point
```

## AI provider security

The project uses the Microsoft Agent Framework core and its separate Gemini provider package. It intentionally does not install the agent-framework meta-package. SecAgent pins Gemini requests to the v1beta API because the google-genai 3.x stable v1 endpoint currently rejects the function-calling requests required by the agent.

Pinned versions:
- agent-framework-core==1.26.0
- agent-framework-gemini==1.0.0b261112

Do not replace these with unpinned latest versions. Microsoft reported malicious PyPI releases agent-framework 1.26.1 and 1.26.2; those versions are not used here.

## Security boundaries

- Test only systems for which you have explicit authorization.
- Scope validation is exact-host by default; wildcards are not supported.
- Tool detection checks executable availability only; it does not run tools.
- Tool execution is available only to trusted registered adapters; model-generated command strings are never executed.
- All target-based tool executions require an active exact scope. Active tools additionally require explicit approval.
- Child processes use argv arrays (never a shell), a restricted environment, hard timeouts and bounded output capture.
- Do not place API keys, passwords, tokens or target secrets in prompts or logs.
