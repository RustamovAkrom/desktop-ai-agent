"""Command-line interface for SecAgent."""

import asyncio
import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.prompt import Prompt
from rich.table import Table

from secagent import __version__
from secagent.actions.audit import AuditLogger
from secagent.actions.assessment_report import build_assessment_report, write_report
from secagent.actions.scan_parsers import ScanOutputError
from secagent.actions.scan_service import create_tool_executor, run_scan, run_web_recon
from secagent.actions.scope_manager import ScopeConfigurationError, ScopeManager
from secagent.actions.security_analysis import analyze_scan_results
from secagent.actions.system import inspect_system
from secagent.actions.vulnerability_intel import (
    VulnerabilityIntelError,
    lookup_cves_by_cpe,
    validate_cpe_name,
)
from secagent.config import settings
from secagent.core.plugin_loader import PluginLoader
from secagent.core.plugin_registry import PluginRegistry
from secagent.core.tool_executor import ExecutionStatus, ToolValidationError
from secagent.providers.gemini import GeminiConfigurationError, create_gemini_agent

app = typer.Typer(
    name="secagent",
    help="Authorized security assessment agent for Kali Linux.",
    no_args_is_help=True,
)
plugins_app = typer.Typer(help="Inspect optional plugin integrations.", no_args_is_help=True)
scope_app = typer.Typer(
    help="Manage explicitly authorized assessment targets.",
    no_args_is_help=True,
)
scan_app = typer.Typer(
    help="Run approved, scope-bound security scans.",
    no_args_is_help=True,
)
intel_app = typer.Typer(
    help="Look up vulnerability intelligence from trusted public sources.",
    no_args_is_help=True,
)
console = Console()


def _plugin_loader() -> PluginLoader:
    builtin_dir = Path(__file__).resolve().parent / "plugins"
    external_dir = settings.data_dir / "plugins"
    return PluginLoader([builtin_dir, external_dir])


def _scope_manager() -> ScopeManager:
    return ScopeManager(settings.data_dir / "scope.json")


def _authorize_scan_interactively(tool_names: tuple[str, ...], target: str) -> str:
    """Check scope before asking the operator to approve an active network action."""
    try:
        scope = _scope_manager().load()
        if scope is None or not scope.is_active:
            raise ValueError(
                "No active authorized target scope. Configure it with secagent scope set."
            )
        normalized_target = scope.validate(target)
    except (ScopeConfigurationError, ValueError) as exc:
        console.print(f"[red]Scan denied: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    tools_text = ", ".join(tool_names)
    if not typer.confirm(
        f"Run active tool(s) {tools_text} against {normalized_target}? "
        "Confirm that you are authorized to test this exact target"
    ):
        console.print("[yellow]Scan cancelled; no tool was started.[/yellow]")
        raise typer.Exit(code=1)
    return normalized_target


def _validate_assessment_options(
    output: Path | None,
    output_format: str,
    cpe: str | None,
) -> None:
    """Reject invalid report options before starting an active scan."""
    if output_format not in {"json", "markdown"}:
        console.print("[red]--format must be json or markdown.[/red]")
        raise typer.Exit(code=2)
    if cpe and output is None:
        console.print("[red]--cpe requires --output to create a unified report.[/red]")
        raise typer.Exit(code=2)
    if cpe:
        try:
            validate_cpe_name(cpe)
        except ValueError as exc:
            console.print(f"[red]Invalid --cpe value: {exc}[/red]")
            raise typer.Exit(code=2) from exc
    if output is not None:
        if output.exists():
            console.print(f"[red]Report path already exists: {output}[/red]")
            raise typer.Exit(code=2)
        if not output.parent.is_dir():
            console.print(f"[red]Report directory does not exist: {output.parent}[/red]")
            raise typer.Exit(code=2)


def _export_assessment_report(
    target: str,
    scan_results: dict[str, object],
    output: Path | None,
    output_format: str,
    cpe: str | None,
) -> None:
    """Export a unified report; NVD lookup runs only for an explicit operator CPE."""
    if output is None:
        if cpe:
            console.print("[red]--cpe requires --output to create a unified report.[/red]")
            raise typer.Exit(code=2)
        return
    if output_format not in {"json", "markdown"}:
        console.print("[red]--format must be json or markdown.[/red]")
        raise typer.Exit(code=2)

    lookup = None
    lookup_error = None
    if cpe:
        api_key = (
            settings.nvd_api_key.get_secret_value()
            if settings.nvd_api_key and settings.nvd_api_key.get_secret_value()
            else None
        )
        try:
            lookup = lookup_cves_by_cpe(cpe, api_key=api_key)
        except (VulnerabilityIntelError, ValueError) as exc:
            lookup_error = f"{type(exc).__name__}: {exc}"
            console.print(
                "[yellow]NVD lookup failed; preserving scan observations in the report.[/yellow]"
            )

    try:
        report = build_assessment_report(
            target,
            scan_results,
            vulnerability_lookup=lookup,
            vulnerability_error=lookup_error,
        )
        saved_path = write_report(output, report, output_format=output_format)
    except (OSError, ValueError) as exc:
        console.print(f"[red]Unable to write assessment report: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    console.print(f"[green]Assessment report saved:[/green] {saved_path}")
    if lookup is not None:
        console.print(
            f"NVD candidates: {lookup.returned_results} / {lookup.total_results}. "
            "Candidates are not confirmed vulnerabilities."
        )


def _display_scan_report(report, *, show_analysis: bool = True) -> bool:
    result = report.execution
    console.print(
        f"[bold cyan]{report.tool}[/bold cyan]: {result.status.value} "
        f"({result.duration_ms} ms, exit={result.return_code})"
    )
    if result.status is not ExecutionStatus.SUCCEEDED:
        if result.stderr:
            console.print(f"[red]{result.stderr}[/red]")
        return False
    if result.stdout_truncated:
        console.print("[yellow]Output exceeded the configured limit; parsing skipped.[/yellow]")
        return False
    if report.findings is not None:
        console.print_json(json.dumps(report.findings, ensure_ascii=False))
        if show_analysis:
            analysis = analyze_scan_results(
                result.target,
                {report.tool: report.findings},
            )
            console.print("[bold]Evidence-based analysis[/bold]")
            console.print(analysis.summary)
            console.print_json(json.dumps(analysis.to_dict(), ensure_ascii=False))
    if result.stderr:
        console.print(f"[dim]stderr: {result.stderr}[/dim]")
    return True


@scan_app.command("nmap")
def scan_nmap(
    target: Annotated[
        str, typer.Option("--target", "-t", help="One exact in-scope hostname or IP.")
    ],
    profile: Annotated[
        str, typer.Option("--profile", help="Fixed scan profile: top-100 or top-1000.")
    ] = "top-100",
    output: Annotated[
        Path | None, typer.Option("--output", help="Create a JSON or Markdown assessment report.")
    ] = None,
    output_format: Annotated[
        str, typer.Option("--format", help="Report format: json or markdown.")
    ] = "json",
    cpe: Annotated[
        str | None,
        typer.Option(
            "--cpe",
            help="Optional exact CPE 2.3 for an NVD candidate lookup.",
        ),
    ] = None,
) -> None:
    """Run a bounded Nmap TCP connect scan with light service detection."""
    if profile not in {"top-100", "top-1000"}:
        console.print("[red]Invalid profile. Choose top-100 or top-1000.[/red]")
        raise typer.Exit(code=2)
    _validate_assessment_options(output, output_format, cpe)
    executor = create_tool_executor()
    if executor.registry.get("nmap") is None:
        console.print(
            "[red]Nmap was not found on PATH. Install Nmap and run secagent doctor.[/red]"
        )
        raise typer.Exit(code=1)
    normalized = _authorize_scan_interactively(("nmap",), target)
    try:
        report = asyncio.run(
            run_scan(
                executor,
                "nmap",
                normalized,
                approved=True,
                parameters={"profile": profile},
            )
        )
    except (ToolValidationError, ScanOutputError, ValueError) as exc:
        console.print(f"[red]Nmap scan failed: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    if not _display_scan_report(report):
        raise typer.Exit(code=1)
    _export_assessment_report(
        normalized,
        {"nmap": report.findings},
        output,
        output_format,
        cpe,
    )


@scan_app.command("httpx")
def scan_httpx(
    target: Annotated[
        str, typer.Option("--target", "-t", help="One exact in-scope hostname or IP.")
    ],
) -> None:
    """Probe one authorized host for HTTP status, title and detected technologies."""
    _run_single_web_scan("httpx", target)


@scan_app.command("whatweb")
def scan_whatweb(
    target: Annotated[
        str, typer.Option("--target", "-t", help="One exact in-scope hostname or IP.")
    ],
) -> None:
    """Fingerprint web technologies on one authorized host with WhatWeb."""
    _run_single_web_scan("whatweb", target)


def _run_single_web_scan(tool_name: str, target: str) -> None:
    executor = create_tool_executor()
    if executor.registry.get(tool_name) is None:
        console.print(
            f"[red]{tool_name} was not found on PATH. "
            "Install it and run secagent doctor.[/red]"
        )
        raise typer.Exit(code=1)
    normalized = _authorize_scan_interactively((tool_name,), target)
    try:
        report = asyncio.run(run_scan(executor, tool_name, normalized, approved=True))
    except (ToolValidationError, ScanOutputError, ValueError) as exc:
        console.print(f"[red]{tool_name} scan failed: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    if not _display_scan_report(report):
        raise typer.Exit(code=1)


@scan_app.command("web")
def scan_web(
    target: Annotated[
        str, typer.Option("--target", "-t", help="One exact in-scope hostname or IP.")
    ],
    output: Annotated[
        Path | None, typer.Option("--output", help="Create a JSON or Markdown assessment report.")
    ] = None,
    output_format: Annotated[
        str, typer.Option("--format", help="Report format: json or markdown.")
    ] = "json",
    cpe: Annotated[
        str | None,
        typer.Option(
            "--cpe",
            help="Optional exact CPE 2.3 for an NVD candidate lookup.",
        ),
    ] = None,
) -> None:
    """Run HTTPX and WhatWeb concurrently against one authorized web target."""
    _validate_assessment_options(output, output_format, cpe)
    executor = create_tool_executor()
    missing = [name for name in ("httpx", "whatweb") if executor.registry.get(name) is None]
    if missing:
        missing_text = ", ".join(missing)
        console.print(
            f"[red]Missing required tool(s): {missing_text}. "
            "Install them and run secagent doctor.[/red]"
        )
        raise typer.Exit(code=1)
    normalized = _authorize_scan_interactively(("httpx", "whatweb"), target)
    try:
        reports = asyncio.run(run_web_recon(executor, normalized, approved=True))
    except (ToolValidationError, ScanOutputError, ValueError) as exc:
        console.print(f"[red]Web reconnaissance failed: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    all_succeeded = True
    for report in reports:
        all_succeeded = (
            _display_scan_report(report, show_analysis=False) and all_succeeded
        )
    if all_succeeded:
        combined_results = {
            report.tool: report.findings
            for report in reports
            if report.findings is not None
        }
        analysis = analyze_scan_results(normalized, combined_results)
        console.print("[bold]Correlated evidence-based analysis[/bold]")
        console.print(analysis.summary)
        console.print_json(json.dumps(analysis.to_dict(), ensure_ascii=False))
        _export_assessment_report(
            normalized,
            combined_results,
            output,
            output_format,
            cpe,
        )
    if not all_succeeded:
        raise typer.Exit(code=1)


@intel_app.command("cve")
def intel_cve(
    cpe: Annotated[
        str,
        typer.Option(
            "--cpe",
            help="Concrete CPE 2.3 name including part, vendor, product and version.",
        ),
    ],
    limit: Annotated[
        int,
        typer.Option("--limit", min=1, max=50, help="Maximum CVE candidates to return.")
    ] = 20,
) -> None:
    """Look up NVD CVE candidates for one operator-supplied exact CPE."""
    api_key = (
        settings.nvd_api_key.get_secret_value()
        if settings.nvd_api_key and settings.nvd_api_key.get_secret_value()
        else None
    )
    try:
        lookup = lookup_cves_by_cpe(cpe, api_key=api_key, limit=limit)
    except (VulnerabilityIntelError, ValueError) as exc:
        console.print(f"[red]Vulnerability intelligence lookup failed: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    console.print(f"[bold]NVD intelligence for[/bold] {lookup.cpe}")
    console.print(
        f"Returned {lookup.returned_results} candidate(s) "
        f"out of {lookup.total_results} matching record(s)."
    )
    if not lookup.candidates:
        console.print("[yellow]NVD returned no matching CVE candidates.[/yellow]")
    else:
        table = Table(title="NVD CVE candidates")
        table.add_column("CVE", style="cyan")
        table.add_column("CVSS")
        table.add_column("NVD status")
        table.add_column("Description")
        for candidate in lookup.candidates:
            score = (
                f"{candidate.cvss_score:.1f} ({candidate.cvss_severity or 'unrated'})"
                if candidate.cvss_score is not None
                else "Not scored"
            )
            table.add_row(
                candidate.cve_id,
                score,
                candidate.status,
                candidate.description[:180],
            )
        console.print(table)

    console.print(f"[dim]{lookup.caveat}[/dim]")
    console.print_json(json.dumps(lookup.to_dict(), ensure_ascii=False))


@app.command()
def version() -> None:
    """Print the installed SecAgent version."""
    console.print(f"SecAgent [bold cyan]{__version__}[/bold cyan]")


@app.command()
def doctor() -> None:
    """Inspect Linux/Kali runtime and detect installed security tools."""
    info = inspect_system()
    table = Table(title="SecAgent environment")
    table.add_column("Check", style="cyan")
    table.add_column("Result")

    table.add_row("Operating system", info.operating_system)
    table.add_row("Distribution", info.distribution)
    table.add_row("Kali Linux", "yes" if info.is_kali else "no")
    table.add_row("WSL", "yes" if info.is_wsl else "no")
    table.add_row("Kernel", info.kernel)
    table.add_row("Architecture", info.architecture)
    table.add_row("Python", info.python_version)
    console.print(table)

    tools_table = Table(title="Detected security tools")
    tools_table.add_column("Tool", style="cyan")
    tools_table.add_column("Availability")
    tools_table.add_column("Executable path")
    for name, executable in info.available_tools.items():
        tools_table.add_row(
            name,
            "[green]available[/green]" if executable else "[yellow]not found[/yellow]",
            executable or "—",
        )
    console.print(tools_table)

    if not info.is_linux:
        console.print("[red]Unsupported runtime: system operations require Linux/Kali.[/red]")
        raise typer.Exit(code=1)
    if not info.is_kali:
        console.print(
            "[yellow]Warning: Kali Linux is the supported target; "
            "other Linux distributions are not yet validated.[/yellow]"
        )


@app.command()
def config() -> None:
    """Display non-secret effective configuration."""
    table = Table(title="SecAgent configuration")
    table.add_column("Setting", style="cyan")
    table.add_column("Value")
    table.add_row("Application", settings.app_name)
    table.add_row("Log level", settings.log_level)
    table.add_row("Data directory", str(settings.data_dir))
    table.add_row("Audit log", str(settings.audit_log_path))
    table.add_row("Gemini model", settings.google_model)
    key_status = "configured" if settings.has_google_api_key else "not configured"
    table.add_row("Gemini API key", key_status)
    nvd_status = (
        "configured"
        if settings.nvd_api_key and settings.nvd_api_key.get_secret_value()
        else "not configured (public rate limit)"
    )
    table.add_row("NVD API key", nvd_status)
    console.print(table)


@scope_app.command("set")
def set_scope(
    targets: Annotated[
        list[str],
        typer.Option(
            "--target",
            "-t",
            help="Exact hostname, IP address, or explicit IP CIDR. Repeat for multiple targets.",
        ),
    ],
    duration_hours: Annotated[
        int,
        typer.Option(
            "--duration-hours",
            min=1,
            max=168,
            help="Scope lifetime (1-168 hours; default: 24).",
        ),
    ] = 24,
) -> None:
    """Set the active scope after explicit authorization confirmation."""
    console.print(
        "[yellow]Only add assets you own or are explicitly authorized to assess. "
        "Subdomains are not included automatically.[/yellow]"
    )
    if not typer.confirm("I confirm that I am authorized to test every listed target"):
        console.print("[red]Scope was not changed.[/red]")
        raise typer.Exit(code=1)

    try:
        scope = _scope_manager().activate(tuple(targets), duration_hours)
    except (ValueError, ScopeConfigurationError) as exc:
        console.print(f"[red]Unable to set scope: {exc}[/red]")
        raise typer.Exit(code=1) from exc

    AuditLogger(settings.audit_log_path).record(
        "scope.activate",
        "success",
        details={"targets": list(scope.targets), "expires_at": scope.expires_at.isoformat()},
    )
    console.print("[green]Authorized scope activated.[/green]")
    console.print(f"Targets: {', '.join(scope.targets)}")
    console.print(f"Expires: {scope.expires_at.isoformat()}")


@scope_app.command("show")
def show_scope() -> None:
    """Display the current scope and its expiry."""
    try:
        scope = _scope_manager().load()
    except ScopeConfigurationError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc

    if scope is None:
        console.print("[yellow]No target scope configured.[/yellow]")
        return

    table = Table(title="Configured target scope")
    table.add_column("Target", style="cyan")
    table.add_column("Status")
    table.add_column("Expires")
    status = "[green]active[/green]" if scope.is_active else "[red]expired[/red]"
    for target in scope.targets:
        table.add_row(target, status, scope.expires_at.isoformat())
    console.print(table)


@scope_app.command("clear")
def clear_scope() -> None:
    """Remove the configured target scope."""
    if not typer.confirm("Clear the active target scope?"):
        console.print("[yellow]Scope was not changed.[/yellow]")
        raise typer.Exit(code=1)

    removed = _scope_manager().clear()
    AuditLogger(settings.audit_log_path).record(
        "scope.clear",
        "success",
        details={"scope_file_removed": removed},
    )
    console.print(
        "[green]Target scope cleared.[/green]"
        if removed
        else "[yellow]No scope file existed.[/yellow]"
    )


async def _stream_agent_response(agent, user_input: str, session) -> None:
    """Stream agent text to the terminal as soon as provider updates arrive."""
    response_stream = agent.run(user_input, session=session, stream=True)
    received_text = False

    try:
        async with response_stream:
            async for update in response_stream:
                chunk = getattr(update, "text", None)
                if chunk:
                    console.file.write(chunk)
                    console.file.flush()
                    received_text = True

            final_response = await response_stream.get_final_response()
        if not received_text:
            answer = getattr(final_response, "text", None)
            if answer:
                console.print(Markdown(answer))
            else:
                console.print(
                    "[yellow]The provider returned an empty text response.[/yellow]"
                )
    finally:
        if received_text:
            console.file.write("\n")
            console.file.flush()


async def _chat_loop() -> None:
    agent = create_gemini_agent()
    session = agent.create_session()
    console.print(
        f"[bold cyan]SecAgent[/bold cyan] connected to [bold]{settings.google_model}[/bold]. "
        "Type [bold]exit[/bold] or [bold]quit[/bold] to stop."
    )

    while True:
        try:
            user_input = Prompt.ask("[bold green]You[/bold green]").strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[dim]Session closed.[/dim]")
            return

        if not user_input:
            continue
        if user_input.lower() in {"exit", "quit"}:
            console.print("[dim]Session closed.[/dim]")
            return

        try:
            await _stream_agent_response(agent, user_input, session)
        except Exception as exc:
            console.print(
                f"[red]Gemini request failed ({type(exc).__name__}). "
                "Check network access, API key, quota and model configuration.[/red]"
            )
            continue


@app.command()
def chat() -> None:
    """Start an interactive Gemini conversation."""
    try:
        asyncio.run(_chat_loop())
    except GeminiConfigurationError as exc:
        console.print(f"[red]{exc}[/red]")
        raise typer.Exit(code=1) from exc


@plugins_app.command("list")
def list_plugins() -> None:
    """Discover optional plugins and report load status."""
    registry = PluginRegistry()
    statuses = _plugin_loader().load_all(registry)

    table = Table(title="Optional plugins")
    table.add_column("Plugin", style="cyan")
    table.add_column("Status")
    table.add_column("Details")

    if not statuses:
        console.print("[yellow]No optional plugins discovered.[/yellow]")
        console.print(f"Plugin directory: {settings.data_dir / 'plugins'}")
        return

    for status in statuses:
        table.add_row(
            status.name,
            "[green]loaded[/green]" if status.loaded else "[red]failed[/red]",
            status.message,
        )
    console.print(table)


app.add_typer(plugins_app, name="plugins")
app.add_typer(scope_app, name="scope")
app.add_typer(scan_app, name="scan")
app.add_typer(intel_app, name="intel")


if __name__ == "__main__":
    app()
