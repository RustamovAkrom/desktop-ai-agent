"""Command-line interface for SecAgent."""

import asyncio
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.prompt import Prompt
from rich.table import Table

from secagent import __version__
from secagent.actions.audit import AuditLogger
from secagent.actions.scope_manager import ScopeConfigurationError, ScopeManager
from secagent.actions.system import inspect_system
from secagent.config import settings
from secagent.core.plugin_loader import PluginLoader
from secagent.core.plugin_registry import PluginRegistry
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
console = Console()


def _plugin_loader() -> PluginLoader:
    builtin_dir = Path(__file__).resolve().parent / "plugins"
    external_dir = settings.data_dir / "plugins"
    return PluginLoader([builtin_dir, external_dir])


def _scope_manager() -> ScopeManager:
    return ScopeManager(settings.data_dir / "scope.json")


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


if __name__ == "__main__":
    app()
