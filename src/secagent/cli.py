"""Command-line interface for SecAgent."""

import asyncio
from pathlib import Path

import typer
from rich.console import Console
from rich.markdown import Markdown
from rich.prompt import Prompt
from rich.table import Table

from secagent import __version__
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
console = Console()


def _plugin_loader() -> PluginLoader:
    builtin_dir = Path(__file__).resolve().parent / "plugins"
    external_dir = settings.data_dir / "plugins"
    return PluginLoader([builtin_dir, external_dir])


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
            response = await agent.run(user_input, session=session)
        except Exception as exc:
            console.print(
                f"[red]Gemini request failed ({type(exc).__name__}). "
                "Check network access, API key, quota and model configuration.[/red]"
            )
            continue

        answer = getattr(response, "text", None)
        if answer:
            console.print(Markdown(answer))
        else:
            console.print("[yellow]The provider returned an empty text response.[/yellow]")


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


if __name__ == "__main__":
    app()
