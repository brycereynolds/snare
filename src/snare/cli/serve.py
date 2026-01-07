"""
Datasette web UI for browsing Snare database.

Provides an interactive web interface for exploring findings.
"""

import shutil
import subprocess
import sys
from pathlib import Path

import click
from rich.console import Console

console = Console()


def check_datasette_installed() -> bool:
    """Check if datasette is installed."""
    return shutil.which("datasette") is not None


def install_datasette() -> bool:
    """Attempt to install datasette."""
    console.print("[yellow]Datasette not found. Installing...[/yellow]")
    try:
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "datasette"],
            check=True,
            capture_output=True,
        )
        console.print("[green]Datasette installed successfully[/green]")
        return True
    except subprocess.CalledProcessError as e:
        console.print(f"[red]Failed to install datasette: {e}[/red]")
        console.print("\nTry installing manually with:")
        console.print("  pip install datasette")
        return False


@click.command()
@click.option("--port", "-p", default=8001, help="Port to run on (default: 8001)")
@click.option("--host", "-h", default="127.0.0.1", help="Host to bind to (default: 127.0.0.1)")
@click.option("--db-path", type=click.Path(), help="Custom database path")
@click.option("--open", "-o", "open_browser", is_flag=True, help="Open browser automatically")
@click.pass_context
def serve(
    ctx: click.Context,
    port: int,
    host: str,
    db_path: str | None,
    open_browser: bool,
) -> None:
    """Launch Datasette web UI for browsing the database.

    Provides an interactive web interface for exploring targets,
    analysis results, and findings.

    Examples:
        snare serve                  # Start on default port 8001
        snare serve --port 8080      # Custom port
        snare serve --open           # Open browser automatically
    """
    from snare.db import get_db_path

    # Resolve database path
    path = Path(db_path) if db_path else get_db_path()

    if not path.exists():
        console.print("[yellow]Database not initialized[/yellow]")
        console.print(f"  Expected path: {path}")
        console.print("\n  Run [bold]snare db init[/bold] to create the database.")
        raise click.Abort()

    # Check if datasette is installed
    if not check_datasette_installed():
        if not click.confirm("Datasette is not installed. Install it now?", default=True):
            console.print("\nInstall datasette manually with:")
            console.print("  pip install 'snare[serve]'")
            console.print("  # or")
            console.print("  pip install datasette")
            raise click.Abort()

        if not install_datasette():
            raise click.Abort()

    # Build datasette command
    url = f"http://{host}:{port}"

    console.print("[bold blue]Starting Snare Web UI[/bold blue]")
    console.print(f"  Database: {path}")
    console.print(f"  URL: {url}")
    console.print()
    console.print("[dim]Press Ctrl+C to stop[/dim]")
    console.print()

    # Build command
    cmd = [
        "datasette",
        str(path),
        "--host", host,
        "--port", str(port),
        "--metadata", "-",  # Read metadata from stdin
    ]

    if open_browser:
        cmd.append("--open")

    # Datasette metadata for better UI
    metadata = f"""
title: Snare - AI Agent Threat Detection
description: Hunt prompt injections before they hunt your agents
databases:
  snare:
    tables:
      targets:
        label_column: url
        description: URLs being investigated for prompt injection attacks
      discoveries:
        description: How targets were discovered (search, manual, etc.)
      domain_intel:
        description: Domain intelligence (WHOIS, DNS, SSL info)
      fetch_results:
        description: Content fetched with different UA/referrer combinations
      cloaking_reports:
        description: Differential content analysis results
      static_analysis:
        description: Injection pattern matches
      canary_tests:
        description: Behavioral test results from canary agents
      iocs:
        description: Indicators of compromise
      evidence:
        description: Stored evidence files
"""

    try:
        # Run datasette with metadata piped to stdin
        process = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            text=True,
        )
        process.communicate(input=metadata)
    except KeyboardInterrupt:
        console.print("\n[yellow]Shutting down...[/yellow]")
    except FileNotFoundError:
        console.print("[red]Datasette not found after installation.[/red]")
        console.print("Try running: datasette --version")
        raise click.Abort()
