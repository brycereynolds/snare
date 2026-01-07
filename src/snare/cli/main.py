"""
Snare CLI - Main entry point and command groups.
"""

import click
from rich.console import Console

from snare import __version__
from snare.cli.alert import alert as alert_group
from snare.cli.analyze import analyze as analyze_command
from snare.cli.canary import canary as canary_group
from snare.cli.db import db as db_group
from snare.cli.export import export as export_command
from snare.cli.hunt import hunt as hunt_command
from snare.cli.report import report as report_command
from snare.cli.scan import scan as scan_command
from snare.cli.serve import serve as serve_command

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="snare")
@click.option("--config", "-c", type=click.Path(), help="Path to config file")
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose output")
@click.pass_context
def cli(ctx: click.Context, config: str | None, verbose: bool) -> None:
    """
    Snare: Hunt prompt injections before they hunt your agents.

    A security research framework for detecting prompt injection attacks
    targeting AI coding agents.
    """
    ctx.ensure_object(dict)
    ctx.obj["config_path"] = config
    ctx.obj["verbose"] = verbose
    ctx.obj["console"] = console


# Register command groups
cli.add_command(alert_group, name="alert")
cli.add_command(analyze_command, name="analyze")
cli.add_command(canary_group, name="canary")
cli.add_command(db_group, name="db")
cli.add_command(export_command, name="export")
cli.add_command(hunt_command, name="hunt")
cli.add_command(report_command, name="report")
cli.add_command(scan_command, name="scan")
cli.add_command(serve_command, name="serve")


def main() -> None:
    """Entry point for the CLI."""
    cli(obj={})


if __name__ == "__main__":
    main()
