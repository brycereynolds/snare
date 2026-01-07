"""
Snare CLI - Report command for threat report generation.
"""

import asyncio
from datetime import datetime, timedelta, timezone

import click
from rich.console import Console

from snare.reporting import ReportFormat, ReportGenerator, ReportOptions


@click.command()
@click.option(
    "--format",
    "-f",
    type=click.Choice(["md", "html", "json"]),
    default="md",
    help="Report format (default: md)",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Output file path (default: stdout)",
)
@click.option(
    "--title",
    "-t",
    default="Snare Threat Report",
    help="Report title",
)
@click.option(
    "--since",
    type=int,
    default=None,
    help="Only include data from the last N days",
)
@click.option(
    "--include-clean",
    is_flag=True,
    help="Include clean targets in report",
)
@click.option(
    "--no-timeline",
    is_flag=True,
    help="Exclude timeline section",
)
@click.option(
    "--no-details",
    is_flag=True,
    help="Exclude detailed threat section",
)
@click.option(
    "--max-details",
    type=int,
    default=20,
    help="Maximum number of detailed entries (default: 20)",
)
@click.pass_context
def report(
    ctx: click.Context,
    format: str,
    output: str | None,
    title: str,
    since: int | None,
    include_clean: bool,
    no_timeline: bool,
    no_details: bool,
    max_details: int,
) -> None:
    """Generate comprehensive threat reports.

    Supported formats:
    - md: Markdown report
    - html: HTML report with styling
    - json: Structured JSON report

    Examples:
        snare report --format html -o report.html
        snare report --since 7 --title "Weekly Report"
        snare report -f json --no-timeline
    """
    console: Console = ctx.obj.get("console", Console())

    # Map format string to enum
    format_map = {
        "md": ReportFormat.MARKDOWN,
        "html": ReportFormat.HTML,
        "json": ReportFormat.JSON,
    }

    # Build options
    since_dt = None
    if since:
        since_dt = datetime.now(timezone.utc) - timedelta(days=since)

    options = ReportOptions(
        format=format_map[format],
        title=title,
        since=since_dt,
        include_clean=include_clean,
        include_timeline=not no_timeline,
        include_details=not no_details,
        max_details=max_details,
        output_path=output,
    )

    console.print(f"[bold blue]Generating Report[/bold blue]")
    console.print(f"  Format: {format}")
    console.print(f"  Title: {title}")
    console.print(f"  Output: {output or 'stdout'}")
    if since:
        console.print(f"  Since: {since} days ago")
    console.print()

    # Generate report
    generator = ReportGenerator()
    result = asyncio.run(generator.generate(options))

    if result:
        # Output to stdout
        console.print(result)
    else:
        console.print(f"[green]✓ Report generated: {output}[/green]")
