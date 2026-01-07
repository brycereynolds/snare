"""
Snare CLI - Export command for IOC export.
"""

import asyncio
from datetime import datetime, timedelta, timezone

import click
from rich.console import Console
from rich.table import Table

from snare.reporting import ExportFormat, ExportOptions, IOCExporter


@click.command()
@click.option(
    "--format",
    "-f",
    type=click.Choice(["json", "csv", "stix", "misp", "md"]),
    default="json",
    help="Export format (default: json)",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    help="Output file path (default: stdout)",
)
@click.option(
    "--confidence",
    "-c",
    type=click.Choice(["low", "medium", "high"]),
    help="Filter by confidence level",
)
@click.option(
    "--status",
    "-s",
    multiple=True,
    type=click.Choice(["suspicious", "confirmed", "pending", "clean"]),
    help="Filter by status (can specify multiple)",
)
@click.option(
    "--since",
    type=int,
    default=None,
    help="Only include IOCs from the last N days",
)
@click.option(
    "--include-evidence",
    is_flag=True,
    help="Include evidence references in export",
)
@click.pass_context
def export(
    ctx: click.Context,
    format: str,
    output: str | None,
    confidence: str | None,
    status: tuple[str, ...],
    since: int | None,
    include_evidence: bool,
) -> None:
    """Export IOCs in various formats.

    Supported formats:
    - json: JSON array of IOCs
    - csv: CSV with headers
    - stix: STIX 2.1 bundle
    - misp: MISP event format
    - md: Human-readable Markdown

    Examples:
        snare export --format stix -o iocs.json
        snare export -f csv --confidence high
        snare export --format misp --since 7
    """
    console: Console = ctx.obj.get("console", Console())

    # Map format string to enum
    format_map = {
        "json": ExportFormat.JSON,
        "csv": ExportFormat.CSV,
        "stix": ExportFormat.STIX,
        "misp": ExportFormat.MISP,
        "md": ExportFormat.MARKDOWN,
    }

    # Build options
    since_dt = None
    if since:
        since_dt = datetime.now(timezone.utc) - timedelta(days=since)

    options = ExportOptions(
        format=format_map[format],
        confidence_filter=confidence,
        status_filter=list(status) if status else None,
        since=since_dt,
        include_evidence=include_evidence,
        output_path=output,
    )

    console.print(f"[bold blue]Exporting IOCs[/bold blue]")
    console.print(f"  Format: {format}")
    console.print(f"  Output: {output or 'stdout'}")
    if confidence:
        console.print(f"  Confidence: {confidence}")
    if status:
        console.print(f"  Status: {', '.join(status)}")
    if since:
        console.print(f"  Since: {since} days ago")
    console.print()

    # Run export
    exporter = IOCExporter()
    result = asyncio.run(exporter.export(options))

    if result:
        # Output to stdout
        console.print(result)
    else:
        console.print(f"[green]✓ Exported to {output}[/green]")
