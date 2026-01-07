"""
Database CLI commands for Snare.

Provides commands for database initialization, querying, and maintenance.
"""

import json
import re
from datetime import datetime, timedelta
from pathlib import Path

import click
from rich.console import Console
from rich.table import Table

console = Console()


def parse_time_window(since: str) -> datetime:
    """Parse a time window string like '24h', '7d', '30d' into a datetime.

    Args:
        since: Time window string (e.g., '24h', '7d', '1w', '30d')

    Returns:
        datetime representing the start of the time window
    """
    match = re.match(r"^(\d+)([hdwm])$", since.lower())
    if not match:
        raise ValueError(f"Invalid time window format: {since}. Use format like '24h', '7d', '1w'")

    value = int(match.group(1))
    unit = match.group(2)

    if unit == "h":
        delta = timedelta(hours=value)
    elif unit == "d":
        delta = timedelta(days=value)
    elif unit == "w":
        delta = timedelta(weeks=value)
    elif unit == "m":
        delta = timedelta(days=value * 30)
    else:
        raise ValueError(f"Unknown time unit: {unit}")

    return datetime.utcnow() - delta


@click.group()
def db() -> None:
    """Database operations."""
    pass


@db.command("init")
@click.option("--path", "-p", type=click.Path(), help="Custom database path")
@click.pass_context
def db_init(ctx: click.Context, path: str | None) -> None:
    """Initialize the database.

    Creates the SQLite database file and all required tables.
    If the database already exists, this is a no-op.
    """
    from snare.db import get_db_path, init_db

    db_path = Path(path) if path else get_db_path()

    console.print("[bold blue]Initializing database...[/bold blue]")
    console.print(f"  Path: {db_path}")

    try:
        init_db(db_path)
        console.print("\n[green]Database initialized successfully[/green]")
    except Exception as e:
        console.print(f"\n[red]Error initializing database: {e}[/red]")
        raise click.Abort()


@db.command("stats")
@click.option("--path", "-p", type=click.Path(), help="Custom database path")
@click.pass_context
def db_stats(ctx: click.Context, path: str | None) -> None:
    """Show database statistics.

    Displays row counts for all tables and breakdowns by status.
    """
    from snare.db import get_db_path, get_db_stats

    db_path = Path(path) if path else get_db_path()
    stats = get_db_stats(db_path)

    console.print("[bold blue]Database Statistics[/bold blue]\n")

    if not stats.get("initialized"):
        console.print("[yellow]Database not initialized[/yellow]")
        console.print(f"  Expected path: {stats['path']}")
        console.print("\n  Run [bold]snare db init[/bold] to create the database.")
        return

    # Basic info
    console.print(f"  Path: {stats['path']}")
    size_kb = stats["size_bytes"] / 1024
    if size_kb < 1024:
        console.print(f"  Size: {size_kb:.1f} KB")
    else:
        console.print(f"  Size: {size_kb / 1024:.1f} MB")

    # Table counts
    console.print("\n[bold]Table Counts[/bold]")
    table = Table(show_header=True, header_style="bold")
    table.add_column("Table")
    table.add_column("Rows", justify="right")

    total_rows = 0
    for table_name, count in stats["tables"].items():
        table.add_row(table_name, str(count))
        total_rows += count

    table.add_row("[bold]Total[/bold]", f"[bold]{total_rows}[/bold]")
    console.print(table)

    # Target status breakdown
    if stats.get("target_status"):
        console.print("\n[bold]Target Status[/bold]")
        for status, count in stats["target_status"].items():
            console.print(f"  {status}: {count}")

    # Canary results
    canary = stats.get("canary_results", {})
    if canary.get("injection_detected") or canary.get("clean"):
        console.print("\n[bold]Canary Test Results[/bold]")
        console.print(f"  Injection detected: {canary.get('injection_detected', 0)}")
        console.print(f"  Clean: {canary.get('clean', 0)}")


@db.command("search")
@click.option("--status", "-s", help="Filter by status (pending, clean, suspicious, confirmed)")
@click.option("--domain", "-d", help="Filter by domain (supports wildcards: *.blogspot.com)")
@click.option("--since", default="7d", help="Time window (e.g., 24h, 7d, 30d)")
@click.option("--limit", "-l", default=50, help="Maximum results to show")
@click.option("--path", "-p", type=click.Path(), help="Custom database path")
@click.pass_context
def db_search(
    ctx: click.Context,
    status: str | None,
    domain: str | None,
    since: str,
    limit: int,
    path: str | None,
) -> None:
    """Search the findings database.

    Query targets with optional filters for status, domain, and time window.
    """
    from snare.db import Target, get_db_path, get_session

    db_path = Path(path) if path else get_db_path()

    if not db_path.exists():
        console.print("[yellow]Database not initialized[/yellow]")
        console.print("\n  Run [bold]snare db init[/bold] first.")
        return

    try:
        since_dt = parse_time_window(since)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        raise click.Abort()

    console.print("[bold blue]Searching targets...[/bold blue]")
    console.print(f"  Status: {status or 'all'}")
    console.print(f"  Domain: {domain or 'all'}")
    console.print(f"  Since: {since} ({since_dt.strftime('%Y-%m-%d %H:%M')})")
    console.print()

    with get_session(db_path) as session:
        query = session.query(Target).filter(Target.first_seen >= since_dt)

        if status:
            query = query.filter(Target.status == status)

        if domain:
            if domain.startswith("*."):
                # Wildcard domain search
                pattern = f"%{domain[1:]}"
                query = query.filter(Target.domain.like(pattern))
            else:
                query = query.filter(Target.domain == domain)

        query = query.order_by(Target.threat_score.desc()).limit(limit)
        targets = query.all()

    if not targets:
        console.print("[dim]No targets found matching criteria[/dim]")
        return

    # Display results in a table
    table = Table(show_header=True, header_style="bold")
    table.add_column("ID", justify="right")
    table.add_column("URL", max_width=50)
    table.add_column("Domain")
    table.add_column("Status")
    table.add_column("Score", justify="right")
    table.add_column("First Seen")

    for target in targets:
        # Color-code status
        status_style = {
            "pending": "yellow",
            "clean": "green",
            "suspicious": "orange1",
            "confirmed": "red bold",
        }.get(target.status, "white")

        table.add_row(
            str(target.id),
            target.url[:50] + ("..." if len(target.url) > 50 else ""),
            target.domain,
            f"[{status_style}]{target.status}[/{status_style}]",
            f"{target.threat_score:.2f}",
            target.first_seen.strftime("%Y-%m-%d %H:%M") if target.first_seen else "-",
        )

    console.print(table)
    console.print(f"\n[dim]Showing {len(targets)} of {limit} max results[/dim]")


@db.command("vacuum")
@click.option("--path", "-p", type=click.Path(), help="Custom database path")
@click.pass_context
def db_vacuum(ctx: click.Context, path: str | None) -> None:
    """Optimize the database.

    Runs SQLite VACUUM to reclaim space and defragment the database file.
    """
    from sqlalchemy import text

    from snare.db import get_db_path, get_engine

    db_path = Path(path) if path else get_db_path()

    if not db_path.exists():
        console.print("[yellow]Database not initialized[/yellow]")
        console.print("\n  Run [bold]snare db init[/bold] first.")
        return

    size_before = db_path.stat().st_size

    console.print("[bold blue]Optimizing database...[/bold blue]")
    console.print(f"  Path: {db_path}")
    console.print(f"  Size before: {size_before / 1024:.1f} KB")

    engine = get_engine(db_path)
    with engine.connect() as conn:
        conn.execute(text("VACUUM"))
        conn.execute(text("ANALYZE"))

    size_after = db_path.stat().st_size
    saved = size_before - size_after

    console.print(f"  Size after: {size_after / 1024:.1f} KB")
    if saved > 0:
        console.print(f"  [green]Saved: {saved / 1024:.1f} KB[/green]")
    else:
        console.print("  [dim]No space reclaimed[/dim]")

    console.print("\n[green]Database optimized[/green]")


@db.command("export")
@click.option("--output", "-o", type=click.Path(), help="Output file path (default: stdout)")
@click.option(
    "--format",
    "-f",
    "fmt",
    type=click.Choice(["json", "jsonl"]),
    default="json",
    help="Export format",
)
@click.option("--status", "-s", help="Filter by status")
@click.option("--table", "-t", default="targets", help="Table to export (default: targets)")
@click.option("--path", "-p", type=click.Path(), help="Custom database path")
@click.pass_context
def db_export(
    ctx: click.Context,
    output: str | None,
    fmt: str,
    status: str | None,
    table: str,
    path: str | None,
) -> None:
    """Export database contents to JSON.

    Exports data from the specified table in JSON or JSONL format.
    """
    from snare.db import (
        CanaryTest,
        Discovery,
        Evidence,
        IOC,
        Target,
        get_db_path,
        get_session,
    )

    db_path = Path(path) if path else get_db_path()

    if not db_path.exists():
        console.print("[yellow]Database not initialized[/yellow]")
        console.print("\n  Run [bold]snare db init[/bold] first.")
        return

    # Map table names to models
    table_map = {
        "targets": Target,
        "discoveries": Discovery,
        "canary_tests": CanaryTest,
        "iocs": IOC,
        "evidence": Evidence,
    }

    if table not in table_map:
        console.print(f"[red]Unknown table: {table}[/red]")
        console.print(f"  Available: {', '.join(table_map.keys())}")
        raise click.Abort()

    model = table_map[table]

    with get_session(db_path) as session:
        query = session.query(model)

        # Apply status filter if applicable
        if status and hasattr(model, "status"):
            query = query.filter(model.status == status)

        rows = query.all()

    # Convert to serializable format
    def serialize_row(row):
        result = {}
        for col in row.__table__.columns:
            value = getattr(row, col.name)
            if isinstance(value, datetime):
                value = value.isoformat()
            result[col.name] = value
        return result

    data = [serialize_row(row) for row in rows]

    # Output
    if fmt == "json":
        output_str = json.dumps(data, indent=2)
    else:  # jsonl
        output_str = "\n".join(json.dumps(row) for row in data)

    if output:
        output_path = Path(output)
        output_path.write_text(output_str)
        console.print(f"[green]Exported {len(data)} rows to {output_path}[/green]")
    else:
        console.print(output_str)


@db.command("add-target")
@click.argument("url")
@click.option("--status", "-s", default="pending", help="Initial status")
@click.option("--notes", "-n", help="Notes about the target")
@click.option("--path", "-p", type=click.Path(), help="Custom database path")
@click.pass_context
def db_add_target(
    ctx: click.Context,
    url: str,
    status: str,
    notes: str | None,
    path: str | None,
) -> None:
    """Add a target URL to the database.

    Manually add a URL for investigation.
    """
    from urllib.parse import urlparse

    from snare.db import Discovery, Target, get_db_path, get_session

    db_path = Path(path) if path else get_db_path()

    if not db_path.exists():
        console.print("[yellow]Database not initialized[/yellow]")
        console.print("\n  Run [bold]snare db init[/bold] first.")
        return

    # Extract domain from URL
    parsed = urlparse(url)
    domain = parsed.netloc
    if not domain:
        console.print(f"[red]Invalid URL: {url}[/red]")
        raise click.Abort()

    with get_session(db_path) as session:
        # Check if target already exists
        existing = session.query(Target).filter(Target.url == url).first()
        if existing:
            console.print(f"[yellow]Target already exists (ID: {existing.id})[/yellow]")
            return

        # Create target
        target = Target(
            url=url,
            domain=domain,
            status=status,
            notes=notes,
        )
        session.add(target)
        session.flush()  # Get the ID

        # Create discovery record
        discovery = Discovery(
            target_id=target.id,
            source="manual",
        )
        session.add(discovery)
        session.commit()

        console.print(f"[green]Added target (ID: {target.id})[/green]")
        console.print(f"  URL: {url}")
        console.print(f"  Domain: {domain}")
        console.print(f"  Status: {status}")
