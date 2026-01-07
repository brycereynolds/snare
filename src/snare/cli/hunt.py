"""
Hunt CLI command for Snare.

Runs the discovery pipeline to find suspicious pages targeting AI agents.
"""

import asyncio
import re
from datetime import timedelta
from pathlib import Path

import click
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskID
from rich.table import Table

console = Console()


def parse_time_window(since: str) -> int:
    """Parse a time window string into days.

    Args:
        since: Time window like "24h", "7d", "1w".

    Returns:
        Number of days.
    """
    match = re.match(r"^(\d+)([hdwm])$", since.lower())
    if not match:
        raise ValueError(f"Invalid time format: {since}")

    value = int(match.group(1))
    unit = match.group(2)

    if unit == "h":
        return max(1, value // 24)  # Round up to at least 1 day
    elif unit == "d":
        return value
    elif unit == "w":
        return value * 7
    elif unit == "m":
        return value * 30
    else:
        raise ValueError(f"Unknown time unit: {unit}")


@click.command()
@click.option(
    "--terms", "-t",
    type=click.Path(exists=True),
    help="Search terms YAML file (default: config/search_terms.yaml)",
)
@click.option(
    "--since", "-s",
    default="24h",
    help="Time window (e.g., 24h, 7d, 1w)",
)
@click.option(
    "--limit", "-l",
    default=50,
    help="Maximum results to process",
)
@click.option(
    "--priority", "-p",
    type=click.Choice(["high", "medium", "low"]),
    help="Only use terms with this priority",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Show what would be searched without executing",
)
@click.option(
    "--include-known",
    is_flag=True,
    help="Include URLs already in database",
)
@click.option(
    "--db-path",
    type=click.Path(),
    help="Custom database path",
)
@click.pass_context
def hunt(
    ctx: click.Context,
    terms: str | None,
    since: str,
    limit: int,
    priority: str | None,
    dry_run: bool,
    include_known: bool,
    db_path: str | None,
) -> None:
    """Hunt for suspicious pages targeting AI agents.

    Searches for pages that may contain prompt injection attacks
    targeting AI coding agents like Claude Code, Cursor, etc.

    Examples:
        snare hunt                     # Hunt with defaults (last 24h)
        snare hunt --since 7d          # Look back 7 days
        snare hunt --priority high     # Only high-priority terms
        snare hunt --dry-run           # Preview without searching
    """
    try:
        since_days = parse_time_window(since)
    except ValueError as e:
        console.print(f"[red]Error: {e}[/red]")
        raise click.Abort()

    terms_path = Path(terms) if terms else None
    database_path = Path(db_path) if db_path else None

    # Load terms for display/dry-run
    try:
        from snare.discovery.terms import load_terms_config, get_terms_by_priority

        config = load_terms_config(terms_path)
        search_terms = config.terms

        if priority:
            search_terms = get_terms_by_priority(search_terms, priority)

    except FileNotFoundError as e:
        console.print(f"[red]Error: {e}[/red]")
        console.print("\nMake sure config/search_terms.yaml exists.")
        raise click.Abort()

    if not search_terms:
        console.print("[yellow]No search terms found matching criteria[/yellow]")
        return

    # Show configuration
    console.print("[bold blue]Hunting for suspicious pages...[/bold blue]\n")
    console.print(f"  Terms file: {terms_path or 'config/search_terms.yaml'}")
    console.print(f"  Time window: {since} ({since_days} days)")
    console.print(f"  Max results: {limit}")
    console.print(f"  Priority filter: {priority or 'all'}")
    console.print(f"  Terms to search: {len(search_terms)}")
    console.print()

    if dry_run:
        _show_dry_run(search_terms, config)
        return

    # Check database
    from snare.db import get_db_path

    actual_db_path = database_path or get_db_path()
    if not actual_db_path.exists():
        console.print("[yellow]Database not initialized[/yellow]")
        console.print("\n  Run [bold]snare db init[/bold] first.")
        raise click.Abort()

    # Run discovery
    asyncio.run(_run_hunt(
        search_terms=search_terms,
        terms_path=terms_path,
        since_days=since_days,
        limit=limit,
        skip_known=not include_known,
        db_path=database_path,
    ))


def _show_dry_run(search_terms: list, config) -> None:
    """Show what would be searched in dry-run mode."""
    console.print("[bold]Dry run - would search these terms:[/bold]\n")

    # Group by priority
    by_priority = {"high": [], "medium": [], "low": []}
    for term in search_terms:
        by_priority[term.priority].append(term)

    for priority in ["high", "medium", "low"]:
        terms = by_priority[priority]
        if terms:
            color = {"high": "red", "medium": "yellow", "low": "green"}[priority]
            console.print(f"[{color}]{priority.upper()} priority ({len(terms)}):[/{color}]")
            for term in terms:
                console.print(f"  [{color}]{term.term_set}[/{color}]: {term.query}")
            console.print()

    # Show exclusions
    if config.exclusions.domains:
        console.print("[bold]Excluded domains:[/bold]")
        for domain in config.exclusions.domains[:10]:
            console.print(f"  - {domain}")
        if len(config.exclusions.domains) > 10:
            console.print(f"  ... and {len(config.exclusions.domains) - 10} more")
        console.print()

    console.print("[dim]Run without --dry-run to execute searches[/dim]")


async def _run_hunt(
    search_terms: list,
    terms_path: Path | None,
    since_days: int,
    limit: int,
    skip_known: bool,
    db_path: Path | None,
) -> None:
    """Run the hunt with progress display."""
    from snare.discovery.pipeline import run_discovery
    from snare.discovery.search import get_search_provider

    # Check search provider
    provider = get_search_provider()
    provider_name = provider.name

    if provider_name == "duckduckgo":
        console.print("[yellow]Using DuckDuckGo (Google API not configured)[/yellow]")
        console.print("[dim]Set GOOGLE_API_KEY and GOOGLE_CX for better results[/dim]\n")
    else:
        console.print(f"[green]Using {provider_name.title()} Search API[/green]\n")

    # Progress tracking state
    current_term = ""
    terms_done = 0
    results_found = 0
    new_targets = 0

    def progress_callback(stage: str, data) -> None:
        nonlocal current_term, terms_done, results_found, new_targets

        if stage == "term_complete":
            current_term = data.get("term", "")[:50]
            terms_done += 1
            results_found = data.get("total_so_far", 0)
            console.print(f"  Searched: {current_term}")
            console.print(f"    Found {data.get('results', 0)} results")

        elif stage == "result_processed":
            url = data.get("url", "")
            score = data.get("risk_score", 0)
            new_targets += 1

            # Color by risk
            if score >= 0.7:
                color = "red"
                icon = "[!]"
            elif score >= 0.4:
                color = "yellow"
                icon = "[~]"
            else:
                color = "green"
                icon = "[.]"

            console.print(f"    [{color}]{icon} {url[:60]}{'...' if len(url) > 60 else ''} (score: {score:.2f})[/{color}]")

    # Run discovery
    console.print("[bold]Running searches...[/bold]\n")

    result = await run_discovery(
        terms=search_terms,
        terms_path=terms_path,
        since_days=since_days,
        max_results=limit,
        skip_known=skip_known,
        db_path=db_path,
        progress_callback=progress_callback,
    )

    # Show results
    console.print()
    _show_results(result)


def _show_results(result) -> None:
    """Display discovery results."""
    stats = result.stats

    # Summary panel
    console.print(Panel(
        f"[bold]Discovery Complete[/bold]\n\n"
        f"  Queries run:     {stats.queries_run}\n"
        f"  Results found:   {stats.results_found}\n"
        f"  Excluded:        {stats.skipped_excluded}\n"
        f"  Already known:   {stats.skipped_existing}\n"
        f"  [bold green]New targets:     {stats.new_targets}[/bold green]\n\n"
        f"  [red]High risk:       {stats.high_risk}[/red]\n"
        f"  [yellow]Medium risk:     {stats.medium_risk}[/yellow]\n"
        f"  [green]Low risk:        {stats.low_risk}[/green]\n\n"
        f"  Duration:        {stats.duration_seconds:.1f}s",
        title="Hunt Results",
        border_style="blue",
    ))

    # High risk targets table
    if result.high_risk_targets:
        console.print("\n[bold red]High Risk Targets:[/bold red]\n")

        table = Table(show_header=True, header_style="bold")
        table.add_column("URL", max_width=50)
        table.add_column("Domain Age")
        table.add_column("Score", justify="right")
        table.add_column("Factors")

        for target in result.high_risk_targets[:10]:
            age_str = "?"
            if target.domain_info and target.domain_info.age_days is not None:
                age_str = f"{target.domain_info.age_days}d"

            factors = ", ".join(target.risk_factors[:2])
            if len(target.risk_factors) > 2:
                factors += f" +{len(target.risk_factors) - 2}"

            table.add_row(
                target.url[:50] + ("..." if len(target.url) > 50 else ""),
                age_str,
                f"[red]{target.risk_score:.2f}[/red]",
                factors,
            )

        console.print(table)

        if len(result.high_risk_targets) > 10:
            console.print(f"\n[dim]... and {len(result.high_risk_targets) - 10} more high-risk targets[/dim]")

    # Next steps
    if stats.new_targets > 0:
        console.print("\n[bold]Next steps:[/bold]")
        console.print("  snare db search --status pending    # View new targets")
        console.print("  snare analyze <url>                 # Deep analysis")
        console.print("  snare canary test <url>             # Behavioral test")
        console.print("  snare serve                         # Browse in web UI")
    else:
        console.print("\n[dim]No new targets found. Try expanding the time window with --since 7d[/dim]")
