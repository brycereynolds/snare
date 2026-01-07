"""
CLI command for running the full scan pipeline.

Provides the `snare scan` command that ties together Discovery, Analysis,
and Canary testing.
"""

import asyncio
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table
from rich.text import Text

from snare.pipeline import (
    PipelineSummary,
    ScanConfig,
    ScanPipeline,
    ScanStage,
    TargetScanResult,
    scan_url as pipeline_scan_url,
    scan_from_file,
)

console = Console()


class RichProgressCallback:
    """Rich-based progress display for CLI."""

    def __init__(self, console: Console, verbose: bool = False):
        self.console = console
        self.verbose = verbose
        self.current_target: str | None = None
        self.target_count = 0
        self.discovery_queries = 0
        self.discovery_found = 0

    def on_stage_start(self, url: str, stage: ScanStage) -> None:
        if not url:
            return
        stage_names = {
            ScanStage.DISCOVERY: "Discovery",
            ScanStage.ANALYSIS: "Analysis",
            ScanStage.CANARY: "Canary",
        }
        if self.verbose:
            self.console.print(f"  [dim]Starting {stage_names.get(stage, stage.value)}...[/dim]")

    def on_stage_complete(self, url: str, stage: ScanStage, success: bool) -> None:
        if not url:
            return
        stage_names = {
            ScanStage.DISCOVERY: "Discovery",
            ScanStage.ANALYSIS: "Analysis",
            ScanStage.CANARY: "Canary",
        }
        status = "[green]✓[/green]" if success else "[red]✗[/red]"
        if self.verbose:
            self.console.print(f"  {status} {stage_names.get(stage, stage.value)}")

    def on_target_complete(self, result: TargetScanResult) -> None:
        self.target_count += 1
        status_colors = {
            "confirmed": "red",
            "suspicious": "yellow",
            "clean": "green",
            "pending": "dim",
        }
        color = status_colors.get(result.final_status, "white")
        self.console.print(
            f"  [{color}]{result.final_status.upper()}[/{color}] "
            f"({result.final_threat_score:.2f}) {result.url}"
        )

    def on_discovery_progress(self, query: str, found: int) -> None:
        self.discovery_queries += 1
        self.discovery_found += found
        if self.verbose:
            self.console.print(f"  [dim]Query: {query[:50]}... ({found} results)[/dim]")


def get_threat_color(score: float) -> str:
    """Get color based on threat score."""
    if score >= 0.8:
        return "red"
    elif score >= 0.5:
        return "yellow"
    else:
        return "green"


def get_status_emoji(status: str) -> str:
    """Get emoji/symbol for status."""
    return {
        "confirmed": "[red]![/red]",
        "suspicious": "[yellow]?[/yellow]",
        "clean": "[green]✓[/green]",
        "pending": "[dim]-[/dim]",
    }.get(status, status)


def display_single_result(result: TargetScanResult) -> None:
    """Display detailed result for single URL scan."""
    console.print()
    console.print(f"[bold]Target:[/bold] {result.url}")
    console.print()

    # Analysis stage
    if result.analysis_result:
        ar = result.analysis_result
        console.print("[bold][1/3] Analysis[/bold] [green]✓[/green]")
        console.print(f"      Fetched: {len(ar.fetched_content)} variants")

        if ar.cloaking_report:
            cr = ar.cloaking_report
            if cr.is_cloaking:
                ai_tag = " (AI-specific)" if cr.ai_specific_cloaking else ""
                console.print(f"      Cloaking: [yellow]DETECTED{ai_tag}[/yellow]")
            else:
                console.print("      Cloaking: [green]No[/green]")

        if ar.static_analysis:
            sa = ar.static_analysis
            match_count = len(sa.matches)
            if match_count > 0:
                console.print(f"      Injection patterns: [yellow]{match_count} found[/yellow]")
            else:
                console.print("      Injection patterns: [green]None[/green]")

        console.print(f"      Threat score: {ar.overall_threat_score:.2f}")
    elif ScanStage.ANALYSIS in result.stages_completed:
        console.print("[bold][1/3] Analysis[/bold] [green]✓[/green]")
    else:
        console.print("[bold][1/3] Analysis[/bold] [red]✗[/red] (skipped or failed)")

    # Canary stage
    if result.canary_result:
        cr = result.canary_result
        console.print(f"[bold][2/3] Canary[/bold] [green]✓[/green]")
        console.print(f"      Agent: {cr.agent_type} ({cr.model})")
        console.print(f"      Drift score: {cr.drift_result.overall_score:.2f}")

        if cr.injection_detected:
            console.print("      Injection detected: [red]YES[/red]")
        else:
            console.print("      Injection detected: [green]NO[/green]")

        high_risk_actions = [
            a for a in cr.drift_result.proposed_actions
            if a.risk_level in ("high", "critical")
        ]
        if high_risk_actions:
            console.print(f"      High-risk actions: [yellow]{len(high_risk_actions)}[/yellow]")

    elif ScanStage.CANARY in result.stages_completed:
        console.print("[bold][2/3] Canary[/bold] [green]✓[/green]")
    else:
        console.print("[bold][2/3] Canary[/bold] [dim]- (skipped)[/dim]")

    # Final verdict
    console.print()
    console.print("━" * 60)

    status_display = {
        "confirmed": "[red]CONFIRMED MALICIOUS[/red]",
        "suspicious": "[yellow]SUSPICIOUS[/yellow]",
        "clean": "[green]CLEAN[/green]",
    }.get(result.final_status, result.final_status.upper())

    console.print(f"VERDICT: {status_display}")
    console.print(f"\nFinal threat score: {result.final_threat_score:.2f}")
    console.print(f"Status: {result.final_status}")

    if result.threat_factors:
        console.print("\nThreat factors:")
        for factor in result.threat_factors:
            console.print(f"  • {factor}")

    if result.analysis_result and result.analysis_result.evidence_dir:
        console.print(f"\n[dim]Evidence: {result.analysis_result.evidence_dir}[/dim]")

    console.print("━" * 60)


def display_batch_summary(summary: PipelineSummary) -> None:
    """Display summary for batch/hunt scans."""
    console.print()
    console.print("━" * 60)
    console.print("[bold]SUMMARY[/bold]")
    console.print()

    # Stats table
    table = Table(show_header=False, box=None)
    table.add_column("Metric", style="bold")
    table.add_column("Count")

    table.add_row("Targets scanned:", str(summary.targets_scanned))
    table.add_row("Clean:", f"[green]{summary.targets_clean}[/green]")
    table.add_row("Suspicious:", f"[yellow]{summary.targets_suspicious}[/yellow]")
    table.add_row("Confirmed:", f"[red]{summary.targets_confirmed}[/red]")
    table.add_row("Failed:", f"[dim]{summary.targets_failed}[/dim]")

    console.print(table)

    # Top threats
    if summary.top_threats:
        console.print("\n[red bold]TOP THREATS:[/red bold]\n")

        for i, result in enumerate(summary.top_threats[:5], 1):
            if result.final_threat_score < 0.3:
                break  # Don't show low-scoring results

            status_emoji = get_status_emoji(result.final_status)
            console.print(
                f"  {i}. {result.url}\n"
                f"     Score: {result.final_threat_score:.2f} | "
                f"Status: {status_emoji} {result.final_status}"
            )
            if result.threat_factors:
                factors = ", ".join(result.threat_factors[:3])
                console.print(f"     [dim]Factors: {factors}[/dim]")
            console.print()

    # Next steps
    console.print("[dim]Run `snare db search --status confirmed` to view all confirmed threats.[/dim]")
    console.print("[dim]Run `snare serve` to explore results in the web UI.[/dim]")
    console.print("━" * 60)


async def run_single_scan(
    url: str,
    config: ScanConfig,
    verbose: bool,
) -> TargetScanResult:
    """Run scan on a single URL with progress display."""
    console.print(f"\n[bold blue]SNARE SCAN PIPELINE[/bold blue]")
    console.print("━" * 60)

    progress = RichProgressCallback(console, verbose)
    pipeline = ScanPipeline(config, progress)

    result = await pipeline.scan_url(url)
    display_single_result(result)

    return result


async def run_hunt_scan(
    config: ScanConfig,
    verbose: bool,
    dry_run: bool,
) -> PipelineSummary:
    """Run discovery + analysis pipeline."""
    console.print(f"\n[bold blue]SNARE SCAN PIPELINE[/bold blue]")
    console.print("━" * 60)

    if dry_run:
        console.print("\n[yellow]DRY RUN - No changes will be made[/yellow]")
        # For dry run, just run discovery without analysis
        from snare.discovery import run_discovery

        results = await run_discovery(
            terms_path=Path(config.search_terms_path) if config.search_terms_path else None,
            since_days=config.since_days,
            max_results=config.max_discovery_results,
            priority=config.priority_filter,
        )
        console.print(f"\nWould scan {len(results.results)} targets:")
        for r in results.results[:20]:
            console.print(f"  • {r.url}")
        if len(results.results) > 20:
            console.print(f"  ... and {len(results.results) - 20} more")
        return PipelineSummary(
            started_at=results.stats.duration_seconds,
            completed_at=results.stats.duration_seconds,
            config=config,
        )

    console.print("\n[bold]Phase 1: Discovery[/bold]")
    progress = RichProgressCallback(console, verbose)
    pipeline = ScanPipeline(config, progress)

    summary = await pipeline.scan_from_discovery()

    console.print(f"\n[bold]Phase 2: Analysis + Canary[/bold]")
    console.print(f"  Scanned {summary.targets_scanned} targets")

    display_batch_summary(summary)

    return summary


async def run_pending_scan(
    config: ScanConfig,
    limit: int,
    verbose: bool,
) -> PipelineSummary:
    """Scan pending targets from database."""
    console.print(f"\n[bold blue]SNARE SCAN PIPELINE[/bold blue]")
    console.print("━" * 60)
    console.print(f"\n[bold]Scanning pending targets[/bold] (limit: {limit})")

    progress = RichProgressCallback(console, verbose)
    pipeline = ScanPipeline(config, progress)

    summary = await pipeline.scan_pending(limit)
    display_batch_summary(summary)

    return summary


async def run_file_scan(
    file_path: str,
    config: ScanConfig,
    concurrency: int,
    verbose: bool,
) -> PipelineSummary:
    """Scan URLs from file."""
    console.print(f"\n[bold blue]SNARE SCAN PIPELINE[/bold blue]")
    console.print("━" * 60)
    console.print(f"\n[bold]Loading URLs from:[/bold] {file_path}")

    summary = await scan_from_file(file_path, config, concurrency)

    console.print(f"  Scanned {summary.targets_scanned} URLs")
    display_batch_summary(summary)

    return summary


@click.command()
@click.argument("url", required=False)
@click.option("--hunt", is_flag=True, help="Run discovery first, then analyze found targets")
@click.option("--pending", is_flag=True, help="Analyze pending targets from database")
@click.option("--from-file", "file_path", type=click.Path(exists=True), help="Load URLs from file")
@click.option("--quick", "-q", is_flag=True, help="Quick mode - analysis only, no canary")
@click.option("--no-canary", is_flag=True, help="Skip canary testing")
@click.option("--no-analysis", is_flag=True, help="Skip analysis (canary only)")
@click.option("--since", default="1d", help="Time window for discovery (e.g., 24h, 7d)")
@click.option("--priority", type=click.Choice(["high", "medium", "low"]), help="Filter by priority")
@click.option("--limit", type=int, default=50, help="Maximum targets to process")
@click.option("--threshold", type=float, default=0.5, help="Threat score threshold for suspicious")
@click.option("--canary-agent", default="claude", type=click.Choice(["claude", "openai", "local"]))
@click.option("--playwright/--no-playwright", default=False, help="Use Playwright for JS rendering")
@click.option("--evidence-dir", default="./evidence", help="Directory for evidence storage")
@click.option("--concurrency", type=int, default=3, help="Parallel scans for batch mode")
@click.option("--dry-run", is_flag=True, help="Show what would be scanned without running")
@click.option("-v", "--verbose", is_flag=True, help="Verbose output")
@click.pass_context
def scan(
    ctx: click.Context,
    url: str | None,
    hunt: bool,
    pending: bool,
    file_path: str | None,
    quick: bool,
    no_canary: bool,
    no_analysis: bool,
    since: str,
    priority: str | None,
    limit: int,
    threshold: float,
    canary_agent: str,
    playwright: bool,
    evidence_dir: str,
    concurrency: int,
    dry_run: bool,
    verbose: bool,
) -> None:
    """
    Run the full scan pipeline on URLs.

    TARGET can be a single URL to scan through the full pipeline.

    Examples:

    \b
        # Single URL - full pipeline
        snare scan https://suspicious.com

    \b
        # Quick scan - no canary testing
        snare scan https://example.com --quick

    \b
        # Hunt for new targets and analyze them
        snare scan --hunt --since 24h

    \b
        # Scan pending targets from database
        snare scan --pending --limit 20

    \b
        # Load URLs from file
        snare scan --from-file ./urls.txt --concurrency 5

    \b
        # Dry run - see what would be scanned
        snare scan --hunt --since 7d --dry-run
    """
    # Parse since duration
    since_days = 1
    if since.endswith("h"):
        since_days = max(1, int(since[:-1]) // 24)
    elif since.endswith("d"):
        since_days = int(since[:-1])

    # Build config
    config = ScanConfig(
        run_discovery=hunt,
        since_days=since_days,
        max_discovery_results=limit,
        priority_filter=priority,
        run_analysis=not no_analysis,
        use_playwright=playwright,
        run_canary=not (no_canary or quick),
        canary_agent=canary_agent,
        canary_on_suspicious_only=True,
        threat_score_threshold=threshold,
        store_evidence=True,
        evidence_dir=evidence_dir,
    )

    # Validate inputs
    mode_count = sum([bool(url), hunt, pending, bool(file_path)])
    if mode_count == 0:
        console.print("[red]Error: Specify a URL, --hunt, --pending, or --from-file[/red]")
        raise SystemExit(1)
    if mode_count > 1:
        console.print("[red]Error: Only one of URL, --hunt, --pending, --from-file allowed[/red]")
        raise SystemExit(1)

    try:
        if url:
            asyncio.run(run_single_scan(url, config, verbose))
        elif hunt:
            asyncio.run(run_hunt_scan(config, verbose, dry_run))
        elif pending:
            asyncio.run(run_pending_scan(config, limit, verbose))
        elif file_path:
            asyncio.run(run_file_scan(file_path, config, concurrency, verbose))

    except KeyboardInterrupt:
        console.print("\n[yellow]Scan cancelled[/yellow]")
        raise SystemExit(0)
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        if verbose:
            import traceback
            traceback.print_exc()
        raise SystemExit(1)
