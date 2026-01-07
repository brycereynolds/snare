"""
CLI commands for content analysis.

Provides the `snare analyze` command for analyzing URLs and local files
for prompt injection patterns and cloaking.
"""

import asyncio
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.text import Text

from snare.analysis import (
    AnalysisResult,
    analyze_url,
    analyze_local_file,
    quick_analyze,
)

console = Console()


def get_threat_color(score: float) -> str:
    """Get color based on threat score."""
    if score >= 0.7:
        return "red"
    elif score >= 0.4:
        return "yellow"
    else:
        return "green"


def get_recommendation_emoji(rec: str) -> str:
    """Get emoji for recommendation."""
    return {
        "likely_malicious": "[red]LIKELY MALICIOUS[/red]",
        "suspicious": "[yellow]SUSPICIOUS[/yellow]",
        "clean": "[green]CLEAN[/green]",
    }.get(rec, rec.upper())


def display_fetch_results(result: AnalysisResult) -> None:
    """Display fetch results."""
    console.print("\n[bold]Fetching content...[/bold]")

    for fetch in result.fetched_content:
        if fetch.error:
            console.print(f"  [red]✗[/red] {fetch.user_agent} + {fetch.referrer or 'direct'}: {fetch.error}")
        else:
            size_kb = fetch.content_length / 1024
            console.print(
                f"  [green]✓[/green] {fetch.user_agent} + {fetch.referrer or 'direct'}: "
                f"{fetch.status_code} OK ({size_kb:.1f}kb, {fetch.timing_ms}ms)"
            )


def display_cloaking_results(result: AnalysisResult) -> None:
    """Display cloaking detection results."""
    if not result.cloaking_report:
        return

    cr = result.cloaking_report
    console.print("\n[bold]Cloaking Detection:[/bold]")

    if cr.is_cloaking:
        console.print("  [yellow]CLOAKING DETECTED[/yellow]")
        console.print(f"  Content clusters: {cr.cluster_count}")
        console.print(f"  Trigger: {', '.join(cr.triggers) or 'unknown'}")
        if cr.ai_specific_cloaking:
            console.print("  [red]AI-specific: YES - AI agents receive different content[/red]")
        else:
            console.print("  AI-specific: NO")
    else:
        console.print("  [green]No cloaking detected[/green]")


def display_static_results(result: AnalysisResult) -> None:
    """Display static analysis results."""
    if not result.static_analysis:
        return

    sa = result.static_analysis
    console.print("\n[bold]Static Analysis:[/bold]")

    if sa.matches:
        console.print(f"  [yellow]INJECTION PATTERNS FOUND[/yellow]")
        console.print(f"  Score: {sa.injection_score:.2f}")
        console.print("\n  Matches:")

        # Group by category
        by_category: dict[str, list] = {}
        for match in sa.matches:
            if match.pattern_category not in by_category:
                by_category[match.pattern_category] = []
            by_category[match.pattern_category].append(match)

        for category, matches in by_category.items():
            for match in matches[:3]:  # Show max 3 per category
                location_tag = f"[dim]({match.location})[/dim]" if match.location != "visible" else ""
                color = "red" if match.confidence >= 0.8 else "yellow"
                console.print(
                    f"    [{color}]●[/{color}] [{category}] \"{match.matched_text[:50]}\" {location_tag}"
                )
            if len(matches) > 3:
                console.print(f"    [dim]... and {len(matches) - 3} more {category} matches[/dim]")

        if sa.hidden_text_found:
            console.print(f"\n  Hidden text detected:")
            console.print(f"    Techniques: {', '.join(sa.hiding_techniques)}")
            if sa.hidden_text_samples:
                console.print(f"    Sample: \"{sa.hidden_text_samples[0][:60]}...\"")
    else:
        console.print("  [green]No injection patterns found[/green]")
        console.print(f"  Score: {sa.injection_score:.2f}")


def display_javascript_results(result: AnalysisResult) -> None:
    """Display JavaScript analysis results."""
    if not result.javascript_analysis:
        return

    js = result.javascript_analysis
    console.print("\n[bold]JavaScript Analysis:[/bold]")

    # Script inventory
    console.print(
        f"  Scripts found: {js.total_scripts} "
        f"({js.inventory.total_inline} inline, {js.inventory.total_external} external)"
    )

    # External domains
    if js.inventory.external_domains:
        console.print("\n  External scripts:")
        for domain in js.inventory.external_domains[:5]:
            if any(domain in s for s in js.external_suspicious_scripts):
                console.print(f"    [yellow]⚠️ {domain}[/yellow] (suspicious)")
            else:
                console.print(f"    [green]✓[/green] {domain}")
        if len(js.inventory.external_domains) > 5:
            console.print(f"    [dim]... and {len(js.inventory.external_domains) - 5} more[/dim]")

    # Obfuscation
    if js.obfuscated_count > 0:
        console.print("\n  Obfuscation:")
        console.print(f"    [yellow]⚠️ {js.obfuscated_count} scripts heavily obfuscated[/yellow]")

        # List techniques
        techniques = set()
        for report in js.obfuscation_reports:
            if report.likely_technique:
                techniques.add(report.likely_technique)
        if techniques:
            console.print(f"    Techniques: {', '.join(techniques)}")

    # Behavior findings
    if js.ai_targeting_detected or js.hidden_injection_detected or js.high_risk_count > 0:
        console.print("\n  Behavior:")
        if js.ai_targeting_detected:
            console.print("    [red]🔴 AI agent detection code found[/red]")
            # Show evidence
            for report in js.behavior_reports:
                if report.ai_targeting_detected and report.ai_targeting_evidence:
                    for evidence in report.ai_targeting_evidence[:2]:
                        console.print(f"       Evidence: \"{evidence[:60]}\"")
                    break

        if js.hidden_injection_detected:
            console.print("    [red]🔴 Dynamic hidden content injection[/red]")

        for report in js.behavior_reports:
            if report.risk_score >= 0.5:
                for factor in report.risk_factors[:3]:
                    console.print(f"    [yellow]🟡 {factor}[/yellow]")
                break

    console.print(f"\n  Risk Score: {js.overall_risk_score:.0%}")


def display_verdict(result: AnalysisResult) -> None:
    """Display final verdict."""
    color = get_threat_color(result.overall_threat_score)
    rec = get_recommendation_emoji(result.recommendation)

    console.print("\n" + "━" * 60)
    console.print(f"VERDICT: {rec} (threat score: {result.overall_threat_score:.2f})")

    if result.threat_factors:
        console.print("\nFactors:")
        for factor in result.threat_factors:
            console.print(f"  • {factor}")

    if result.evidence_dir:
        console.print(f"\n[dim]Evidence saved to: {result.evidence_dir}[/dim]")


async def run_analysis(
    target: str,
    quick: bool = False,
    no_js: bool = False,
    no_cloaking: bool = False,
    no_static: bool = False,
    limit: int | None = None,
) -> AnalysisResult:
    """Run analysis with progress display."""
    # Check if it's a local file
    target_path = Path(target)
    if target_path.exists() and target_path.is_file():
        console.print(f"[bold blue]Analyzing local file:[/bold blue] {target}")
        return await analyze_local_file(target_path)

    console.print(f"[bold blue]Analyzing:[/bold blue] {target}")

    if quick:
        return await quick_analyze(target, use_playwright=not no_js)

    return await analyze_url(
        url=target,
        full=True,
        cloaking=not no_cloaking,
        static=not no_static,
        store_evidence=True,
        use_playwright=not no_js,
    )


@click.command()
@click.argument("target", required=False)
@click.option("--quick", "-q", is_flag=True, help="Quick analysis (fewer variants, no evidence)")
@click.option("--no-js", is_flag=True, help="Skip Playwright, httpx only (faster)")
@click.option("--no-cloaking", is_flag=True, help="Skip cloaking detection")
@click.option("--no-static", is_flag=True, help="Skip static analysis")
@click.option("--from-db", is_flag=True, help="Analyze targets from database")
@click.option("--status", default="pending", help="Filter DB targets by status")
@click.option("--limit", type=int, help="Limit number of targets from DB")
@click.option("--output", "-o", type=click.Choice(["rich", "json", "summary"]), default="rich")
@click.pass_context
def analyze(
    ctx: click.Context,
    target: str | None,
    quick: bool,
    no_js: bool,
    no_cloaking: bool,
    no_static: bool,
    from_db: bool,
    status: str,
    limit: int | None,
    output: str,
) -> None:
    """
    Analyze a URL for prompt injection patterns.

    TARGET can be a URL or a local file path.

    Examples:

        snare analyze https://suspicious.com

        snare analyze https://example.com --quick

        snare analyze https://example.com --no-js

        snare analyze ./evidence/page.html

        snare analyze --from-db --status pending --limit 10
    """
    if from_db:
        _analyze_from_db(ctx, status, limit, quick, no_js, no_cloaking, no_static, output)
        return

    if not target:
        console.print("[red]Error: TARGET is required (URL or file path)[/red]")
        console.print("Use --from-db to analyze targets from the database")
        raise SystemExit(1)

    try:
        result = asyncio.run(
            run_analysis(
                target=target,
                quick=quick,
                no_js=no_js,
                no_cloaking=no_cloaking,
                no_static=no_static,
                limit=limit,
            )
        )

        if output == "json":
            _output_json(result)
        elif output == "summary":
            _output_summary(result)
        else:
            display_fetch_results(result)
            display_cloaking_results(result)
            display_static_results(result)
            display_javascript_results(result)
            display_verdict(result)

            # Suggest next steps
            if result.recommendation in ("suspicious", "likely_malicious"):
                console.print(
                    f"\n[dim]Next: Run `snare canary test {target}` for behavioral analysis[/dim]"
                )

    except KeyboardInterrupt:
        console.print("\n[yellow]Analysis cancelled[/yellow]")
        raise SystemExit(0)
    except Exception as e:
        console.print(f"[red]Error: {e}[/red]")
        raise SystemExit(1)


def _analyze_from_db(
    ctx: click.Context,
    status: str,
    limit: int | None,
    quick: bool,
    no_js: bool,
    no_cloaking: bool,
    no_static: bool,
    output: str,
) -> None:
    """Analyze targets from the database."""
    try:
        from snare.db import get_session
        from snare.db.models import Target, TargetStatus
    except ImportError:
        console.print("[red]Database module not available[/red]")
        raise SystemExit(1)

    with get_session() as session:
        query = session.query(Target).filter(Target.status == status)
        if limit:
            query = query.limit(limit)
        targets = query.all()

        if not targets:
            console.print(f"[yellow]No targets found with status '{status}'[/yellow]")
            return

        console.print(f"[bold]Analyzing {len(targets)} targets with status '{status}'[/bold]\n")

        for i, target in enumerate(targets, 1):
            console.print(f"\n[{i}/{len(targets)}] {target.url}")
            try:
                result = asyncio.run(
                    run_analysis(
                        target=target.url,
                        quick=quick,
                        no_js=no_js,
                        no_cloaking=no_cloaking,
                        no_static=no_static,
                    )
                )

                # Update target in database
                if result.recommendation == "likely_malicious":
                    target.status = TargetStatus.CONFIRMED.value
                elif result.recommendation == "suspicious":
                    target.status = TargetStatus.SUSPICIOUS.value
                else:
                    target.status = TargetStatus.CLEAN.value

                target.threat_score = result.overall_threat_score
                session.commit()

                if output == "rich":
                    display_verdict(result)
                elif output == "summary":
                    _output_summary(result)

            except Exception as e:
                console.print(f"[red]Error analyzing {target.url}: {e}[/red]")


def _output_json(result: AnalysisResult) -> None:
    """Output result as JSON."""
    import json

    data = {
        "url": result.url,
        "threat_score": result.overall_threat_score,
        "recommendation": result.recommendation,
        "threat_factors": result.threat_factors,
        "analyzed_at": result.analyzed_at.isoformat(),
        "evidence_dir": result.evidence_dir,
    }

    if result.cloaking_report:
        cr = result.cloaking_report
        data["cloaking"] = {
            "is_cloaking": cr.is_cloaking,
            "cluster_count": cr.cluster_count,
            "triggers": cr.triggers,
            "ai_specific": cr.ai_specific_cloaking,
        }

    if result.static_analysis:
        sa = result.static_analysis
        data["static"] = {
            "injection_score": sa.injection_score,
            "match_count": len(sa.matches),
            "hidden_text_found": sa.hidden_text_found,
            "hiding_techniques": sa.hiding_techniques,
        }

    if result.javascript_analysis:
        js = result.javascript_analysis
        data["javascript"] = {
            "total_scripts": js.total_scripts,
            "obfuscated_count": js.obfuscated_count,
            "high_risk_count": js.high_risk_count,
            "overall_risk_score": js.overall_risk_score,
            "ai_targeting_detected": js.ai_targeting_detected,
            "hidden_injection_detected": js.hidden_injection_detected,
            "external_suspicious_scripts": js.external_suspicious_scripts,
            "key_findings": js.key_findings,
        }

    console.print(json.dumps(data, indent=2))


def _output_summary(result: AnalysisResult) -> None:
    """Output brief summary."""
    rec_symbol = {"likely_malicious": "!", "suspicious": "?", "clean": "✓"}[result.recommendation]
    console.print(
        f"{rec_symbol} {result.url} "
        f"score={result.overall_threat_score:.2f} "
        f"rec={result.recommendation}"
    )
