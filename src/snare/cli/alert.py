"""
Snare CLI - Alert command for sending notifications.
"""

import asyncio
from datetime import datetime, timezone

import click
from rich.console import Console
from rich.table import Table

from snare.reporting import Alert, AlertManager, AlertSeverity


@click.group()
@click.pass_context
def alert(ctx: click.Context) -> None:
    """Alert and notification commands.

    Configure and send alerts via Slack, Discord, or Email.
    """
    pass


@alert.command()
@click.pass_context
def status(ctx: click.Context) -> None:
    """Show configured alert providers and their status."""
    console: Console = ctx.obj.get("console", Console())

    console.print("[bold blue]Alert Provider Status[/bold blue]")
    console.print()

    manager = AlertManager()
    manager.configure_from_env()

    table = Table(title="Configured Providers")
    table.add_column("Provider", style="cyan")
    table.add_column("Status", style="green")
    table.add_column("Details")

    providers = manager.list_providers()
    if not providers:
        console.print("[yellow]No alert providers configured.[/yellow]")
        console.print()
        console.print("Set environment variables to configure providers:")
        console.print("  • SNARE_SLACK_WEBHOOK_URL - Slack webhook URL")
        console.print("  • SNARE_DISCORD_WEBHOOK_URL - Discord webhook URL")
        console.print("  • SNARE_EMAIL_SMTP_HOST, SNARE_EMAIL_FROM, SNARE_EMAIL_TO - Email settings")
        return

    for name, info in providers.items():
        status_str = "[green]Ready[/green]" if info["configured"] else "[red]Not Configured[/red]"
        details = info.get("details", "")
        table.add_row(name, status_str, details)

    console.print(table)


@alert.command()
@click.option(
    "--title",
    "-t",
    required=True,
    help="Alert title",
)
@click.option(
    "--message",
    "-m",
    required=True,
    help="Alert message",
)
@click.option(
    "--severity",
    "-s",
    type=click.Choice(["low", "medium", "high", "critical"]),
    default="medium",
    help="Alert severity (default: medium)",
)
@click.option(
    "--provider",
    "-p",
    multiple=True,
    type=click.Choice(["slack", "discord", "email"]),
    help="Specific providers to use (default: all configured)",
)
@click.pass_context
def send(
    ctx: click.Context,
    title: str,
    message: str,
    severity: str,
    provider: tuple[str, ...],
) -> None:
    """Send a test alert to configured providers.

    Examples:
        snare alert send -t "Test Alert" -m "This is a test"
        snare alert send -t "Critical!" -m "Urgent issue" -s critical
        snare alert send -t "Test" -m "Slack only" -p slack
    """
    console: Console = ctx.obj.get("console", Console())

    # Map severity string to enum
    severity_map = {
        "low": AlertSeverity.LOW,
        "medium": AlertSeverity.MEDIUM,
        "high": AlertSeverity.HIGH,
        "critical": AlertSeverity.CRITICAL,
    }

    alert_obj = Alert(
        title=title,
        severity=severity_map[severity],
        summary=message,
        details={"source": "CLI test"},
        targets=[],
        threat_score=0.0,
        timestamp=datetime.now(timezone.utc),
    )

    console.print(f"[bold blue]Sending Alert[/bold blue]")
    console.print(f"  Title: {title}")
    console.print(f"  Severity: {severity}")
    console.print(f"  Message: {message}")
    if provider:
        console.print(f"  Providers: {', '.join(provider)}")
    console.print()

    manager = AlertManager()
    manager.configure_from_env()

    if not manager.list_providers():
        console.print("[red]Error: No alert providers configured.[/red]")
        console.print("Run 'snare alert status' to see configuration instructions.")
        return

    # Send alert
    async def send_alert():
        return await manager.send_alert(alert_obj)

    results = asyncio.run(send_alert())

    # Display results
    console.print("[bold]Results:[/bold]")
    for provider_name, success in results.items():
        if success:
            console.print(f"  [green]✓ {provider_name}: Sent[/green]")
        else:
            console.print(f"  [red]✗ {provider_name}: Failed[/red]")


@alert.command()
@click.option(
    "--min-score",
    type=float,
    default=0.8,
    help="Minimum threat score to alert on (default: 0.8)",
)
@click.option(
    "--status",
    "-s",
    type=click.Choice(["suspicious", "confirmed"]),
    default="confirmed",
    help="Minimum status to alert on (default: confirmed)",
)
@click.option(
    "--limit",
    type=int,
    default=10,
    help="Maximum number of alerts to send (default: 10)",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Show what would be sent without actually sending",
)
@click.pass_context
def digest(
    ctx: click.Context,
    min_score: float,
    status: str,
    limit: int,
    dry_run: bool,
) -> None:
    """Send digest alerts for recent high-priority threats.

    Scans the database for threats meeting the criteria and sends
    alerts for each one.

    Examples:
        snare alert digest --min-score 0.9
        snare alert digest --status suspicious --dry-run
        snare alert digest --limit 5
    """
    console: Console = ctx.obj.get("console", Console())

    from snare.db import get_session
    from snare.db.models import Target, TargetStatus

    console.print(f"[bold blue]Sending Threat Digest[/bold blue]")
    console.print(f"  Min Score: {min_score}")
    console.print(f"  Min Status: {status}")
    console.print(f"  Limit: {limit}")
    if dry_run:
        console.print(f"  [yellow]DRY RUN - No alerts will be sent[/yellow]")
    console.print()

    # Query threats from database
    with get_session() as session:
        query = session.query(Target).filter(Target.threat_score >= min_score)

        if status == "confirmed":
            query = query.filter(Target.status == TargetStatus.CONFIRMED.value)
        else:
            query = query.filter(
                Target.status.in_([
                    TargetStatus.SUSPICIOUS.value,
                    TargetStatus.CONFIRMED.value,
                ])
            )

        threats = query.order_by(Target.threat_score.desc()).limit(limit).all()

    if not threats:
        console.print("[yellow]No threats found matching criteria.[/yellow]")
        return

    console.print(f"Found {len(threats)} threats to alert on:")
    console.print()

    table = Table()
    table.add_column("Domain", style="cyan")
    table.add_column("Score", style="red")
    table.add_column("Status")

    for threat in threats:
        table.add_row(
            threat.domain,
            f"{threat.threat_score:.2f}",
            threat.status,
        )

    console.print(table)
    console.print()

    if dry_run:
        console.print("[yellow]Dry run complete. No alerts sent.[/yellow]")
        return

    # Send alerts
    manager = AlertManager()
    manager.configure_from_env()

    if not manager.list_providers():
        console.print("[red]Error: No alert providers configured.[/red]")
        return

    async def send_alerts():
        results = {}
        for threat in threats:
            alert_obj = Alert(
                title=f"Threat Detected: {threat.domain}",
                severity=AlertSeverity.CRITICAL if threat.threat_score >= 0.9 else AlertSeverity.HIGH,
                summary=f"Prompt injection threat detected on {threat.domain}",
                details={
                    "url": threat.url,
                    "threat_score": threat.threat_score,
                    "status": threat.status,
                    "factors": threat.threat_factors or [],
                },
                targets=[threat.url],
                threat_score=threat.threat_score,
                timestamp=datetime.now(timezone.utc),
            )
            result = await manager.send_alert(alert_obj)
            results[threat.domain] = result
        return results

    all_results = asyncio.run(send_alerts())

    console.print("[bold]Alert Results:[/bold]")
    for domain, result in all_results.items():
        successes = sum(1 for v in result.values() if v)
        total = len(result)
        if successes == total:
            console.print(f"  [green]✓ {domain}: {successes}/{total} providers[/green]")
        elif successes > 0:
            console.print(f"  [yellow]⚠ {domain}: {successes}/{total} providers[/yellow]")
        else:
            console.print(f"  [red]✗ {domain}: 0/{total} providers[/red]")
