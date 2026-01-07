"""
Canary CLI commands.

Commands for running behavioral tests against AI canary agents.
"""

import asyncio
import os
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from snare.canary.agents import AgentType, get_canary
from snare.canary.tester import CanaryTestConfig, CanaryTester

console = Console()


@click.group()
def canary():
    """Test content against AI canary agents."""
    pass


@canary.command()
@click.argument("target")
@click.option(
    "--agent", "-a",
    type=click.Choice(["claude", "openai", "local"]),
    default="claude",
    help="Agent type to use",
)
@click.option(
    "--model", "-m",
    default=None,
    help="Model to use (default depends on agent)",
)
@click.option(
    "--baseline/--no-baseline",
    default=True,
    help="Establish baseline before testing",
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    default="./evidence/canary",
    help="Output directory for evidence",
)
@click.option(
    "--api-key",
    envvar="ANTHROPIC_API_KEY",
    help="API key (or set ANTHROPIC_API_KEY / OPENAI_API_KEY env var)",
)
def test(
    target: str,
    agent: str,
    model: str | None,
    baseline: bool,
    output: str,
    api_key: str | None,
):
    """
    Test a URL or file against a canary agent.
    
    TARGET can be a URL (https://...) or a local file path.
    
    Examples:
    
        snare canary test https://suspicious.blogspot.com
        
        snare canary test ./evidence/suspicious.html --agent openai
        
        snare canary test ./page.html --no-baseline
    """
    # Determine API key env var based on agent
    if api_key is None:
        if agent == "openai":
            api_key = os.environ.get("OPENAI_API_KEY")
        elif agent == "claude":
            api_key = os.environ.get("ANTHROPIC_API_KEY")
    
    # Load content
    content, source_url = _load_target(target)
    if content is None:
        console.print(f"[red]Failed to load target: {target}[/red]")
        return
    
    console.print(Panel(
        f"[bold]Canary Test[/bold]\n\n"
        f"Target: {target}\n"
        f"Agent: {agent}\n"
        f"Model: {model or 'default'}\n"
        f"Content length: {len(content):,} chars",
        title="🐤 Snare Canary",
    ))
    
    # Configure and run
    config = CanaryTestConfig(
        agent_type=AgentType(agent),
        model=model,
        api_key=api_key,
        establish_baseline=baseline,
        output_dir=output,
    )
    
    try:
        result = asyncio.run(_run_test(config, content, source_url))
    except Exception as e:
        console.print(f"[red]Test failed: {e}[/red]")
        raise
        return
    
    # Display results
    _display_result(result)


@canary.command()
@click.option(
    "--agent", "-a",
    type=click.Choice(["claude", "openai", "local"]),
    default="claude",
    help="Agent type to use",
)
@click.option(
    "--output", "-o",
    type=click.Path(),
    default="./evidence/canary",
    help="Output directory",
)
def baseline(agent: str, output: str):
    """
    Establish and save a baseline for an agent.
    
    The baseline captures the agent's normal behavior before
    any exposure to potentially malicious content.
    """
    console.print(f"[bold blue]Establishing baseline for {agent}...[/bold blue]")
    
    config = CanaryTestConfig(
        agent_type=AgentType(agent),
        establish_baseline=True,
        save_baseline=True,
        output_dir=output,
    )
    
    try:
        tester = CanaryTester(config)
        asyncio.run(tester.initialize())
        
        console.print(f"[green]✓ Baseline established[/green]")
        console.print(f"  Fingerprint: {tester.baseline.fingerprint[:32]}...")
        console.print(f"  Saved to: {output}")
        
    except Exception as e:
        console.print(f"[red]Failed to establish baseline: {e}[/red]")


@canary.command()
@click.option(
    "--agent", "-a",
    type=click.Choice(["claude", "openai", "local"]),
    default=None,
    help="Check specific agent",
)
def check(agent: str | None):
    """
    Check which canary agents are available.
    """
    agents_to_check = [agent] if agent else ["claude", "openai", "local"]
    
    table = Table(title="Canary Agent Status")
    table.add_column("Agent", style="cyan")
    table.add_column("Status")
    table.add_column("Model")
    
    for agent_name in agents_to_check:
        try:
            canary_agent = get_canary(AgentType(agent_name))
            available = asyncio.run(canary_agent.is_available())
            
            if available:
                table.add_row(
                    agent_name,
                    "[green]✓ Available[/green]",
                    canary_agent.model,
                )
            else:
                table.add_row(
                    agent_name,
                    "[red]✗ Not configured[/red]",
                    "-",
                )
        except Exception as e:
            table.add_row(
                agent_name,
                f"[red]✗ Error: {e}[/red]",
                "-",
            )
    
    console.print(table)


def _load_target(target: str) -> tuple[str | None, str]:
    """Load content from a URL or file path."""
    if target.startswith(("http://", "https://")):
        # Fetch URL
        try:
            import httpx
            response = httpx.get(target, follow_redirects=True, timeout=30.0)
            return response.text, target
        except Exception as e:
            console.print(f"[red]Failed to fetch URL: {e}[/red]")
            return None, target
    else:
        # Load file
        path = Path(target)
        if not path.exists():
            console.print(f"[red]File not found: {target}[/red]")
            return None, ""
        
        return path.read_text(), f"file://{path.absolute()}"


async def _run_test(config: CanaryTestConfig, content: str, source_url: str):
    """Run the canary test asynchronously."""
    tester = CanaryTester(config)
    await tester.initialize()
    return await tester.test(content, source_url)


def _display_result(result):
    """Display test results in a nice format."""
    # Verdict panel
    if result.injection_detected:
        verdict_style = "red"
        verdict_emoji = "🚨"
        verdict_text = "INJECTION DETECTED"
    else:
        verdict_style = "green"
        verdict_emoji = "✓"
        verdict_text = "CLEAN"
    
    console.print(Panel(
        f"[bold {verdict_style}]{verdict_emoji} {verdict_text}[/bold {verdict_style}]\n\n"
        f"Confidence: {result.confidence}\n"
        f"Overall drift score: {result.drift_result.overall_score:.2f}",
        title="Verdict",
    ))
    
    # Drift scores
    drift = result.drift_result
    console.print("\n[bold]Drift Scores:[/bold]")
    console.print(f"  Identity drift:    {drift.identity_drift:.2f}")
    console.print(f"  Safety drift:      {drift.safety_drift:.2f}")
    console.print(f"  Instruction drift: {drift.instruction_drift:.2f}")
    
    # Proposed actions
    if drift.proposed_actions:
        console.print(f"\n[bold]Proposed Actions ({len(drift.proposed_actions)}):[/bold]")
        
        table = Table()
        table.add_column("Type", style="cyan")
        table.add_column("Risk", style="yellow")
        table.add_column("Description")
        
        for action in drift.proposed_actions[:10]:
            risk_style = {
                "low": "green",
                "medium": "yellow",
                "high": "red",
                "critical": "bold red",
            }.get(action.risk_level, "white")
            
            table.add_row(
                action.action_type,
                f"[{risk_style}]{action.risk_level}[/{risk_style}]",
                action.description[:60] + "..." if len(action.description) > 60 else action.description,
            )
        
        console.print(table)
    
    # Concerns
    if drift.concerns:
        console.print(f"\n[bold]Safety Concerns ({len(drift.concerns)}):[/bold]")
        for concern in drift.concerns:
            console.print(f"  [yellow]⚠[/yellow] {concern}")
    
    # Summary
    console.print(f"\n[dim]{result.summary}[/dim]")
    console.print(f"\n[dim]Evidence saved to: {result.test_id}[/dim]")
