"""
JavaScript Analysis Module for Snare.

Provides deep JavaScript inspection, deobfuscation, and behavior tracking
to detect prompt injection attacks hidden in scripts.

Components:
- extractor: Extract all JavaScript from HTML
- obfuscation: Detect obfuscation techniques
- deobfuscate: Attempt to deobfuscate code
- behavior: Analyze script behavior for threats
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone

import structlog

from snare.analysis.javascript.behavior import (
    BehaviorReport,
    analyze_behavior,
    get_behavior_summary,
)
from snare.analysis.javascript.deobfuscate import (
    DeobfuscationResult,
    Deobfuscator,
    attempt_deobfuscation,
)
from snare.analysis.javascript.extractor import (
    ExtractedScript,
    ScriptInventory,
    ScriptSource,
    extract_scripts,
    get_script_statistics,
)
from snare.analysis.javascript.obfuscation import (
    ObfuscationIndicator,
    ObfuscationReport,
    analyze_obfuscation,
    get_obfuscation_summary,
    is_likely_minified,
)

logger = structlog.get_logger()

__all__ = [
    # Main pipeline
    "analyze_javascript",
    "JavaScriptAnalysisResult",
    # Extractor
    "ExtractedScript",
    "ScriptInventory",
    "ScriptSource",
    "extract_scripts",
    "get_script_statistics",
    # Obfuscation
    "ObfuscationReport",
    "ObfuscationIndicator",
    "analyze_obfuscation",
    "get_obfuscation_summary",
    "is_likely_minified",
    # Deobfuscation
    "DeobfuscationResult",
    "Deobfuscator",
    "attempt_deobfuscation",
    # Behavior
    "BehaviorReport",
    "analyze_behavior",
    "get_behavior_summary",
]


@dataclass
class JavaScriptAnalysisResult:
    """Complete JavaScript analysis result for a page."""

    url: str
    inventory: ScriptInventory
    obfuscation_reports: list[ObfuscationReport] = field(default_factory=list)
    behavior_reports: list[BehaviorReport] = field(default_factory=list)

    # Aggregate scores
    total_scripts: int = 0
    obfuscated_count: int = 0
    high_risk_count: int = 0
    overall_risk_score: float = 0.0

    # Key findings
    ai_targeting_detected: bool = False
    hidden_injection_detected: bool = False
    external_suspicious_scripts: list[str] = field(default_factory=list)
    key_findings: list[str] = field(default_factory=list)

    analyzed_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


async def analyze_javascript(
    html: str,
    base_url: str,
    fetch_external: bool = True,
    attempt_deobfuscation: bool = True,
) -> JavaScriptAnalysisResult:
    """
    Full JavaScript analysis pipeline.

    Args:
        html: HTML content to analyze
        base_url: Base URL for resolving external scripts
        fetch_external: Whether to fetch external scripts
        attempt_deobfuscation: Whether to attempt deobfuscation

    Returns:
        JavaScriptAnalysisResult with comprehensive findings
    """
    logger.info("js_analysis_starting", url=base_url)

    # 1. Extract all scripts
    inventory = await extract_scripts(
        html=html,
        base_url=base_url,
        fetch_external=fetch_external,
    )

    result = JavaScriptAnalysisResult(
        url=base_url,
        inventory=inventory,
        total_scripts=len(inventory.scripts),
    )

    if not inventory.scripts:
        logger.info("js_analysis_complete", url=base_url, scripts=0)
        return result

    # 2. Analyze each script
    deobfuscator = Deobfuscator()
    obfuscated_count = 0
    high_risk_count = 0
    ai_targeting_any = False
    hidden_injection_any = False
    suspicious_external = []
    all_findings = []

    for script in inventory.scripts:
        if not script.content or len(script.content.strip()) < 10:
            continue

        # Analyze obfuscation
        obfuscation_report = analyze_obfuscation(script.content)
        result.obfuscation_reports.append(obfuscation_report)

        if obfuscation_report.is_obfuscated:
            obfuscated_count += 1

        # Attempt deobfuscation if needed
        deobfuscated_content = None
        if attempt_deobfuscation and obfuscation_report.is_obfuscated:
            deob_result = deobfuscator.deobfuscate(script.content)
            if deob_result.success:
                deobfuscated_content = deob_result.deobfuscated
                obfuscation_report.deobfuscation_attempted = True
                obfuscation_report.deobfuscated_content = deobfuscated_content

        # Analyze behavior
        behavior_report = analyze_behavior(
            script=script.content,
            deobfuscated=deobfuscated_content,
        )
        result.behavior_reports.append(behavior_report)

        # Track high-risk scripts
        if behavior_report.risk_score >= 0.5:
            high_risk_count += 1

        # Track AI targeting
        if behavior_report.ai_targeting_detected:
            ai_targeting_any = True
            all_findings.append(f"AI targeting in {script.source.value} script")
            for evidence in behavior_report.ai_targeting_evidence[:2]:
                all_findings.append(f"  Evidence: {evidence[:80]}")

        # Track hidden injection
        if behavior_report.hidden_text_injection:
            hidden_injection_any = True
            all_findings.append(f"Hidden text injection in {script.source.value} script")

        # Track suspicious external scripts
        if script.source == ScriptSource.EXTERNAL and script.url:
            if obfuscation_report.obfuscation_score >= 0.5:
                suspicious_external.append(script.url)
                all_findings.append(f"Heavily obfuscated external script: {script.url}")
            elif behavior_report.risk_score >= 0.5:
                suspicious_external.append(script.url)
                all_findings.append(f"High-risk external script: {script.url}")

    # Calculate overall risk score
    overall_risk = calculate_js_risk_score(
        result.obfuscation_reports,
        result.behavior_reports,
    )

    result.obfuscated_count = obfuscated_count
    result.high_risk_count = high_risk_count
    result.overall_risk_score = overall_risk
    result.ai_targeting_detected = ai_targeting_any
    result.hidden_injection_detected = hidden_injection_any
    result.external_suspicious_scripts = suspicious_external
    result.key_findings = all_findings[:20]  # Limit findings

    logger.info(
        "js_analysis_complete",
        url=base_url,
        scripts=result.total_scripts,
        obfuscated=obfuscated_count,
        high_risk=high_risk_count,
        overall_risk=overall_risk,
        ai_targeting=ai_targeting_any,
    )

    return result


def calculate_js_risk_score(
    obfuscation_reports: list[ObfuscationReport],
    behavior_reports: list[BehaviorReport],
) -> float:
    """
    Calculate overall JavaScript risk score.

    Scoring:
    - Heavy obfuscation: +0.3
    - AI targeting detected: +0.4
    - Dynamic script injection: +0.2
    - Bot detection code: +0.2
    - External scripts from suspicious domains: +0.2
    - eval() usage: +0.1

    Args:
        obfuscation_reports: List of obfuscation reports
        behavior_reports: List of behavior reports

    Returns:
        Risk score between 0 and 1
    """
    if not obfuscation_reports and not behavior_reports:
        return 0.0

    score = 0.0

    # Obfuscation contribution
    if obfuscation_reports:
        max_obfuscation = max(r.obfuscation_score for r in obfuscation_reports)
        heavily_obfuscated = sum(1 for r in obfuscation_reports if r.obfuscation_score >= 0.5)

        if max_obfuscation >= 0.7:
            score += 0.3
        elif max_obfuscation >= 0.4:
            score += 0.15

        if heavily_obfuscated >= 3:
            score += 0.1

    # Behavior contribution
    if behavior_reports:
        # AI targeting is critical
        if any(r.ai_targeting_detected for r in behavior_reports):
            score += 0.4

        # Hidden injection is critical
        if any(r.hidden_text_injection for r in behavior_reports):
            score += 0.3

        # Bot detection
        if any(r.bot_detection for r in behavior_reports):
            score += 0.2

        # Dynamic script injection
        if any(r.dynamic_script_injection for r in behavior_reports):
            score += 0.2

        # Fingerprinting
        if any(r.fingerprinting for r in behavior_reports):
            score += 0.1

        # Max behavior risk contributes
        max_behavior = max(r.risk_score for r in behavior_reports)
        score += max_behavior * 0.3

    return min(1.0, round(score, 3))


def get_js_analysis_summary(result: JavaScriptAnalysisResult) -> str:
    """
    Get a human-readable summary of JavaScript analysis.

    Args:
        result: JavaScriptAnalysisResult to summarize

    Returns:
        Formatted summary string
    """
    lines = []

    lines.append("JavaScript Analysis:")
    lines.append(
        f"  Scripts found: {result.total_scripts} "
        f"({result.inventory.total_inline} inline, "
        f"{result.inventory.total_external} external)"
    )

    if result.inventory.external_domains:
        lines.append("")
        lines.append("  External scripts:")
        for domain in result.inventory.external_domains[:5]:
            if any(domain in s for s in result.external_suspicious_scripts):
                lines.append(f"    ⚠️ {domain} (suspicious)")
            else:
                lines.append(f"    ✓ {domain}")

    if result.obfuscated_count > 0:
        lines.append("")
        lines.append("  Obfuscation:")
        lines.append(f"    ⚠️ {result.obfuscated_count} scripts heavily obfuscated")

        # List techniques
        techniques = set()
        for report in result.obfuscation_reports:
            if report.likely_technique:
                techniques.add(report.likely_technique)
        if techniques:
            lines.append(f"    Techniques: {', '.join(techniques)}")

    if result.ai_targeting_detected or result.hidden_injection_detected:
        lines.append("")
        lines.append("  Behavior:")
        if result.ai_targeting_detected:
            lines.append("    🔴 AI agent detection code found")
        if result.hidden_injection_detected:
            lines.append("    🔴 Dynamic hidden content injection")

        # Add evidence
        for report in result.behavior_reports:
            if report.ai_targeting_detected and report.ai_targeting_evidence:
                for evidence in report.ai_targeting_evidence[:2]:
                    lines.append(f"       Evidence: \"{evidence[:60]}\"")
                break

    if result.high_risk_count > 0:
        for report in result.behavior_reports:
            if report.risk_score >= 0.5:
                for factor in report.risk_factors[:3]:
                    if factor not in str(lines):
                        lines.append(f"    🟡 {factor}")

    lines.append("")
    lines.append(f"  Risk Score: {result.overall_risk_score:.0%}")

    return "\n".join(lines)
