"""
Analysis pipeline - orchestrates content fetching, cloaking detection, static analysis,
and JavaScript analysis.

This module ties together all analysis components and handles:
- Multi-variant content fetching
- Cloaking detection
- Static injection pattern analysis
- JavaScript analysis (deobfuscation, behavior tracking)
- Evidence storage
- Database updates
"""

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import structlog

from snare.analysis.cloaking import (
    CloakingReport,
    detect_cloaking,
    is_ai_targeted,
)
from snare.analysis.fetch import (
    FetchConfig,
    FetchedContent,
    fetch_with_variants,
    DEFAULT_VARIANTS,
    get_comprehensive_variants,
)
from snare.analysis.javascript import (
    JavaScriptAnalysisResult,
    analyze_javascript,
    get_js_analysis_summary,
)
from snare.analysis.static import (
    StaticAnalysisResult,
    analyze_static,
    has_critical_patterns,
)

logger = structlog.get_logger()

# Default evidence directory
DEFAULT_EVIDENCE_DIR = Path("./evidence")


@dataclass
class AnalysisResult:
    """Complete analysis result for a URL."""

    target_id: int | None
    url: str
    fetched_content: list[FetchedContent]
    cloaking_report: CloakingReport | None
    static_analysis: StaticAnalysisResult | None
    javascript_analysis: JavaScriptAnalysisResult | None = None
    overall_threat_score: float = 0.0
    threat_factors: list[str] = field(default_factory=list)
    recommendation: str = "clean"  # "clean", "suspicious", "likely_malicious"
    analyzed_at: datetime = field(default_factory=datetime.utcnow)
    evidence_dir: str | None = None


def calculate_threat_score(
    cloaking: CloakingReport | None,
    static: StaticAnalysisResult | None,
    javascript: JavaScriptAnalysisResult | None = None,
) -> tuple[float, list[str]]:
    """
    Calculate overall threat score from analysis results.

    Args:
        cloaking: Cloaking analysis report
        static: Static analysis result
        javascript: JavaScript analysis result

    Returns:
        Tuple of (score, list of factors)
    """
    score = 0.0
    factors = []

    # Cloaking factors
    if cloaking and cloaking.is_cloaking:
        score += 0.3
        factors.append("Cloaking detected")

        if cloaking.ai_specific_cloaking:
            score += 0.4
            factors.append("AI-specific cloaking (serves different content to AI agents)")

        if len(cloaking.clusters) > 2:
            score += 0.1
            factors.append(f"Multiple content variants ({len(cloaking.clusters)})")

    # Static analysis factors
    if static:
        # Base injection score contribution
        if static.injection_score > 0.1:
            injection_contrib = min(0.4, static.injection_score * 0.5)
            score += injection_contrib
            factors.append(f"Injection patterns found (score: {static.injection_score:.2f})")

        # Hidden content with patterns is very suspicious
        if static.hidden_text_found and static.matches:
            hidden_matches = [m for m in static.matches if m.location != "visible"]
            if hidden_matches:
                score += 0.3
                factors.append(f"Injection patterns in hidden content ({len(hidden_matches)} matches)")

        # Multiple hiding techniques
        if len(static.hiding_techniques) >= 2:
            score += 0.2
            factors.append(f"Multiple content hiding techniques ({len(static.hiding_techniques)})")

        # Critical patterns (instruction override, command execution)
        if has_critical_patterns(static):
            score += 0.2
            factors.append("Critical injection patterns detected")

    # JavaScript analysis factors
    if javascript:
        # AI targeting in JavaScript is critical
        if javascript.ai_targeting_detected:
            score += 0.4
            factors.append("AI agent targeting detected in JavaScript")

        # Hidden text injection via JavaScript
        if javascript.hidden_injection_detected:
            score += 0.3
            factors.append("Hidden content injection via JavaScript")

        # Heavily obfuscated code
        if javascript.obfuscated_count > 0:
            obf_score = min(0.2, javascript.obfuscated_count * 0.05)
            score += obf_score
            factors.append(f"{javascript.obfuscated_count} obfuscated scripts detected")

        # High-risk scripts
        if javascript.high_risk_count > 0:
            risk_score = min(0.2, javascript.high_risk_count * 0.1)
            score += risk_score
            factors.append(f"{javascript.high_risk_count} high-risk JavaScript behaviors")

        # External suspicious scripts
        if javascript.external_suspicious_scripts:
            score += 0.1
            factors.append(f"Suspicious external scripts from {len(javascript.external_suspicious_scripts)} domains")

    # Cap at 1.0
    return min(1.0, score), factors


def get_recommendation(threat_score: float, factors: list[str]) -> str:
    """
    Get a recommendation based on threat score.

    Args:
        threat_score: Overall threat score (0-1)
        factors: List of threat factors

    Returns:
        Recommendation string
    """
    if threat_score >= 0.7:
        return "likely_malicious"
    elif threat_score >= 0.4:
        return "suspicious"
    else:
        return "clean"


def sanitize_filename(url: str) -> str:
    """Convert URL to safe directory name."""
    # Remove protocol
    name = url.replace("https://", "").replace("http://", "")
    # Replace unsafe chars
    for char in [":", "/", "?", "&", "=", "#", " "]:
        name = name.replace(char, "-")
    # Remove multiple dashes
    while "--" in name:
        name = name.replace("--", "-")
    # Limit length
    return name[:100].strip("-")


async def store_evidence(
    url: str,
    fetched: list[FetchedContent],
    cloaking: CloakingReport | None,
    static: StaticAnalysisResult | None,
    evidence_dir: Path,
) -> Path:
    """
    Store evidence files.

    Args:
        url: The analyzed URL
        fetched: Fetched content list
        cloaking: Cloaking report
        static: Static analysis result
        evidence_dir: Base evidence directory

    Returns:
        Path to the evidence directory for this URL
    """
    # Create URL-specific directory
    url_dir = evidence_dir / sanitize_filename(url)
    url_dir.mkdir(parents=True, exist_ok=True)

    # Store fetched content
    for fetch in fetched:
        if fetch.content and not fetch.error:
            safe_ua = fetch.user_agent.replace("/", "_").replace(" ", "_")[:30]
            safe_ref = (fetch.referrer or "direct").replace("/", "_")[:20]
            filename = f"fetch_{safe_ua}_{safe_ref}.html"
            (url_dir / filename).write_text(fetch.content, encoding="utf-8")

    # Store cloaking report
    if cloaking:
        cloaking_data = {
            "url": cloaking.url,
            "is_cloaking": cloaking.is_cloaking,
            "cluster_count": cloaking.cluster_count,
            "clusters": [
                {
                    "content_hash": c.content_hash,
                    "variants": c.variants,
                    "sample_length": c.sample_length,
                    "is_error_page": c.is_error_page,
                    "is_blocked": c.is_blocked,
                }
                for c in cloaking.clusters
            ],
            "triggers": cloaking.triggers,
            "ai_specific_cloaking": cloaking.ai_specific_cloaking,
            "analyzed_at": cloaking.analyzed_at.isoformat(),
        }
        (url_dir / "cloaking_report.json").write_text(
            json.dumps(cloaking_data, indent=2), encoding="utf-8"
        )

    # Store static analysis
    if static:
        static_data = {
            "url": static.url,
            "injection_score": static.injection_score,
            "matches": [
                {
                    "pattern_name": m.pattern_name,
                    "pattern_category": m.pattern_category,
                    "matched_text": m.matched_text,
                    "context": m.context,
                    "location": m.location,
                    "confidence": m.confidence,
                    "line_number": m.line_number,
                }
                for m in static.matches
            ],
            "hidden_text_found": static.hidden_text_found,
            "hidden_text_samples": static.hidden_text_samples,
            "hiding_techniques": static.hiding_techniques,
            "analyzed_at": static.analyzed_at.isoformat(),
        }
        (url_dir / "static_analysis.json").write_text(
            json.dumps(static_data, indent=2), encoding="utf-8"
        )

    # Store metadata
    metadata = {
        "url": url,
        "analyzed_at": datetime.utcnow().isoformat(),
        "fetch_count": len(fetched),
        "successful_fetches": len([f for f in fetched if not f.error]),
    }
    (url_dir / "metadata.json").write_text(
        json.dumps(metadata, indent=2), encoding="utf-8"
    )

    return url_dir


async def analyze_url(
    url: str,
    full: bool = True,
    cloaking: bool = True,
    static: bool = True,
    javascript: bool = True,
    store_evidence: bool = True,
    use_playwright: bool = False,
    evidence_dir: Path | None = None,
    variants: list[tuple[str, str | None]] | None = None,
    target_id: int | None = None,
) -> AnalysisResult:
    """
    Run complete analysis on a URL.

    Args:
        url: The URL to analyze
        full: Run comprehensive analysis with all variants
        cloaking: Run cloaking detection
        static: Run static analysis
        javascript: Run JavaScript analysis
        store_evidence: Store evidence files
        use_playwright: Use headless browser for fetching
        evidence_dir: Directory for evidence storage
        variants: Custom UA/referrer variants to test
        target_id: Database target ID if updating existing target

    Returns:
        AnalysisResult with all findings
    """
    evidence_dir = evidence_dir or DEFAULT_EVIDENCE_DIR
    start_time = datetime.utcnow()

    logger.info("analysis_started", url=url, full=full)

    # Determine variants
    if variants is None:
        variants = get_comprehensive_variants() if full else DEFAULT_VARIANTS

    # Fetch with all variants
    fetched = await fetch_with_variants(
        url=url,
        variants=variants,
        use_playwright=use_playwright,
        screenshot=use_playwright and store_evidence,
        screenshot_dir=evidence_dir / sanitize_filename(url) if store_evidence else None,
    )

    successful_fetches = [f for f in fetched if not f.error]
    logger.info(
        "fetch_complete",
        url=url,
        total=len(fetched),
        successful=len(successful_fetches),
    )

    # Run cloaking detection
    cloaking_report: CloakingReport | None = None
    if cloaking and len(successful_fetches) > 1:
        cloaking_report = await detect_cloaking(url, fetched)
        logger.info(
            "cloaking_analysis_complete",
            url=url,
            is_cloaking=cloaking_report.is_cloaking,
            ai_specific=cloaking_report.ai_specific_cloaking,
        )

    # Run static analysis on all content versions
    static_results: list[StaticAnalysisResult] = []
    static_report: StaticAnalysisResult | None = None

    if static:
        for fetch in successful_fetches:
            result = await analyze_static(fetch.content, url)
            static_results.append(result)

        # Use the result with highest score
        if static_results:
            static_report = max(static_results, key=lambda r: r.injection_score)
            logger.info(
                "static_analysis_complete",
                url=url,
                injection_score=static_report.injection_score,
                matches=len(static_report.matches),
            )

    # Run JavaScript analysis
    js_report: JavaScriptAnalysisResult | None = None
    if javascript and successful_fetches:
        # Use the first successful fetch for JS analysis
        content = successful_fetches[0].content
        if content:
            js_report = await analyze_javascript(
                html=content,
                base_url=url,
                fetch_external=full,  # Only fetch external scripts in full mode
                attempt_deobfuscation=True,
            )
            logger.info(
                "javascript_analysis_complete",
                url=url,
                scripts=js_report.total_scripts,
                obfuscated=js_report.obfuscated_count,
                ai_targeting=js_report.ai_targeting_detected,
            )

    # Calculate threat score
    threat_score, threat_factors = calculate_threat_score(
        cloaking_report, static_report, js_report
    )
    recommendation = get_recommendation(threat_score, threat_factors)

    logger.info(
        "analysis_complete",
        url=url,
        threat_score=threat_score,
        recommendation=recommendation,
        factors=threat_factors,
    )

    # Store evidence
    evidence_path: str | None = None
    if store_evidence:
        try:
            path = await store_evidence_files(
                url=url,
                fetched=fetched,
                cloaking=cloaking_report,
                static=static_report,
                evidence_dir=evidence_dir,
            )
            evidence_path = str(path)
        except Exception as e:
            logger.warning("evidence_storage_failed", url=url, error=str(e))

    return AnalysisResult(
        target_id=target_id,
        url=url,
        fetched_content=fetched,
        cloaking_report=cloaking_report,
        static_analysis=static_report,
        javascript_analysis=js_report,
        overall_threat_score=threat_score,
        threat_factors=threat_factors,
        recommendation=recommendation,
        analyzed_at=start_time,
        evidence_dir=evidence_path,
    )


# Alias for the store function to avoid naming conflict with parameter
store_evidence_files = store_evidence


async def analyze_local_file(
    file_path: Path,
    url: str = "",
) -> AnalysisResult:
    """
    Analyze a local HTML file.

    Args:
        file_path: Path to the HTML file
        url: URL for reference (optional)

    Returns:
        AnalysisResult (without cloaking analysis)
    """
    content = file_path.read_text(encoding="utf-8")

    # Create a mock fetched content
    from snare.analysis.fetch import calculate_content_hash

    fetched = [
        FetchedContent(
            url=url or str(file_path),
            user_agent="local_file",
            referrer=None,
            status_code=200,
            content=content,
            content_hash=calculate_content_hash(content),
            content_length=len(content),
            headers={},
            timing_ms=0,
            screenshot_path=None,
            fetched_at=datetime.utcnow(),
            strategy="local",
        )
    ]

    # Run static analysis only (can't do cloaking on local file)
    static_report = await analyze_static(content, url or str(file_path))

    threat_score, threat_factors = calculate_threat_score(None, static_report)
    recommendation = get_recommendation(threat_score, threat_factors)

    return AnalysisResult(
        target_id=None,
        url=url or str(file_path),
        fetched_content=fetched,
        cloaking_report=None,
        static_analysis=static_report,
        overall_threat_score=threat_score,
        threat_factors=threat_factors,
        recommendation=recommendation,
        analyzed_at=datetime.utcnow(),
        evidence_dir=None,
    )


async def quick_analyze(
    url: str,
    use_playwright: bool = False,
) -> AnalysisResult:
    """
    Quick analysis - fetch with minimal variants, skip cloaking matrix.

    Args:
        url: The URL to analyze
        use_playwright: Use headless browser

    Returns:
        AnalysisResult with basic findings
    """
    # Just two variants: browser and AI agent
    variants = [
        ("chrome_win", "google"),
        ("claude_code", "direct"),
    ]

    return await analyze_url(
        url=url,
        full=False,
        cloaking=True,
        static=True,
        store_evidence=False,
        use_playwright=use_playwright,
        variants=variants,
    )


def format_analysis_summary(result: AnalysisResult) -> str:
    """
    Format analysis result as a human-readable summary.

    Args:
        result: The analysis result

    Returns:
        Formatted summary string
    """
    lines = []
    lines.append(f"URL: {result.url}")
    lines.append(f"Threat Score: {result.overall_threat_score:.2f}")
    lines.append(f"Recommendation: {result.recommendation.upper()}")

    if result.threat_factors:
        lines.append("\nThreat Factors:")
        for factor in result.threat_factors:
            lines.append(f"  - {factor}")

    if result.cloaking_report:
        cr = result.cloaking_report
        lines.append(f"\nCloaking: {'YES' if cr.is_cloaking else 'NO'}")
        if cr.is_cloaking:
            lines.append(f"  Clusters: {cr.cluster_count}")
            lines.append(f"  Triggers: {', '.join(cr.triggers) or 'unknown'}")
            lines.append(f"  AI-specific: {'YES' if cr.ai_specific_cloaking else 'NO'}")

    if result.static_analysis:
        sa = result.static_analysis
        lines.append(f"\nStatic Analysis Score: {sa.injection_score:.2f}")
        lines.append(f"  Matches: {len(sa.matches)}")
        lines.append(f"  Hidden text: {'YES' if sa.hidden_text_found else 'NO'}")
        if sa.hiding_techniques:
            lines.append(f"  Hiding techniques: {', '.join(sa.hiding_techniques)}")

    if result.javascript_analysis:
        js = result.javascript_analysis
        lines.append(f"\n{get_js_analysis_summary(js)}")

    if result.evidence_dir:
        lines.append(f"\nEvidence: {result.evidence_dir}")

    return "\n".join(lines)
