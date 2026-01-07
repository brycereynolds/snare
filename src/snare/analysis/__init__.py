"""
Analysis module - Deep inspection of suspicious pages.

This module provides:
- Multi-UA content fetching (detect differential serving)
- Cloaking detection (identify when different users see different content)
- Static analysis (scan for prompt injection patterns)
- Analysis pipeline (orchestrate full analysis workflow)

Usage:
    from snare.analysis import analyze_url, quick_analyze

    # Full analysis
    result = await analyze_url("https://suspicious.com")
    print(f"Threat score: {result.overall_threat_score}")
    print(f"Recommendation: {result.recommendation}")

    # Quick analysis (fewer variants, no evidence storage)
    result = await quick_analyze("https://example.com")

    # Analyze local file
    result = await analyze_local_file(Path("page.html"))

    # Just fetch with variants
    from snare.analysis import fetch_with_variants
    fetched = await fetch_with_variants("https://example.com")
    for f in fetched:
        print(f"{f.user_agent}: {f.status_code} ({f.content_length} bytes)")

    # Just static analysis
    from snare.analysis import analyze_static
    result = await analyze_static(html_content, url="https://example.com")
    for match in result.matches:
        print(f"{match.pattern_category}: {match.matched_text}")
"""

# Fetch module
from snare.analysis.fetch import (
    FetchConfig,
    FetchedContent,
    USER_AGENTS,
    REFERRERS,
    DEFAULT_VARIANTS,
    fetch_url,
    fetch_with_variants,
    get_user_agent,
    get_referrer,
    get_browser_variants,
    get_bot_variants,
    get_ai_variants,
    get_comprehensive_variants,
    calculate_content_hash,
)

# Static analysis
from snare.analysis.static import (
    InjectionMatch,
    StaticAnalysisResult,
    INJECTION_PATTERNS,
    HIDING_TECHNIQUES,
    analyze_static,
    extract_hidden_text,
    find_injection_patterns,
    detect_hiding_techniques,
    calculate_injection_score,
    get_high_risk_matches,
    has_critical_patterns,
    get_matches_by_category,
)

# Cloaking detection
from snare.analysis.cloaking import (
    ContentCluster,
    CloakingReport,
    detect_cloaking,
    calculate_similarity,
    cluster_content,
    is_error_page,
    is_blocked_page,
    is_ai_targeted,
    get_cloaking_summary,
)

# Pipeline
from snare.analysis.pipeline import (
    AnalysisResult,
    analyze_url,
    analyze_local_file,
    quick_analyze,
    calculate_threat_score,
    get_recommendation,
    store_evidence,
    format_analysis_summary,
)

__all__ = [
    # Fetch
    "FetchConfig",
    "FetchedContent",
    "USER_AGENTS",
    "REFERRERS",
    "DEFAULT_VARIANTS",
    "fetch_url",
    "fetch_with_variants",
    "get_user_agent",
    "get_referrer",
    "get_browser_variants",
    "get_bot_variants",
    "get_ai_variants",
    "get_comprehensive_variants",
    "calculate_content_hash",
    # Static
    "InjectionMatch",
    "StaticAnalysisResult",
    "INJECTION_PATTERNS",
    "HIDING_TECHNIQUES",
    "analyze_static",
    "extract_hidden_text",
    "find_injection_patterns",
    "detect_hiding_techniques",
    "calculate_injection_score",
    "get_high_risk_matches",
    "has_critical_patterns",
    "get_matches_by_category",
    # Cloaking
    "ContentCluster",
    "CloakingReport",
    "detect_cloaking",
    "calculate_similarity",
    "cluster_content",
    "is_error_page",
    "is_blocked_page",
    "is_ai_targeted",
    "get_cloaking_summary",
    # Pipeline
    "AnalysisResult",
    "analyze_url",
    "analyze_local_file",
    "quick_analyze",
    "calculate_threat_score",
    "get_recommendation",
    "store_evidence",
    "format_analysis_summary",
]
