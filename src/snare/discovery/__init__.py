"""
Discovery module - Find potentially malicious pages targeting AI agents.

This module provides:
- Search term management (load queries from YAML config)
- Search providers (Google Custom Search, DuckDuckGo)
- Domain intelligence (WHOIS, age, hosting detection)
- Discovery pipeline (orchestrates search → filter → intel → store)

Usage:
    from snare.discovery import run_discovery, load_terms, get_domain_info

    # Run full discovery
    result = await run_discovery(since_days=1)
    for target in result.high_risk_targets:
        print(f"{target.url} - risk: {target.risk_score}")

    # Load and filter terms
    terms = load_terms()
    high_priority = get_terms_by_priority(terms, "high")

    # Get domain intelligence
    info = await get_domain_info("suspicious.blogspot.com")
    if is_suspicious_domain(info):
        print(f"Suspicious: {info.domain}, age: {info.age_days} days")
"""

# Terms management
from snare.discovery.terms import (
    Exclusions,
    RiskIndicators,
    SearchTerm,
    TermsConfig,
    count_terms_by_priority,
    get_enabled_term_sets,
    get_exclusions,
    get_risk_indicators,
    get_terms_by_priority,
    get_terms_by_set,
    is_excluded_domain,
    load_terms,
    load_terms_config,
)

# Domain intelligence
from snare.discovery.domain import (
    DomainInfo,
    calculate_domain_risk_score,
    domains_match,
    extract_domain,
    get_base_domain,
    get_dns_records,
    get_domain_age_days,
    get_domain_info,
    get_tld,
    has_suspicious_tld,
    is_free_hosting,
    is_suspicious_domain,
)

# Search providers
from snare.discovery.search import (
    DuckDuckGoProvider,
    GoogleSearchProvider,
    SearchResult,
    filter_results_by_exclusions,
    get_search_provider,
    search_all_terms,
)

# Pipeline
from snare.discovery.pipeline import (
    DiscoveryResult,
    DiscoveryRunResult,
    DiscoveryStats,
    calculate_risk_score,
    quick_scan,
    run_discovery,
)

__all__ = [
    # Terms
    "SearchTerm",
    "TermsConfig",
    "Exclusions",
    "RiskIndicators",
    "load_terms",
    "load_terms_config",
    "get_terms_by_priority",
    "get_terms_by_set",
    "get_exclusions",
    "get_risk_indicators",
    "get_enabled_term_sets",
    "count_terms_by_priority",
    "is_excluded_domain",
    # Domain
    "DomainInfo",
    "extract_domain",
    "get_domain_info",
    "get_domain_age_days",
    "get_dns_records",
    "is_free_hosting",
    "has_suspicious_tld",
    "is_suspicious_domain",
    "calculate_domain_risk_score",
    "get_base_domain",
    "get_tld",
    "domains_match",
    # Search
    "SearchResult",
    "GoogleSearchProvider",
    "DuckDuckGoProvider",
    "get_search_provider",
    "search_all_terms",
    "filter_results_by_exclusions",
    # Pipeline
    "DiscoveryResult",
    "DiscoveryRunResult",
    "DiscoveryStats",
    "run_discovery",
    "quick_scan",
    "calculate_risk_score",
]
