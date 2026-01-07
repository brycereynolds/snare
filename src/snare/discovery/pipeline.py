"""
Discovery pipeline for Snare.

Orchestrates the full discovery workflow: search, filter, gather intel, score, store.
"""

import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

import structlog

from snare.db import Discovery, DomainIntel, Target, TargetStatus, get_session
from snare.discovery.domain import (
    DomainInfo,
    calculate_domain_risk_score,
    extract_domain,
    get_domain_info,
)
from snare.discovery.search import (
    SearchResult,
    filter_results_by_exclusions,
    get_search_provider,
    search_all_terms,
)
from snare.discovery.terms import (
    Exclusions,
    SearchTerm,
    get_terms_by_priority,
    load_terms_config,
)

logger = structlog.get_logger()


@dataclass
class DiscoveryResult:
    """Result of discovering and analyzing a single URL."""

    url: str
    domain: str
    target_id: int | None = None  # DB ID after storage
    discovery_id: int | None = None  # DB ID after storage
    domain_info: DomainInfo | None = None
    risk_score: float = 0.0
    risk_factors: list[str] = field(default_factory=list)
    search_result: SearchResult | None = None
    is_new: bool = True  # False if URL already existed in DB
    stored: bool = False  # True after successfully stored in DB


@dataclass
class DiscoveryStats:
    """Statistics from a discovery run."""

    queries_run: int = 0
    results_found: int = 0
    new_targets: int = 0
    skipped_existing: int = 0
    skipped_excluded: int = 0
    high_risk: int = 0
    medium_risk: int = 0
    low_risk: int = 0
    errors: int = 0
    duration_seconds: float = 0.0


@dataclass
class DiscoveryRunResult:
    """Complete result of a discovery run."""

    results: list[DiscoveryResult]
    stats: DiscoveryStats
    high_risk_targets: list[DiscoveryResult] = field(default_factory=list)


ProgressCallback = Callable[[str, Any], None]


async def run_discovery(
    terms: list[SearchTerm] | None = None,
    terms_path: Path | None = None,
    since_days: int = 1,
    max_results: int = 50,
    skip_known: bool = True,
    priority: str | None = None,
    db_path: Path | None = None,
    progress_callback: ProgressCallback | None = None,
) -> DiscoveryRunResult:
    """Run the full discovery pipeline.

    Steps:
    1. Load search terms (from args or config file)
    2. Run searches with configured provider
    3. Filter exclusions
    4. Deduplicate against existing DB entries
    5. Gather domain intel for new targets
    6. Calculate risk scores
    7. Store in database
    8. Return results

    Args:
        terms: List of search terms (if None, loads from config).
        terms_path: Path to search_terms.yaml (if terms not provided).
        since_days: Limit search to last N days.
        max_results: Maximum total results to process.
        skip_known: Skip URLs already in database.
        priority: Filter to specific priority level.
        db_path: Path to database (uses default if None).
        progress_callback: Optional callback(stage, data) for progress updates.

    Returns:
        DiscoveryRunResult with all results and statistics.
    """
    start_time = datetime.utcnow()
    stats = DiscoveryStats()
    results: list[DiscoveryResult] = []

    def _progress(stage: str, data: Any = None) -> None:
        if progress_callback:
            progress_callback(stage, data)

    # Step 1: Load terms
    _progress("loading_terms")
    config = load_terms_config(terms_path)

    if terms is None:
        terms = config.terms

    if priority:
        terms = get_terms_by_priority(terms, priority)

    if not terms:
        logger.warning("No search terms to process")
        return DiscoveryRunResult(results=[], stats=stats)

    logger.info("Starting discovery", terms_count=len(terms), since_days=since_days)

    # Step 2: Run searches
    _progress("searching", {"total_terms": len(terms)})
    provider = get_search_provider()

    search_results: list[SearchResult] = []

    for term in terms:
        try:
            term_results = await provider.search(
                query=term.query,
                num_results=10,
                since_days=since_days,
            )
            search_results.extend(term_results)
            stats.queries_run += 1

            _progress("term_complete", {
                "term": term.query,
                "results": len(term_results),
                "total_so_far": len(search_results),
            })

        except Exception as e:
            logger.error("Search failed", term=term.query, error=str(e))
            stats.errors += 1

    stats.results_found = len(search_results)

    # Step 3: Filter exclusions
    _progress("filtering")
    search_results = filter_results_by_exclusions(
        search_results,
        excluded_domains=config.exclusions.domains,
        excluded_patterns=config.exclusions.patterns,
    )
    stats.skipped_excluded = stats.results_found - len(search_results)

    # Step 4: Deduplicate by URL
    seen_urls: set[str] = set()
    unique_results: list[SearchResult] = []

    for r in search_results:
        url_normalized = r.url.rstrip("/").lower()
        if url_normalized not in seen_urls:
            seen_urls.add(url_normalized)
            unique_results.append(r)

    search_results = unique_results[:max_results]

    # Step 5: Check against existing DB entries
    existing_urls: set[str] = set()
    if skip_known:
        existing_urls = _get_existing_urls(db_path)

    # Step 6: Process each result
    _progress("processing", {"total": len(search_results)})

    for i, search_result in enumerate(search_results):
        url = search_result.url
        domain = extract_domain(url)

        # Check if already exists
        url_normalized = url.rstrip("/").lower()
        if skip_known and url_normalized in existing_urls:
            stats.skipped_existing += 1
            continue

        # Create discovery result
        discovery_result = DiscoveryResult(
            url=url,
            domain=domain,
            search_result=search_result,
            is_new=True,
        )

        # Gather domain intel
        try:
            domain_info = await get_domain_info(domain)
            discovery_result.domain_info = domain_info

            # Calculate risk score
            risk_score, risk_factors = calculate_domain_risk_score(
                domain_info,
                max_age_days=config.risk_indicators.new_domain_threshold,
            )

            # Add priority factor
            if search_result.query:
                # Find the term that matched
                for term in terms:
                    if term.query == search_result.query:
                        if term.priority == "high":
                            risk_score = min(risk_score + 0.1, 1.0)
                            risk_factors.append("High-priority search term")
                        break

            discovery_result.risk_score = risk_score
            discovery_result.risk_factors = risk_factors

        except Exception as e:
            logger.warning("Domain intel failed", domain=domain, error=str(e))
            discovery_result.risk_score = 0.5
            discovery_result.risk_factors = ["Domain intel unavailable"]
            stats.errors += 1

        # Store in database
        try:
            target_id, discovery_id = _store_discovery(
                discovery_result, db_path
            )
            discovery_result.target_id = target_id
            discovery_result.discovery_id = discovery_id
            discovery_result.stored = True
            stats.new_targets += 1

        except Exception as e:
            logger.error("Failed to store discovery", url=url, error=str(e))
            stats.errors += 1

        results.append(discovery_result)

        _progress("result_processed", {
            "index": i + 1,
            "total": len(search_results),
            "url": url,
            "risk_score": discovery_result.risk_score,
        })

    # Step 7: Categorize by risk level
    high_risk = []
    for r in results:
        if r.risk_score >= 0.7:
            stats.high_risk += 1
            high_risk.append(r)
        elif r.risk_score >= 0.4:
            stats.medium_risk += 1
        else:
            stats.low_risk += 1

    # Sort high risk by score descending
    high_risk.sort(key=lambda x: x.risk_score, reverse=True)

    # Calculate duration
    stats.duration_seconds = (datetime.utcnow() - start_time).total_seconds()

    logger.info(
        "Discovery complete",
        new_targets=stats.new_targets,
        high_risk=stats.high_risk,
        duration=f"{stats.duration_seconds:.1f}s",
    )

    return DiscoveryRunResult(
        results=results,
        stats=stats,
        high_risk_targets=high_risk,
    )


def _get_existing_urls(db_path: Path | None) -> set[str]:
    """Get all existing target URLs from the database."""
    existing: set[str] = set()

    try:
        with get_session(db_path) as session:
            targets = session.query(Target.url).all()
            for (url,) in targets:
                existing.add(url.rstrip("/").lower())
    except Exception as e:
        logger.warning("Failed to load existing URLs", error=str(e))

    return existing


def _store_discovery(
    result: DiscoveryResult,
    db_path: Path | None,
) -> tuple[int, int]:
    """Store a discovery result in the database.

    Returns:
        Tuple of (target_id, discovery_id).
    """
    with get_session(db_path) as session:
        # Create target
        target = Target(
            url=result.url,
            domain=result.domain,
            status=TargetStatus.PENDING.value,
            threat_score=result.risk_score,
            notes="; ".join(result.risk_factors) if result.risk_factors else None,
        )
        session.add(target)
        session.flush()

        # Create discovery record
        discovery = Discovery(
            target_id=target.id,
            source="search",
            query=result.search_result.query if result.search_result else None,
            rank=result.search_result.rank if result.search_result else None,
            snippet=result.search_result.snippet if result.search_result else None,
        )
        session.add(discovery)

        # Create domain intel record if available
        if result.domain_info:
            info = result.domain_info
            domain_intel = DomainIntel(
                target_id=target.id,
                domain=info.domain,
                created_date=datetime.combine(info.created_date, datetime.min.time())
                if info.created_date
                else None,
                registrar=info.registrar,
                registrant_country=info.registrant_country,
                dns_records=info.dns_records,
                ssl_issuer=info.ssl_issuer,
                ssl_valid_from=datetime.combine(info.ssl_valid_from, datetime.min.time())
                if info.ssl_valid_from
                else None,
            )
            session.add(domain_intel)

        session.commit()

        return target.id, discovery.id


def calculate_risk_score(
    search_result: SearchResult,
    domain_info: DomainInfo,
    search_term: SearchTerm | None = None,
    max_age_days: int = 30,
) -> tuple[float, list[str]]:
    """Calculate risk score for a search result.

    Args:
        search_result: The search result to score.
        domain_info: Domain intelligence data.
        search_term: The term that found this result (for priority weighting).
        max_age_days: Threshold for "new" domains.

    Returns:
        Tuple of (score 0-1, list of risk factors).
    """
    score, factors = calculate_domain_risk_score(domain_info, max_age_days)

    # Add search term priority factor
    if search_term and search_term.priority == "high":
        score = min(score + 0.1, 1.0)
        factors.append("High-priority search term")

    return score, factors


async def quick_scan(
    url: str,
    db_path: Path | None = None,
) -> DiscoveryResult:
    """Quick scan of a single URL without full search.

    Useful for manually adding URLs for investigation.

    Args:
        url: URL to scan.
        db_path: Database path.

    Returns:
        DiscoveryResult for the URL.
    """
    domain = extract_domain(url)

    result = DiscoveryResult(
        url=url,
        domain=domain,
        is_new=True,
    )

    # Gather domain intel
    try:
        domain_info = await get_domain_info(domain)
        result.domain_info = domain_info

        risk_score, risk_factors = calculate_domain_risk_score(domain_info)
        result.risk_score = risk_score
        result.risk_factors = risk_factors

    except Exception as e:
        logger.warning("Domain intel failed", domain=domain, error=str(e))
        result.risk_score = 0.5
        result.risk_factors = ["Domain intel unavailable"]

    # Store in database
    try:
        target_id, discovery_id = _store_discovery(result, db_path)
        result.target_id = target_id
        result.discovery_id = discovery_id
        result.stored = True
    except Exception as e:
        logger.error("Failed to store", url=url, error=str(e))

    return result
