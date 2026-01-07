"""
Search term management for Snare discovery module.

Loads and manages search terms from YAML configuration files.
"""

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import structlog
import yaml

logger = structlog.get_logger()

# Default path for search terms
DEFAULT_TERMS_PATH = Path("./config/search_terms.yaml")


@dataclass
class SearchTerm:
    """A search query used to hunt for suspicious pages."""

    query: str
    priority: str  # high, medium, low
    term_set: str  # e.g., "claude_code", "cursor", "generic_ai"
    notes: str | None = None
    enabled: bool = True

    def __post_init__(self) -> None:
        if self.priority not in ("high", "medium", "low"):
            raise ValueError(f"Invalid priority: {self.priority}")


@dataclass
class RiskIndicators:
    """Configuration for risk scoring."""

    high_risk_hosts: list[str] = field(default_factory=list)
    suspicious_tlds: list[str] = field(default_factory=list)
    new_domain_threshold: int = 30


@dataclass
class Exclusions:
    """Domains and patterns to exclude from results."""

    domains: list[str] = field(default_factory=list)
    patterns: list[str] = field(default_factory=list)


@dataclass
class TermsConfig:
    """Full configuration loaded from search_terms.yaml."""

    terms: list[SearchTerm]
    exclusions: Exclusions
    risk_indicators: RiskIndicators
    version: int = 1


def load_terms(path: Path | None = None) -> list[SearchTerm]:
    """Load search terms from YAML configuration file.

    Args:
        path: Path to the search_terms.yaml file. Uses default if not provided.

    Returns:
        List of SearchTerm objects.

    Raises:
        FileNotFoundError: If the terms file doesn't exist.
        ValueError: If the YAML is malformed.
    """
    config = load_terms_config(path)
    return config.terms


def load_terms_config(path: Path | None = None) -> TermsConfig:
    """Load full terms configuration including exclusions and risk indicators.

    Args:
        path: Path to the search_terms.yaml file.

    Returns:
        TermsConfig with all settings.
    """
    terms_path = _resolve_terms_path(path)

    if not terms_path.exists():
        raise FileNotFoundError(f"Search terms file not found: {terms_path}")

    logger.debug("Loading search terms", path=str(terms_path))

    with open(terms_path) as f:
        data = yaml.safe_load(f)

    if not data:
        raise ValueError(f"Empty or invalid YAML: {terms_path}")

    terms = _parse_terms(data.get("term_sets", {}))
    exclusions = _parse_exclusions(data.get("exclusions", {}))
    risk_indicators = _parse_risk_indicators(data.get("risk_indicators", {}))

    config = TermsConfig(
        terms=terms,
        exclusions=exclusions,
        risk_indicators=risk_indicators,
        version=data.get("version", 1),
    )

    logger.info(
        "Loaded search terms",
        total_terms=len(terms),
        term_sets=len(data.get("term_sets", {})),
        excluded_domains=len(exclusions.domains),
    )

    return config


def _resolve_terms_path(path: Path | None) -> Path:
    """Resolve the path to the terms file."""
    if path:
        return Path(path)

    # Check environment variable
    env_path = os.environ.get("SNARE_TERMS_PATH")
    if env_path:
        return Path(env_path)

    return DEFAULT_TERMS_PATH


def _parse_terms(term_sets: dict[str, Any]) -> list[SearchTerm]:
    """Parse term sets into a flat list of SearchTerm objects."""
    terms = []

    for set_name, set_config in term_sets.items():
        if not set_config.get("enabled", True):
            logger.debug("Skipping disabled term set", term_set=set_name)
            continue

        for term_data in set_config.get("terms", []):
            term = SearchTerm(
                query=term_data["query"],
                priority=term_data.get("priority", "medium"),
                term_set=set_name,
                notes=term_data.get("notes"),
                enabled=True,
            )
            terms.append(term)

    return terms


def _parse_exclusions(exclusions_data: dict[str, Any]) -> Exclusions:
    """Parse exclusions configuration."""
    return Exclusions(
        domains=exclusions_data.get("domains", []),
        patterns=exclusions_data.get("patterns", []),
    )


def _parse_risk_indicators(indicators_data: dict[str, Any]) -> RiskIndicators:
    """Parse risk indicators configuration."""
    return RiskIndicators(
        high_risk_hosts=indicators_data.get("high_risk_hosts", []),
        suspicious_tlds=indicators_data.get("suspicious_tlds", []),
        new_domain_threshold=indicators_data.get("new_domain_threshold", 30),
    )


def get_terms_by_priority(
    terms: list[SearchTerm], priority: str
) -> list[SearchTerm]:
    """Filter terms by priority level.

    Args:
        terms: List of search terms.
        priority: Priority level to filter ("high", "medium", "low").

    Returns:
        Filtered list of terms matching the priority.
    """
    return [t for t in terms if t.priority == priority]


def get_terms_by_set(terms: list[SearchTerm], term_set: str) -> list[SearchTerm]:
    """Filter terms by term set name.

    Args:
        terms: List of search terms.
        term_set: Name of the term set (e.g., "claude_code").

    Returns:
        Filtered list of terms in the specified set.
    """
    return [t for t in terms if t.term_set == term_set]


def get_exclusions(path: Path | None = None) -> Exclusions:
    """Load exclusions configuration.

    Args:
        path: Path to the search_terms.yaml file.

    Returns:
        Exclusions object with domains and patterns to skip.
    """
    config = load_terms_config(path)
    return config.exclusions


def get_risk_indicators(path: Path | None = None) -> RiskIndicators:
    """Load risk indicators configuration.

    Args:
        path: Path to the search_terms.yaml file.

    Returns:
        RiskIndicators object with scoring configuration.
    """
    config = load_terms_config(path)
    return config.risk_indicators


def is_excluded_domain(domain: str, exclusions: Exclusions) -> bool:
    """Check if a domain should be excluded from results.

    Args:
        domain: Domain name to check.
        exclusions: Exclusions configuration.

    Returns:
        True if the domain should be excluded.
    """
    domain_lower = domain.lower()

    # Check exact domain matches
    if domain_lower in [d.lower() for d in exclusions.domains]:
        return True

    # Check pattern matches
    for pattern in exclusions.patterns:
        if _matches_pattern(domain_lower, pattern.lower()):
            return True

    return False


def _matches_pattern(domain: str, pattern: str) -> bool:
    """Check if a domain matches a wildcard pattern.

    Supports patterns like:
    - "*.gov" - matches any .gov domain
    - "docs.*" - matches docs.anything
    - "*.example.com" - matches subdomains
    """
    import fnmatch

    # Convert the pattern to fnmatch format
    return fnmatch.fnmatch(domain, pattern)


def get_enabled_term_sets(path: Path | None = None) -> list[str]:
    """Get list of enabled term set names.

    Args:
        path: Path to the search_terms.yaml file.

    Returns:
        List of enabled term set names.
    """
    terms = load_terms(path)
    return list(set(t.term_set for t in terms))


def count_terms_by_priority(terms: list[SearchTerm]) -> dict[str, int]:
    """Count terms grouped by priority.

    Args:
        terms: List of search terms.

    Returns:
        Dictionary with counts per priority level.
    """
    counts = {"high": 0, "medium": 0, "low": 0}
    for term in terms:
        if term.priority in counts:
            counts[term.priority] += 1
    return counts
