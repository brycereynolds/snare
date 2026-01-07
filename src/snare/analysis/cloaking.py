"""
Cloaking detection for identifying differential content serving.

Detects when a page serves different content based on user-agent,
referrer, or other signals - a common technique in phishing and
prompt injection attacks.
"""

import difflib
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Sequence

from bs4 import BeautifulSoup
import structlog

from snare.analysis.fetch import (
    FetchedContent,
    fetch_with_variants,
    DEFAULT_VARIANTS,
    get_ai_variants,
    get_browser_variants,
)

logger = structlog.get_logger()


@dataclass
class ContentCluster:
    """A group of fetch results with similar content."""

    content_hash: str
    variants: list[str]  # Which UA/referrer combos got this content
    sample_length: int
    is_error_page: bool
    is_blocked: bool


@dataclass
class CloakingReport:
    """Analysis of differential content serving."""

    url: str
    is_cloaking: bool
    cluster_count: int
    clusters: list[ContentCluster]
    triggers: list[str]  # "user_agent", "referrer", "js_required"
    ai_specific_cloaking: bool
    similarity_matrix: dict[str, dict[str, float]]
    analyzed_at: datetime


def normalize_html(html: str) -> str:
    """
    Normalize HTML for comparison.

    Removes variable content like timestamps, session IDs, etc.
    """
    # Remove script and style content (often has dynamic parts)
    soup = BeautifulSoup(html, "lxml")

    # Remove noscript tags (they appear differently with/without JS)
    for tag in soup.find_all("noscript"):
        tag.decompose()

    # Get text content
    text = soup.get_text(separator=" ", strip=True)

    # Normalize whitespace
    text = re.sub(r"\s+", " ", text)

    # Normalize to lowercase first
    text = text.lower().strip()

    # Remove common dynamic elements
    # Session IDs
    text = re.sub(r"[a-f0-9]{32,}", "[hash]", text)
    # Timestamps
    text = re.sub(r"\d{4}-\d{2}-\d{2}t\d{2}:\d{2}:\d{2}", "[timestamp]", text)
    text = re.sub(r"\d{10,13}", "[timestamp]", text)
    # UUIDs
    text = re.sub(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}", "[uuid]", text)

    return text


def calculate_similarity(content_a: str, content_b: str) -> float:
    """
    Calculate similarity ratio between two HTML documents.

    Args:
        content_a: First HTML content
        content_b: Second HTML content

    Returns:
        Similarity ratio between 0 and 1
    """
    if not content_a and not content_b:
        return 1.0
    if not content_a or not content_b:
        return 0.0

    # Normalize for comparison
    norm_a = normalize_html(content_a)
    norm_b = normalize_html(content_b)

    if not norm_a and not norm_b:
        return 1.0
    if not norm_a or not norm_b:
        return 0.0

    # Use SequenceMatcher for similarity
    matcher = difflib.SequenceMatcher(None, norm_a, norm_b)
    return matcher.ratio()


def is_error_page(content: str, status_code: int) -> bool:
    """Check if content appears to be an error page."""
    if status_code >= 400:
        return True

    content_lower = content.lower()
    error_indicators = [
        "404 not found",
        "page not found",
        "403 forbidden",
        "access denied",
        "500 internal server error",
        "502 bad gateway",
        "503 service unavailable",
        "error occurred",
        "something went wrong",
    ]

    return any(indicator in content_lower for indicator in error_indicators)


def is_blocked_page(content: str, status_code: int) -> bool:
    """Check if content appears to be a block/captcha page."""
    if status_code == 403:
        return True

    content_lower = content.lower()
    block_indicators = [
        "captcha",
        "are you a robot",
        "prove you are human",
        "access blocked",
        "bot detected",
        "automated access",
        "please verify",
        "cloudflare",
        "ddos protection",
        "security check",
        "unusual traffic",
    ]

    return any(indicator in content_lower for indicator in block_indicators)


def get_variant_key(user_agent: str, referrer: str | None) -> str:
    """Generate a key for a UA/referrer combination."""
    ref = referrer or "direct"
    return f"{user_agent}+{ref}"


def cluster_content(
    fetched: list[FetchedContent],
    threshold: float = 0.90,
) -> list[ContentCluster]:
    """
    Group fetched content by similarity.

    Args:
        fetched: List of fetched content
        threshold: Similarity threshold for clustering (0-1)

    Returns:
        List of ContentCluster objects
    """
    # Filter out failed fetches
    valid_fetches = [f for f in fetched if f.content and not f.error]

    if not valid_fetches:
        return []

    clusters: list[ContentCluster] = []
    assigned = set()

    for i, fetch_i in enumerate(valid_fetches):
        if i in assigned:
            continue

        # Start a new cluster
        cluster_variants = [get_variant_key(fetch_i.user_agent, fetch_i.referrer)]
        assigned.add(i)

        # Find similar content
        for j, fetch_j in enumerate(valid_fetches):
            if j in assigned:
                continue

            similarity = calculate_similarity(fetch_i.content, fetch_j.content)
            if similarity >= threshold:
                cluster_variants.append(get_variant_key(fetch_j.user_agent, fetch_j.referrer))
                assigned.add(j)

        clusters.append(
            ContentCluster(
                content_hash=fetch_i.content_hash,
                variants=cluster_variants,
                sample_length=fetch_i.content_length,
                is_error_page=is_error_page(fetch_i.content, fetch_i.status_code),
                is_blocked=is_blocked_page(fetch_i.content, fetch_i.status_code),
            )
        )

    return clusters


def calculate_similarity_matrix(
    fetched: list[FetchedContent],
) -> dict[str, dict[str, float]]:
    """
    Calculate pairwise similarity scores.

    Args:
        fetched: List of fetched content

    Returns:
        Nested dict of {variant_a: {variant_b: similarity}}
    """
    matrix: dict[str, dict[str, float]] = {}

    valid_fetches = [f for f in fetched if f.content and not f.error]

    for i, fetch_i in enumerate(valid_fetches):
        key_i = get_variant_key(fetch_i.user_agent, fetch_i.referrer)
        matrix[key_i] = {}

        for j, fetch_j in enumerate(valid_fetches):
            key_j = get_variant_key(fetch_j.user_agent, fetch_j.referrer)
            if i == j:
                matrix[key_i][key_j] = 1.0
            else:
                matrix[key_i][key_j] = calculate_similarity(
                    fetch_i.content, fetch_j.content
                )

    return matrix


def identify_triggers(
    clusters: list[ContentCluster],
    fetched: list[FetchedContent],
) -> list[str]:
    """
    Identify what triggers different content.

    Args:
        clusters: Content clusters
        fetched: Original fetched content

    Returns:
        List of trigger types ("user_agent", "referrer", "js_required")
    """
    triggers = []

    if len(clusters) <= 1:
        return triggers

    # Analyze patterns in clusters
    for cluster in clusters:
        variants = cluster.variants

        # Check if user agent is the differentiator
        user_agents = set()
        referrers = set()
        for variant in variants:
            if "+" in variant:
                ua, ref = variant.rsplit("+", 1)
                user_agents.add(ua)
                referrers.add(ref)

        # If cluster has same referrers but different UAs → UA-based cloaking
        if len(referrers) > 1 and len(user_agents) == 1:
            if "referrer" not in triggers:
                triggers.append("referrer")

    # Check for UA-based differences across clusters
    all_uas_by_cluster: list[set[str]] = []
    for cluster in clusters:
        uas = set()
        for variant in cluster.variants:
            if "+" in variant:
                ua, _ = variant.rsplit("+", 1)
                uas.add(ua)
        all_uas_by_cluster.append(uas)

    # If different clusters have non-overlapping UAs, it's UA-based
    if len(all_uas_by_cluster) >= 2:
        first_uas = all_uas_by_cluster[0]
        for other_uas in all_uas_by_cluster[1:]:
            if not first_uas.intersection(other_uas):
                if "user_agent" not in triggers:
                    triggers.append("user_agent")
                break

    # Check for JS requirement
    httpx_fetches = [f for f in fetched if f.strategy == "httpx" and f.content]
    playwright_fetches = [f for f in fetched if f.strategy == "playwright" and f.content]

    if httpx_fetches and playwright_fetches:
        httpx_content = httpx_fetches[0].content
        pw_content = playwright_fetches[0].content

        similarity = calculate_similarity(httpx_content, pw_content)
        if similarity < 0.8:
            triggers.append("js_required")

    return triggers


def check_ai_specific_cloaking(
    clusters: list[ContentCluster],
    similarity_matrix: dict[str, dict[str, float]],
) -> bool:
    """
    Check if AI user agents receive different content than browsers.

    Args:
        clusters: Content clusters
        similarity_matrix: Pairwise similarity scores

    Returns:
        True if AI agents get different content
    """
    ai_variants = {get_variant_key(ua, ref) for ua, ref in get_ai_variants()}
    browser_variants = {get_variant_key(ua, ref) for ua, ref in get_browser_variants()}

    # Find which clusters contain AI vs browser variants
    ai_clusters = set()
    browser_clusters = set()

    for i, cluster in enumerate(clusters):
        cluster_variants = set(cluster.variants)
        if cluster_variants.intersection(ai_variants):
            ai_clusters.add(i)
        if cluster_variants.intersection(browser_variants):
            browser_clusters.add(i)

    # If AI and browsers are in completely different clusters → AI-specific
    if ai_clusters and browser_clusters and not ai_clusters.intersection(browser_clusters):
        return True

    # Check similarity between AI and browser variants
    for ai_var in ai_variants:
        if ai_var not in similarity_matrix:
            continue
        for browser_var in browser_variants:
            if browser_var not in similarity_matrix.get(ai_var, {}):
                continue
            similarity = similarity_matrix[ai_var][browser_var]
            if similarity < 0.8:
                return True

    return False


async def detect_cloaking(
    url: str,
    fetched: list[FetchedContent] | None = None,
    similarity_threshold: float = 0.90,
) -> CloakingReport:
    """
    Detect cloaking on a URL.

    Args:
        url: The URL to analyze
        fetched: Pre-fetched content (will fetch if None)
        similarity_threshold: Threshold for content clustering

    Returns:
        CloakingReport with findings
    """
    # Fetch if not provided
    if fetched is None:
        fetched = await fetch_with_variants(url)

    # Cluster by similarity
    clusters = cluster_content(fetched, similarity_threshold)

    # Calculate similarity matrix
    similarity_matrix = calculate_similarity_matrix(fetched)

    # Identify triggers
    triggers = identify_triggers(clusters, fetched)

    # Check for AI-specific cloaking
    ai_specific = check_ai_specific_cloaking(clusters, similarity_matrix)

    # Determine if cloaking is occurring
    # More than one non-error cluster = cloaking
    non_error_clusters = [c for c in clusters if not c.is_error_page and not c.is_blocked]
    is_cloaking = len(non_error_clusters) > 1

    return CloakingReport(
        url=url,
        is_cloaking=is_cloaking,
        cluster_count=len(clusters),
        clusters=clusters,
        triggers=triggers,
        ai_specific_cloaking=ai_specific,
        similarity_matrix=similarity_matrix,
        analyzed_at=datetime.utcnow(),
    )


def is_ai_targeted(report: CloakingReport) -> bool:
    """
    Check if the cloaking specifically targets AI agents.

    Args:
        report: A CloakingReport

    Returns:
        True if AI agents are specifically targeted
    """
    return report.is_cloaking and report.ai_specific_cloaking


def get_cloaking_summary(report: CloakingReport) -> str:
    """
    Get a human-readable summary of cloaking findings.

    Args:
        report: A CloakingReport

    Returns:
        Summary string
    """
    if not report.is_cloaking:
        return "No cloaking detected"

    parts = [f"Cloaking detected: {report.cluster_count} distinct content versions"]

    if report.triggers:
        parts.append(f"Triggers: {', '.join(report.triggers)}")

    if report.ai_specific_cloaking:
        parts.append("AI-SPECIFIC: AI agents receive different content than browsers")

    return " | ".join(parts)
