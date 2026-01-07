"""
Search providers for Snare discovery module.

Implements search engine APIs for finding suspicious pages.
"""

import asyncio
import os
import re
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol
from urllib.parse import quote_plus, urljoin

import httpx
import structlog

from snare.discovery.terms import SearchTerm

logger = structlog.get_logger()

# Rate limiting defaults
DEFAULT_RATE_LIMIT_DELAY = 1.0  # seconds between requests


@dataclass
class SearchResult:
    """A single search result from any provider."""

    url: str
    title: str
    snippet: str
    rank: int
    query: str
    source: str  # "google", "bing", "duckduckgo"
    fetched_at: datetime = field(default_factory=datetime.utcnow)
    raw_data: dict[str, Any] | None = None


class SearchProvider(Protocol):
    """Protocol for search providers."""

    name: str

    async def search(
        self, query: str, num_results: int = 10, since_days: int | None = None
    ) -> list[SearchResult]:
        """Execute a search and return results."""
        ...

    async def is_available(self) -> bool:
        """Check if the provider is properly configured."""
        ...


class GoogleSearchProvider:
    """Google Custom Search JSON API provider.

    Requires:
    - GOOGLE_API_KEY: API key from Google Cloud Console
    - GOOGLE_CX: Custom Search Engine ID

    API docs: https://developers.google.com/custom-search/v1/reference/rest/v1/cse/list
    """

    name = "google"
    base_url = "https://www.googleapis.com/customsearch/v1"

    def __init__(
        self,
        api_key: str | None = None,
        cx: str | None = None,
        rate_limit_delay: float = DEFAULT_RATE_LIMIT_DELAY,
    ):
        self.api_key = api_key or os.environ.get("GOOGLE_API_KEY")
        self.cx = cx or os.environ.get("GOOGLE_CX")
        self.rate_limit_delay = rate_limit_delay
        self._last_request_time: float = 0

    async def is_available(self) -> bool:
        """Check if Google API is configured."""
        return bool(self.api_key and self.cx)

    async def search(
        self,
        query: str,
        num_results: int = 10,
        since_days: int | None = None,
    ) -> list[SearchResult]:
        """Search using Google Custom Search API.

        Args:
            query: Search query string.
            num_results: Maximum number of results (max 10 per request).
            since_days: Limit to results from the last N days.

        Returns:
            List of SearchResult objects.
        """
        if not await self.is_available():
            logger.warning("Google Search API not configured")
            return []

        await self._rate_limit()

        params = {
            "key": self.api_key,
            "cx": self.cx,
            "q": query,
            "num": min(num_results, 10),  # API limit
        }

        # Date restriction (d[number] = last N days)
        if since_days:
            params["dateRestrict"] = f"d{since_days}"

        try:
            async with httpx.AsyncClient() as client:
                response = await client.get(
                    self.base_url,
                    params=params,
                    timeout=30.0,
                )
                response.raise_for_status()
                data = response.json()

        except httpx.HTTPStatusError as e:
            if e.response.status_code == 429:
                logger.warning("Google API rate limit exceeded")
            else:
                logger.error(
                    "Google API error",
                    status=e.response.status_code,
                    detail=e.response.text[:200],
                )
            return []
        except Exception as e:
            logger.error("Google search failed", error=str(e))
            return []

        results = []
        items = data.get("items", [])

        for i, item in enumerate(items):
            result = SearchResult(
                url=item.get("link", ""),
                title=item.get("title", ""),
                snippet=item.get("snippet", ""),
                rank=i + 1,
                query=query,
                source=self.name,
                raw_data=item,
            )
            results.append(result)

        logger.debug(
            "Google search complete",
            query=query[:50],
            results=len(results),
        )

        return results

    async def _rate_limit(self) -> None:
        """Enforce rate limiting between requests."""
        now = asyncio.get_event_loop().time()
        elapsed = now - self._last_request_time

        if elapsed < self.rate_limit_delay:
            await asyncio.sleep(self.rate_limit_delay - elapsed)

        self._last_request_time = asyncio.get_event_loop().time()


class DuckDuckGoProvider:
    """DuckDuckGo HTML scraping provider.

    No API key required, but rate limited. Use as fallback.
    """

    name = "duckduckgo"
    base_url = "https://html.duckduckgo.com/html/"

    def __init__(self, rate_limit_delay: float = 2.0):
        self.rate_limit_delay = rate_limit_delay
        self._last_request_time: float = 0

    async def is_available(self) -> bool:
        """DuckDuckGo is always available (no API key needed)."""
        return True

    async def search(
        self,
        query: str,
        num_results: int = 10,
        since_days: int | None = None,
    ) -> list[SearchResult]:
        """Search using DuckDuckGo HTML interface.

        Note: DDG doesn't support date filtering well via HTML interface.

        Args:
            query: Search query string.
            num_results: Maximum number of results to return.
            since_days: Ignored (DDG HTML doesn't support this well).

        Returns:
            List of SearchResult objects.
        """
        await self._rate_limit()

        headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
        }

        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.base_url,
                    data={"q": query, "b": ""},
                    headers=headers,
                    timeout=30.0,
                    follow_redirects=True,
                )
                response.raise_for_status()
                html = response.text

        except Exception as e:
            logger.error("DuckDuckGo search failed", error=str(e))
            return []

        results = self._parse_html_results(html, query, num_results)

        logger.debug(
            "DuckDuckGo search complete",
            query=query[:50],
            results=len(results),
        )

        return results

    def _parse_html_results(
        self, html: str, query: str, max_results: int
    ) -> list[SearchResult]:
        """Parse search results from DDG HTML response."""
        results = []

        # Simple regex-based parsing (works for basic extraction)
        # DDG HTML structure: <a class="result__a" href="...">title</a>
        # and <a class="result__snippet">snippet</a>

        # Find result links
        link_pattern = r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>([^<]+)</a>'
        snippet_pattern = r'<a[^>]+class="result__snippet"[^>]*>([^<]+)</a>'

        links = re.findall(link_pattern, html)
        snippets = re.findall(snippet_pattern, html)

        for i, (url, title) in enumerate(links[:max_results]):
            # DDG uses redirect URLs, extract actual URL
            actual_url = self._extract_redirect_url(url)
            if not actual_url:
                continue

            snippet = snippets[i] if i < len(snippets) else ""

            result = SearchResult(
                url=actual_url,
                title=self._clean_html(title),
                snippet=self._clean_html(snippet),
                rank=i + 1,
                query=query,
                source=self.name,
            )
            results.append(result)

        return results

    def _extract_redirect_url(self, ddg_url: str) -> str | None:
        """Extract the actual URL from DDG redirect URL."""
        # DDG URLs look like: //duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com
        import urllib.parse

        if "uddg=" in ddg_url:
            match = re.search(r"uddg=([^&]+)", ddg_url)
            if match:
                return urllib.parse.unquote(match.group(1))

        # If it's a direct URL
        if ddg_url.startswith("http"):
            return ddg_url

        return None

    def _clean_html(self, text: str) -> str:
        """Remove HTML entities and extra whitespace."""
        import html

        text = html.unescape(text)
        text = re.sub(r"\s+", " ", text)
        return text.strip()

    async def _rate_limit(self) -> None:
        """Enforce rate limiting between requests."""
        now = asyncio.get_event_loop().time()
        elapsed = now - self._last_request_time

        if elapsed < self.rate_limit_delay:
            await asyncio.sleep(self.rate_limit_delay - elapsed)

        self._last_request_time = asyncio.get_event_loop().time()


def get_search_provider(
    preferred: str = "google",
) -> GoogleSearchProvider | DuckDuckGoProvider:
    """Get a configured search provider.

    Args:
        preferred: Preferred provider name ("google" or "duckduckgo").

    Returns:
        A configured search provider (falls back to DDG if Google not available).
    """
    if preferred == "google":
        google = GoogleSearchProvider()
        # Check if Google is configured
        if os.environ.get("GOOGLE_API_KEY") and os.environ.get("GOOGLE_CX"):
            return google
        logger.info("Google API not configured, falling back to DuckDuckGo")

    return DuckDuckGoProvider()


async def search_all_terms(
    terms: list[SearchTerm],
    provider: GoogleSearchProvider | DuckDuckGoProvider | None = None,
    since_days: int = 1,
    max_results_per_query: int = 10,
    progress_callback: Any = None,
) -> list[SearchResult]:
    """Execute searches for all terms and aggregate results.

    Args:
        terms: List of search terms to query.
        provider: Search provider to use (auto-detected if None).
        since_days: Limit to results from last N days.
        max_results_per_query: Maximum results per query.
        progress_callback: Optional callback(term, results) for progress updates.

    Returns:
        Aggregated list of all search results.
    """
    if provider is None:
        provider = get_search_provider()

    if not await provider.is_available():
        logger.error(f"Search provider {provider.name} not available")
        return []

    all_results: list[SearchResult] = []
    seen_urls: set[str] = set()

    for term in terms:
        try:
            results = await provider.search(
                query=term.query,
                num_results=max_results_per_query,
                since_days=since_days,
            )

            # Deduplicate by URL
            new_results = []
            for r in results:
                if r.url not in seen_urls:
                    seen_urls.add(r.url)
                    new_results.append(r)
                    all_results.append(r)

            if progress_callback:
                progress_callback(term, new_results)

            logger.debug(
                "Term search complete",
                query=term.query[:40],
                total_results=len(results),
                new_results=len(new_results),
            )

        except Exception as e:
            logger.error(
                "Search failed for term",
                query=term.query[:40],
                error=str(e),
            )
            continue

    logger.info(
        "All term searches complete",
        terms_searched=len(terms),
        total_results=len(all_results),
    )

    return all_results


def filter_results_by_exclusions(
    results: list[SearchResult],
    excluded_domains: list[str],
    excluded_patterns: list[str],
) -> list[SearchResult]:
    """Filter out results matching exclusion rules.

    Args:
        results: Search results to filter.
        excluded_domains: Exact domains to exclude.
        excluded_patterns: Wildcard patterns to exclude.

    Returns:
        Filtered list of results.
    """
    from snare.discovery.domain import extract_domain
    from snare.discovery.terms import is_excluded_domain, Exclusions

    exclusions = Exclusions(domains=excluded_domains, patterns=excluded_patterns)
    filtered = []

    for result in results:
        domain = extract_domain(result.url)
        if not is_excluded_domain(domain, exclusions):
            filtered.append(result)

    excluded_count = len(results) - len(filtered)
    if excluded_count > 0:
        logger.debug(
            "Filtered excluded domains",
            original=len(results),
            filtered=len(filtered),
            excluded=excluded_count,
        )

    return filtered
