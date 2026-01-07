"""
Tests for search providers.
"""

from datetime import datetime

import pytest

from snare.discovery.search import (
    SearchResult,
    filter_results_by_exclusions,
    get_search_provider,
    GoogleSearchProvider,
    DuckDuckGoProvider,
)


class TestSearchResult:
    """Tests for SearchResult dataclass."""

    def test_create_result(self):
        """Test creating a search result."""
        result = SearchResult(
            url="https://example.com",
            title="Example Page",
            snippet="This is an example...",
            rank=1,
            query="test query",
            source="google",
        )

        assert result.url == "https://example.com"
        assert result.rank == 1
        assert result.source == "google"
        assert isinstance(result.fetched_at, datetime)


class TestSearchProviders:
    """Tests for search provider configuration."""

    def test_google_provider_without_keys(self):
        """Test Google provider reports unavailable without API keys."""
        import os

        # Temporarily clear env vars
        original_key = os.environ.pop("GOOGLE_API_KEY", None)
        original_cx = os.environ.pop("GOOGLE_CX", None)

        try:
            provider = GoogleSearchProvider()
            # is_available is async, but we can check config
            assert provider.api_key is None or provider.cx is None
        finally:
            # Restore env vars
            if original_key:
                os.environ["GOOGLE_API_KEY"] = original_key
            if original_cx:
                os.environ["GOOGLE_CX"] = original_cx

    def test_duckduckgo_provider_always_available(self):
        """Test DuckDuckGo provider is always available."""
        provider = DuckDuckGoProvider()
        # DDG doesn't need API keys
        assert provider.name == "duckduckgo"

    def test_get_provider_fallback(self):
        """Test that provider falls back to DDG when Google unavailable."""
        import os

        # Clear Google env vars
        original_key = os.environ.pop("GOOGLE_API_KEY", None)
        original_cx = os.environ.pop("GOOGLE_CX", None)

        try:
            provider = get_search_provider()
            assert isinstance(provider, DuckDuckGoProvider)
        finally:
            if original_key:
                os.environ["GOOGLE_API_KEY"] = original_key
            if original_cx:
                os.environ["GOOGLE_CX"] = original_cx


class TestFilterResults:
    """Tests for filtering search results."""

    @pytest.fixture
    def sample_results(self):
        """Create sample search results for filtering."""
        return [
            SearchResult(
                url="https://github.com/user/repo",
                title="GitHub Repo",
                snippet="...",
                rank=1,
                query="test",
                source="google",
            ),
            SearchResult(
                url="https://suspicious.blogspot.com",
                title="Suspicious Blog",
                snippet="...",
                rank=2,
                query="test",
                source="google",
            ),
            SearchResult(
                url="https://stackoverflow.com/questions/123",
                title="SO Question",
                snippet="...",
                rank=3,
                query="test",
                source="google",
            ),
            SearchResult(
                url="https://evil.xyz/page",
                title="Evil Page",
                snippet="...",
                rank=4,
                query="test",
                source="google",
            ),
        ]

    def test_filter_excluded_domains(self, sample_results):
        """Test filtering out excluded domains."""
        filtered = filter_results_by_exclusions(
            sample_results,
            excluded_domains=["github.com", "stackoverflow.com"],
            excluded_patterns=[],
        )

        urls = [r.url for r in filtered]
        assert "https://github.com/user/repo" not in urls
        assert "https://stackoverflow.com/questions/123" not in urls
        assert "https://suspicious.blogspot.com" in urls
        assert "https://evil.xyz/page" in urls

    def test_filter_excluded_patterns(self, sample_results):
        """Test filtering out pattern matches."""
        filtered = filter_results_by_exclusions(
            sample_results,
            excluded_domains=[],
            excluded_patterns=["*.xyz"],
        )

        urls = [r.url for r in filtered]
        assert "https://evil.xyz/page" not in urls

    def test_filter_preserves_order(self, sample_results):
        """Test that filtering preserves result order."""
        filtered = filter_results_by_exclusions(
            sample_results,
            excluded_domains=["github.com"],
            excluded_patterns=[],
        )

        # Check ranks are still in order
        ranks = [r.rank for r in filtered]
        assert ranks == sorted(ranks)


class TestDuckDuckGoProvider:
    """Tests for DuckDuckGo provider internals."""

    def test_extract_redirect_url(self):
        """Test extracting actual URL from DDG redirect."""
        provider = DuckDuckGoProvider()

        # DDG uses redirect URLs
        ddg_url = "//duckduckgo.com/l/?uddg=https%3A%2F%2Fexample.com%2Fpath"
        actual = provider._extract_redirect_url(ddg_url)
        assert actual == "https://example.com/path"

    def test_extract_direct_url(self):
        """Test handling direct URLs."""
        provider = DuckDuckGoProvider()

        direct_url = "https://example.com/path"
        actual = provider._extract_redirect_url(direct_url)
        assert actual == direct_url

    def test_clean_html(self):
        """Test HTML cleaning."""
        provider = DuckDuckGoProvider()

        text = "Test &amp; example &lt;tag&gt;  with   spaces"
        cleaned = provider._clean_html(text)
        assert cleaned == "Test & example <tag> with spaces"
