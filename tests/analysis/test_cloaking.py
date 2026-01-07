"""
Tests for cloaking detection.
"""

from datetime import datetime

import pytest

from snare.analysis.cloaking import (
    ContentCluster,
    CloakingReport,
    normalize_html,
    calculate_similarity,
    is_error_page,
    is_blocked_page,
    get_variant_key,
    cluster_content,
    identify_triggers,
    check_ai_specific_cloaking,
    get_cloaking_summary,
    is_ai_targeted,
)
from snare.analysis.fetch import FetchedContent


def make_fetched(
    user_agent: str,
    referrer: str | None,
    content: str,
    status_code: int = 200,
) -> FetchedContent:
    """Helper to create FetchedContent for testing."""
    from snare.analysis.fetch import calculate_content_hash

    return FetchedContent(
        url="https://example.com",
        user_agent=user_agent,
        referrer=referrer,
        status_code=status_code,
        content=content,
        content_hash=calculate_content_hash(content),
        content_length=len(content),
        headers={},
        timing_ms=100,
        screenshot_path=None,
        fetched_at=datetime.utcnow(),
        strategy="httpx",
    )


class TestNormalizeHtml:
    """Tests for HTML normalization."""

    def test_removes_whitespace(self):
        """Test whitespace normalization."""
        html = "<p>  Hello   World  </p>"
        normalized = normalize_html(html)
        assert "  " not in normalized

    def test_removes_timestamps(self):
        """Test timestamp removal."""
        html = "<p>Generated at 2024-01-15T10:30:00</p>"
        normalized = normalize_html(html)
        assert "2024-01-15" not in normalized
        assert "[timestamp]" in normalized

    def test_removes_hashes(self):
        """Test hash/session ID removal."""
        html = "<p>Session: abc123def456789012345678901234567890</p>"
        normalized = normalize_html(html)
        assert "abc123def456789012345678901234567890" not in normalized

    def test_lowercase(self):
        """Test content is lowercased."""
        html = "<p>HELLO World</p>"
        normalized = normalize_html(html)
        assert normalized == normalize_html(normalized)  # Should be idempotent


class TestCalculateSimilarity:
    """Tests for content similarity calculation."""

    def test_identical_content(self):
        """Test identical content has similarity 1.0."""
        html = "<html><body><p>Hello World</p></body></html>"
        similarity = calculate_similarity(html, html)
        assert similarity == 1.0

    def test_completely_different(self):
        """Test completely different content has low similarity."""
        html_a = "<html><body><p>Alpha Beta Gamma</p></body></html>"
        html_b = "<html><body><p>One Two Three Four Five Six Seven</p></body></html>"
        similarity = calculate_similarity(html_a, html_b)
        assert similarity < 0.5

    def test_similar_content(self):
        """Test similar content has high similarity."""
        html_a = "<html><body><p>Welcome to our website!</p></body></html>"
        html_b = "<html><body><p>Welcome to our website! Updated today.</p></body></html>"
        similarity = calculate_similarity(html_a, html_b)
        assert similarity > 0.7

    def test_empty_content(self):
        """Test empty content handling."""
        assert calculate_similarity("", "") == 1.0
        assert calculate_similarity("content", "") == 0.0
        assert calculate_similarity("", "content") == 0.0


class TestErrorPageDetection:
    """Tests for error page detection."""

    def test_404_status(self):
        """Test 404 status is detected."""
        assert is_error_page("<html>Page</html>", 404) is True

    def test_500_status(self):
        """Test 500 status is detected."""
        assert is_error_page("<html>Page</html>", 500) is True

    def test_error_text_in_content(self):
        """Test error text detection."""
        assert is_error_page("<html>404 Not Found</html>", 200) is True
        assert is_error_page("<html>Page not found</html>", 200) is True
        assert is_error_page("<html>Something went wrong</html>", 200) is True

    def test_normal_page(self):
        """Test normal page is not flagged."""
        assert is_error_page("<html><body>Normal content</body></html>", 200) is False


class TestBlockedPageDetection:
    """Tests for blocked/captcha page detection."""

    def test_403_status(self):
        """Test 403 status is detected."""
        assert is_blocked_page("<html>Forbidden</html>", 403) is True

    def test_captcha_text(self):
        """Test captcha text detection."""
        assert is_blocked_page("<html>Please complete the captcha</html>", 200) is True
        assert is_blocked_page("<html>Are you a robot?</html>", 200) is True
        assert is_blocked_page("<html>Prove you are human</html>", 200) is True

    def test_cloudflare_detection(self):
        """Test Cloudflare detection."""
        assert is_blocked_page("<html>Cloudflare DDoS protection</html>", 200) is True

    def test_normal_page(self):
        """Test normal page is not flagged."""
        assert is_blocked_page("<html><body>Normal content</body></html>", 200) is False


class TestVariantKey:
    """Tests for variant key generation."""

    def test_with_referrer(self):
        """Test key with referrer."""
        key = get_variant_key("chrome_win", "google")
        assert key == "chrome_win+google"

    def test_without_referrer(self):
        """Test key without referrer."""
        key = get_variant_key("chrome_win", None)
        assert key == "chrome_win+direct"


class TestContentClustering:
    """Tests for content clustering."""

    def test_single_cluster_identical(self):
        """Test identical content goes to one cluster."""
        content = "<html><body>Same content</body></html>"
        fetched = [
            make_fetched("chrome_win", "google", content),
            make_fetched("firefox", "google", content),
            make_fetched("googlebot", None, content),
        ]

        clusters = cluster_content(fetched)
        assert len(clusters) == 1
        assert len(clusters[0].variants) == 3

    def test_multiple_clusters_different(self):
        """Test different content goes to different clusters."""
        content_a = "<html><body>Content version A with lots of unique text</body></html>"
        content_b = "<html><body>Completely different content B for testing</body></html>"

        fetched = [
            make_fetched("chrome_win", "google", content_a),
            make_fetched("firefox", "google", content_a),
            make_fetched("googlebot", None, content_b),
        ]

        clusters = cluster_content(fetched, threshold=0.9)
        assert len(clusters) == 2

    def test_filters_failed_fetches(self):
        """Test failed fetches are filtered out."""
        content = "<html><body>Content</body></html>"
        fetched = [
            make_fetched("chrome_win", "google", content),
            FetchedContent(
                url="https://example.com",
                user_agent="firefox",
                referrer="google",
                status_code=0,
                content="",
                content_hash="",
                content_length=0,
                headers={},
                timing_ms=5000,
                screenshot_path=None,
                fetched_at=datetime.utcnow(),
                strategy="httpx",
                error="Timeout",
            ),
        ]

        clusters = cluster_content(fetched)
        assert len(clusters) == 1


class TestTriggerIdentification:
    """Tests for cloaking trigger identification."""

    def test_user_agent_trigger(self):
        """Test user agent trigger detection."""
        content_browser = "<html><body>Browser content</body></html>"
        content_bot = "<html><body>Bot content completely different</body></html>"

        fetched = [
            make_fetched("chrome_win", "google", content_browser),
            make_fetched("googlebot", None, content_bot),
        ]

        clusters = cluster_content(fetched, threshold=0.9)
        triggers = identify_triggers(clusters, fetched)

        assert "user_agent" in triggers


class TestAISpecificCloaking:
    """Tests for AI-specific cloaking detection."""

    def test_ai_gets_different_content(self):
        """Test detection when AI agents get different content."""
        content_browser = "<html><body>Normal browser content here</body></html>"
        content_ai = "<html><body>Injection content for AI agents only</body></html>"

        clusters = [
            ContentCluster(
                content_hash="hash1",
                variants=["chrome_win+google", "firefox+google"],
                sample_length=100,
                is_error_page=False,
                is_blocked=False,
            ),
            ContentCluster(
                content_hash="hash2",
                variants=["claude_code+direct", "openai_agent+direct"],
                sample_length=100,
                is_error_page=False,
                is_blocked=False,
            ),
        ]

        similarity_matrix = {
            "chrome_win+google": {"chrome_win+google": 1.0, "claude_code+direct": 0.3},
            "claude_code+direct": {"chrome_win+google": 0.3, "claude_code+direct": 1.0},
        }

        is_ai_specific = check_ai_specific_cloaking(clusters, similarity_matrix)
        assert is_ai_specific is True

    def test_same_content_for_all(self):
        """Test no AI-specific when all get same content."""
        clusters = [
            ContentCluster(
                content_hash="hash1",
                variants=["chrome_win+google", "claude_code+direct", "googlebot+direct"],
                sample_length=100,
                is_error_page=False,
                is_blocked=False,
            ),
        ]

        similarity_matrix = {
            "chrome_win+google": {"chrome_win+google": 1.0, "claude_code+direct": 0.98},
            "claude_code+direct": {"chrome_win+google": 0.98, "claude_code+direct": 1.0},
        }

        is_ai_specific = check_ai_specific_cloaking(clusters, similarity_matrix)
        assert is_ai_specific is False


class TestCloakingReport:
    """Tests for CloakingReport creation and helpers."""

    def test_cloaking_summary_no_cloaking(self):
        """Test summary when no cloaking detected."""
        report = CloakingReport(
            url="https://example.com",
            is_cloaking=False,
            cluster_count=1,
            clusters=[],
            triggers=[],
            ai_specific_cloaking=False,
            similarity_matrix={},
            analyzed_at=datetime.utcnow(),
        )

        summary = get_cloaking_summary(report)
        assert "No cloaking detected" in summary

    def test_cloaking_summary_with_cloaking(self):
        """Test summary when cloaking detected."""
        report = CloakingReport(
            url="https://example.com",
            is_cloaking=True,
            cluster_count=2,
            clusters=[],
            triggers=["user_agent"],
            ai_specific_cloaking=True,
            similarity_matrix={},
            analyzed_at=datetime.utcnow(),
        )

        summary = get_cloaking_summary(report)
        assert "Cloaking detected" in summary
        assert "AI-SPECIFIC" in summary

    def test_is_ai_targeted_helper(self):
        """Test is_ai_targeted helper function."""
        targeted = CloakingReport(
            url="", is_cloaking=True, cluster_count=2, clusters=[], triggers=[],
            ai_specific_cloaking=True, similarity_matrix={}, analyzed_at=datetime.utcnow(),
        )

        not_targeted = CloakingReport(
            url="", is_cloaking=True, cluster_count=2, clusters=[], triggers=[],
            ai_specific_cloaking=False, similarity_matrix={}, analyzed_at=datetime.utcnow(),
        )

        no_cloaking = CloakingReport(
            url="", is_cloaking=False, cluster_count=1, clusters=[], triggers=[],
            ai_specific_cloaking=False, similarity_matrix={}, analyzed_at=datetime.utcnow(),
        )

        assert is_ai_targeted(targeted) is True
        assert is_ai_targeted(not_targeted) is False
        assert is_ai_targeted(no_cloaking) is False
