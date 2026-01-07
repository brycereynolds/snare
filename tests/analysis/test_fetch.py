"""
Tests for content fetching.
"""

import pytest

from snare.analysis.fetch import (
    FetchConfig,
    FetchedContent,
    USER_AGENTS,
    REFERRERS,
    DEFAULT_VARIANTS,
    get_user_agent,
    get_referrer,
    calculate_content_hash,
    get_browser_variants,
    get_bot_variants,
    get_ai_variants,
    get_comprehensive_variants,
)


class TestUserAgents:
    """Tests for user agent constants and helpers."""

    def test_user_agents_not_empty(self):
        """Verify USER_AGENTS has entries."""
        assert len(USER_AGENTS) > 0

    def test_user_agents_have_expected_keys(self):
        """Verify expected user agent keys exist."""
        expected = ["chrome_win", "googlebot", "claude_code", "headless_chrome"]
        for key in expected:
            assert key in USER_AGENTS

    def test_get_user_agent_known(self):
        """Test getting a known user agent."""
        ua = get_user_agent("chrome_win")
        assert "Mozilla" in ua
        assert "Chrome" in ua

    def test_get_user_agent_unknown(self):
        """Test getting unknown user agent returns as-is."""
        custom = "Custom-Agent/1.0"
        assert get_user_agent(custom) == custom

    def test_ai_user_agents_exist(self):
        """Verify AI agent user agents are defined."""
        ai_agents = ["claude_code", "anthropic_agent", "openai_agent", "langchain", "autogpt"]
        for agent in ai_agents:
            assert agent in USER_AGENTS


class TestReferrers:
    """Tests for referrer constants and helpers."""

    def test_referrers_not_empty(self):
        """Verify REFERRERS has entries."""
        assert len(REFERRERS) > 0

    def test_get_referrer_known(self):
        """Test getting a known referrer."""
        ref = get_referrer("google")
        assert ref == "https://www.google.com/"

    def test_get_referrer_direct(self):
        """Test direct referrer is None."""
        assert get_referrer("direct") is None

    def test_get_referrer_none(self):
        """Test None referrer."""
        assert get_referrer(None) is None

    def test_get_referrer_unknown(self):
        """Test getting unknown referrer returns as-is."""
        custom = "https://custom.example.com/"
        assert get_referrer(custom) == custom


class TestContentHash:
    """Tests for content hashing."""

    def test_hash_consistency(self):
        """Test same content produces same hash."""
        content = "Hello, World!"
        hash1 = calculate_content_hash(content)
        hash2 = calculate_content_hash(content)
        assert hash1 == hash2

    def test_hash_different_content(self):
        """Test different content produces different hash."""
        hash1 = calculate_content_hash("Hello")
        hash2 = calculate_content_hash("World")
        assert hash1 != hash2

    def test_hash_format(self):
        """Test hash is SHA256 hex format."""
        hash_value = calculate_content_hash("test")
        assert len(hash_value) == 64
        assert all(c in "0123456789abcdef" for c in hash_value)


class TestDefaultVariants:
    """Tests for default variant configurations."""

    def test_default_variants_not_empty(self):
        """Verify DEFAULT_VARIANTS has entries."""
        assert len(DEFAULT_VARIANTS) > 0

    def test_default_variants_structure(self):
        """Verify variants are (user_agent, referrer) tuples."""
        for variant in DEFAULT_VARIANTS:
            assert len(variant) == 2
            user_agent, referrer = variant
            assert isinstance(user_agent, str)
            assert referrer is None or isinstance(referrer, str)


class TestVariantHelpers:
    """Tests for variant helper functions."""

    def test_browser_variants(self):
        """Test browser variants include expected user agents."""
        variants = get_browser_variants()
        user_agents = [ua for ua, _ in variants]
        assert "chrome_win" in user_agents or "chrome_mac" in user_agents

    def test_bot_variants(self):
        """Test bot variants include search bots."""
        variants = get_bot_variants()
        user_agents = [ua for ua, _ in variants]
        assert "googlebot" in user_agents

    def test_ai_variants(self):
        """Test AI variants include AI agents."""
        variants = get_ai_variants()
        user_agents = [ua for ua, _ in variants]
        assert "claude_code" in user_agents
        assert "openai_agent" in user_agents

    def test_comprehensive_variants_includes_all(self):
        """Test comprehensive variants includes browser, bot, and AI."""
        comprehensive = get_comprehensive_variants()
        user_agents = {ua for ua, _ in comprehensive}

        # Should include at least one from each category
        browser_uas = {ua for ua, _ in get_browser_variants()}
        bot_uas = {ua for ua, _ in get_bot_variants()}
        ai_uas = {ua for ua, _ in get_ai_variants()}

        assert browser_uas & user_agents  # Intersection should be non-empty
        assert bot_uas & user_agents
        assert ai_uas & user_agents


class TestFetchConfig:
    """Tests for FetchConfig."""

    def test_default_config(self):
        """Test default configuration values."""
        config = FetchConfig()
        assert config.timeout_seconds == 30
        assert config.retry_count == 3
        assert config.use_headless is True

    def test_custom_config(self):
        """Test custom configuration."""
        config = FetchConfig(
            timeout_seconds=60,
            retry_count=5,
            use_headless=False,
        )
        assert config.timeout_seconds == 60
        assert config.retry_count == 5
        assert config.use_headless is False


class TestFetchedContent:
    """Tests for FetchedContent dataclass."""

    def test_create_fetched_content(self):
        """Test creating FetchedContent."""
        from datetime import datetime

        content = FetchedContent(
            url="https://example.com",
            user_agent="chrome_win",
            referrer="google",
            status_code=200,
            content="<html></html>",
            content_hash="abc123",
            content_length=13,
            headers={"content-type": "text/html"},
            timing_ms=100,
            screenshot_path=None,
            fetched_at=datetime.utcnow(),
            strategy="httpx",
        )

        assert content.url == "https://example.com"
        assert content.status_code == 200
        assert content.error is None

    def test_fetched_content_with_error(self):
        """Test FetchedContent with error."""
        from datetime import datetime

        content = FetchedContent(
            url="https://example.com",
            user_agent="chrome_win",
            referrer=None,
            status_code=0,
            content="",
            content_hash="",
            content_length=0,
            headers={},
            timing_ms=5000,
            screenshot_path=None,
            fetched_at=datetime.utcnow(),
            strategy="httpx",
            error="Connection timeout",
        )

        assert content.error == "Connection timeout"
        assert content.status_code == 0
