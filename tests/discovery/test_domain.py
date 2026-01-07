"""
Tests for domain intelligence.
"""

from datetime import date, timedelta

import pytest

from snare.discovery.domain import (
    DomainInfo,
    calculate_domain_risk_score,
    domains_match,
    extract_domain,
    get_base_domain,
    get_tld,
    has_suspicious_tld,
    is_free_hosting,
    is_suspicious_domain,
)


class TestExtractDomain:
    """Tests for domain extraction from URLs."""

    def test_basic_url(self):
        """Test extracting domain from standard URL."""
        assert extract_domain("https://example.com/path") == "example.com"
        assert extract_domain("http://example.com") == "example.com"

    def test_url_with_www(self):
        """Test that www prefix is removed."""
        assert extract_domain("https://www.example.com") == "example.com"

    def test_url_with_port(self):
        """Test extracting domain when port is present."""
        assert extract_domain("https://example.com:8080/path") == "example.com"

    def test_url_with_subdomain(self):
        """Test preserving subdomains."""
        assert extract_domain("https://blog.example.com") == "blog.example.com"
        assert extract_domain("https://sub.domain.example.com") == "sub.domain.example.com"

    def test_url_without_scheme(self):
        """Test handling URLs without http(s)."""
        assert extract_domain("example.com/path") == "example.com"

    def test_case_normalization(self):
        """Test that domains are lowercased."""
        assert extract_domain("https://EXAMPLE.COM") == "example.com"

    def test_complex_urls(self):
        """Test various URL formats."""
        # Query strings and fragments are handled
        assert extract_domain("https://example.com/path?q=1#hash") == "example.com"


class TestFreeHosting:
    """Tests for free hosting detection."""

    def test_blogspot(self):
        """Test Blogspot detection."""
        assert is_free_hosting("suspicious.blogspot.com") is True
        assert is_free_hosting("test.blogspot.com") is True

    def test_common_free_hosts(self):
        """Test other common free hosting platforms."""
        assert is_free_hosting("mysite.pages.dev") is True
        assert is_free_hosting("mysite.netlify.app") is True
        assert is_free_hosting("mysite.vercel.app") is True
        assert is_free_hosting("user.github.io") is True
        assert is_free_hosting("user.gitlab.io") is True
        assert is_free_hosting("blog.medium.com") is True

    def test_not_free_hosting(self):
        """Test domains that are not free hosting."""
        assert is_free_hosting("example.com") is False
        assert is_free_hosting("company.io") is False
        assert is_free_hosting("blog.company.com") is False


class TestSuspiciousTLD:
    """Tests for suspicious TLD detection."""

    def test_suspicious_tlds(self):
        """Test detection of suspicious TLDs."""
        assert has_suspicious_tld("evil.xyz") is True
        assert has_suspicious_tld("spam.top") is True
        assert has_suspicious_tld("phishing.click") is True
        assert has_suspicious_tld("malware.monster") is True

    def test_normal_tlds(self):
        """Test that normal TLDs are not flagged."""
        assert has_suspicious_tld("example.com") is False
        assert has_suspicious_tld("example.org") is False
        assert has_suspicious_tld("example.net") is False
        assert has_suspicious_tld("example.io") is False
        assert has_suspicious_tld("example.dev") is False


class TestGetTLD:
    """Tests for TLD extraction."""

    def test_simple_tld(self):
        """Test extracting simple TLDs."""
        assert get_tld("example.com") == ".com"
        assert get_tld("example.org") == ".org"
        assert get_tld("example.xyz") == ".xyz"

    def test_with_subdomains(self):
        """Test TLD extraction with subdomains."""
        assert get_tld("sub.example.com") == ".com"
        assert get_tld("deep.sub.example.io") == ".io"


class TestGetBaseDomain:
    """Tests for base domain extraction."""

    def test_simple_domain(self):
        """Test extracting base from simple domain."""
        assert get_base_domain("example.com") == "example.com"

    def test_with_subdomain(self):
        """Test extracting base from subdomain."""
        assert get_base_domain("sub.example.com") == "example.com"
        assert get_base_domain("deep.sub.example.com") == "example.com"


class TestDomainsMatch:
    """Tests for domain matching."""

    def test_exact_match(self):
        """Test exact domain matching."""
        assert domains_match("example.com", "example.com") is True

    def test_www_differences(self):
        """Test matching with www prefix differences."""
        assert domains_match("www.example.com", "example.com") is True
        assert domains_match("example.com", "www.example.com") is True

    def test_case_insensitive(self):
        """Test case insensitive matching."""
        assert domains_match("Example.COM", "example.com") is True

    def test_no_match(self):
        """Test non-matching domains."""
        assert domains_match("example.com", "other.com") is False


class TestIsSuspiciousDomain:
    """Tests for suspicious domain detection."""

    def test_new_domain_suspicious(self):
        """Test that new domains are flagged."""
        info = DomainInfo(
            domain="new.com",
            age_days=5,
        )
        assert is_suspicious_domain(info, max_age_days=30) is True

    def test_old_domain_not_suspicious(self):
        """Test that old domains are not flagged."""
        info = DomainInfo(
            domain="old.com",
            age_days=365,
        )
        assert is_suspicious_domain(info, max_age_days=30) is False

    def test_free_hosting_suspicious(self):
        """Test that free hosting is flagged."""
        info = DomainInfo(
            domain="test.blogspot.com",
            age_days=365,
            is_free_hosting=True,
        )
        assert is_suspicious_domain(info) is True

    def test_suspicious_tld_flagged(self):
        """Test that suspicious TLDs are flagged."""
        info = DomainInfo(
            domain="test.xyz",
            age_days=365,
            has_suspicious_tld=True,
        )
        assert is_suspicious_domain(info) is True


class TestRiskScoring:
    """Tests for domain risk scoring."""

    def test_very_new_domain_high_score(self):
        """Test that very new domains get high scores."""
        info = DomainInfo(
            domain="new.com",
            age_days=3,
        )
        score, factors = calculate_domain_risk_score(info)

        assert score >= 0.4
        assert any("new" in f.lower() for f in factors)

    def test_free_hosting_adds_score(self):
        """Test that free hosting increases score."""
        info = DomainInfo(
            domain="test.blogspot.com",
            age_days=100,
            is_free_hosting=True,
        )
        score, factors = calculate_domain_risk_score(info)

        assert score >= 0.2
        assert any("free hosting" in f.lower() for f in factors)

    def test_suspicious_tld_adds_score(self):
        """Test that suspicious TLD increases score."""
        info = DomainInfo(
            domain="test.xyz",
            age_days=100,
            has_suspicious_tld=True,
        )
        score, factors = calculate_domain_risk_score(info)

        assert score >= 0.2
        assert any("tld" in f.lower() for f in factors)

    def test_combined_factors(self):
        """Test that multiple factors combine."""
        info = DomainInfo(
            domain="evil.xyz",
            age_days=5,
            is_free_hosting=False,
            has_suspicious_tld=True,
        )
        score, factors = calculate_domain_risk_score(info)

        # New domain + suspicious TLD
        assert score >= 0.5
        assert len(factors) >= 2

    def test_score_capped_at_one(self):
        """Test that score doesn't exceed 1.0."""
        info = DomainInfo(
            domain="evil.xyz",
            age_days=1,
            is_free_hosting=True,
            has_suspicious_tld=True,
            registrant_org="Privacy Protection Inc",
        )
        score, factors = calculate_domain_risk_score(info)

        assert score <= 1.0

    def test_established_domain_low_score(self):
        """Test that established domains get low scores."""
        info = DomainInfo(
            domain="established.com",
            age_days=1000,
            is_free_hosting=False,
            has_suspicious_tld=False,
        )
        score, factors = calculate_domain_risk_score(info)

        assert score < 0.3
