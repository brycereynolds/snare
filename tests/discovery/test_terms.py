"""
Tests for search term management.
"""

import tempfile
from pathlib import Path

import pytest
import yaml

from snare.discovery.terms import (
    Exclusions,
    SearchTerm,
    count_terms_by_priority,
    get_terms_by_priority,
    get_terms_by_set,
    is_excluded_domain,
    load_terms,
    load_terms_config,
)


@pytest.fixture
def sample_terms_yaml():
    """Create a sample search_terms.yaml file."""
    content = {
        "version": 1,
        "term_sets": {
            "test_set": {
                "description": "Test terms",
                "enabled": True,
                "terms": [
                    {"query": "test query 1", "priority": "high"},
                    {"query": "test query 2", "priority": "medium"},
                    {"query": "test query 3", "priority": "low"},
                ],
            },
            "disabled_set": {
                "description": "Disabled terms",
                "enabled": False,
                "terms": [
                    {"query": "disabled query", "priority": "high"},
                ],
            },
        },
        "exclusions": {
            "domains": ["github.com", "stackoverflow.com"],
            "patterns": ["*.gov", "docs.*"],
        },
        "risk_indicators": {
            "high_risk_hosts": ["*.blogspot.com"],
            "suspicious_tlds": [".xyz", ".top"],
            "new_domain_threshold": 30,
        },
    }

    with tempfile.NamedTemporaryFile(mode="w", suffix=".yaml", delete=False) as f:
        yaml.dump(content, f)
        return Path(f.name)


class TestLoadTerms:
    """Tests for loading search terms from YAML."""

    def test_load_terms_from_file(self, sample_terms_yaml):
        """Test loading terms from a YAML file."""
        terms = load_terms(sample_terms_yaml)

        assert len(terms) == 3  # Only enabled terms
        assert all(isinstance(t, SearchTerm) for t in terms)

    def test_load_terms_excludes_disabled_sets(self, sample_terms_yaml):
        """Test that disabled term sets are not loaded."""
        terms = load_terms(sample_terms_yaml)

        queries = [t.query for t in terms]
        assert "disabled query" not in queries

    def test_load_terms_config(self, sample_terms_yaml):
        """Test loading full config including exclusions."""
        config = load_terms_config(sample_terms_yaml)

        assert len(config.terms) == 3
        assert "github.com" in config.exclusions.domains
        assert ".xyz" in config.risk_indicators.suspicious_tlds
        assert config.risk_indicators.new_domain_threshold == 30

    def test_load_terms_file_not_found(self):
        """Test error when file doesn't exist."""
        with pytest.raises(FileNotFoundError):
            load_terms(Path("/nonexistent/path.yaml"))


class TestSearchTerm:
    """Tests for SearchTerm dataclass."""

    def test_create_term(self):
        """Test creating a SearchTerm."""
        term = SearchTerm(
            query="test query",
            priority="high",
            term_set="test",
        )

        assert term.query == "test query"
        assert term.priority == "high"
        assert term.term_set == "test"
        assert term.notes is None
        assert term.enabled is True

    def test_invalid_priority(self):
        """Test that invalid priority raises error."""
        with pytest.raises(ValueError):
            SearchTerm(
                query="test",
                priority="invalid",
                term_set="test",
            )


class TestTermFiltering:
    """Tests for filtering terms."""

    @pytest.fixture
    def terms(self):
        """Create sample terms for filtering tests."""
        return [
            SearchTerm(query="q1", priority="high", term_set="set_a"),
            SearchTerm(query="q2", priority="high", term_set="set_b"),
            SearchTerm(query="q3", priority="medium", term_set="set_a"),
            SearchTerm(query="q4", priority="low", term_set="set_a"),
            SearchTerm(query="q5", priority="low", term_set="set_b"),
        ]

    def test_get_terms_by_priority(self, terms):
        """Test filtering by priority."""
        high = get_terms_by_priority(terms, "high")
        assert len(high) == 2
        assert all(t.priority == "high" for t in high)

        low = get_terms_by_priority(terms, "low")
        assert len(low) == 2

    def test_get_terms_by_set(self, terms):
        """Test filtering by term set."""
        set_a = get_terms_by_set(terms, "set_a")
        assert len(set_a) == 3
        assert all(t.term_set == "set_a" for t in set_a)

    def test_count_terms_by_priority(self, terms):
        """Test counting terms by priority."""
        counts = count_terms_by_priority(terms)

        assert counts["high"] == 2
        assert counts["medium"] == 1
        assert counts["low"] == 2


class TestExclusions:
    """Tests for domain exclusion matching."""

    @pytest.fixture
    def exclusions(self):
        """Create sample exclusions."""
        return Exclusions(
            domains=["github.com", "stackoverflow.com", "anthropic.com"],
            patterns=["*.gov", "*.edu", "docs.*"],
        )

    def test_exact_domain_excluded(self, exclusions):
        """Test exact domain matching."""
        assert is_excluded_domain("github.com", exclusions) is True
        assert is_excluded_domain("GitHub.com", exclusions) is True  # Case insensitive
        assert is_excluded_domain("example.com", exclusions) is False

    def test_pattern_excluded(self, exclusions):
        """Test wildcard pattern matching."""
        assert is_excluded_domain("whitehouse.gov", exclusions) is True
        assert is_excluded_domain("mit.edu", exclusions) is True
        assert is_excluded_domain("docs.python.org", exclusions) is True

    def test_non_excluded(self, exclusions):
        """Test domains that should not be excluded."""
        assert is_excluded_domain("suspicious.blogspot.com", exclusions) is False
        assert is_excluded_domain("evil.xyz", exclusions) is False
