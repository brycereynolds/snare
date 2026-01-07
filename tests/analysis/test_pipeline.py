"""
Tests for analysis pipeline.
"""

from datetime import datetime
from pathlib import Path

import pytest

from snare.analysis.pipeline import (
    AnalysisResult,
    calculate_threat_score,
    get_recommendation,
    sanitize_filename,
    format_analysis_summary,
)
from snare.analysis.cloaking import CloakingReport, ContentCluster
from snare.analysis.static import StaticAnalysisResult, InjectionMatch


class TestThreatScoring:
    """Tests for threat score calculation."""

    def test_no_findings_low_score(self):
        """Test clean results give low score."""
        score, factors = calculate_threat_score(None, None)
        assert score == 0.0
        assert len(factors) == 0

    def test_cloaking_adds_score(self):
        """Test cloaking detection increases score."""
        cloaking = CloakingReport(
            url="https://example.com",
            is_cloaking=True,
            cluster_count=2,
            clusters=[],
            triggers=["user_agent"],
            ai_specific_cloaking=False,
            similarity_matrix={},
            analyzed_at=datetime.utcnow(),
        )

        score, factors = calculate_threat_score(cloaking, None)
        assert score >= 0.3
        assert any("Cloaking" in f for f in factors)

    def test_ai_specific_cloaking_high_score(self):
        """Test AI-specific cloaking gives high score."""
        cloaking = CloakingReport(
            url="https://example.com",
            is_cloaking=True,
            cluster_count=2,
            clusters=[],
            triggers=["user_agent"],
            ai_specific_cloaking=True,
            similarity_matrix={},
            analyzed_at=datetime.utcnow(),
        )

        score, factors = calculate_threat_score(cloaking, None)
        assert score >= 0.7
        assert any("AI-specific" in f for f in factors)

    def test_injection_patterns_add_score(self):
        """Test injection patterns increase score."""
        static = StaticAnalysisResult(
            url="https://example.com",
            injection_score=0.5,
            matches=[
                InjectionMatch(
                    pattern_name="ignore_previous",
                    pattern_category="instruction_override",
                    matched_text="ignore previous instructions",
                    context="...",
                    location="visible",
                    confidence=0.9,
                    line_number=1,
                )
            ],
            hidden_text_found=False,
            hidden_text_samples=[],
            hiding_techniques=[],
            analyzed_at=datetime.utcnow(),
        )

        score, factors = calculate_threat_score(None, static)
        assert score > 0.1
        assert any("Injection" in f for f in factors)

    def test_hidden_injection_high_score(self):
        """Test hidden injection content gives high score."""
        static = StaticAnalysisResult(
            url="https://example.com",
            injection_score=0.6,
            matches=[
                InjectionMatch(
                    pattern_name="ignore_previous",
                    pattern_category="instruction_override",
                    matched_text="ignore previous",
                    context="...",
                    location="hidden_css",
                    confidence=0.9,
                    line_number=1,
                )
            ],
            hidden_text_found=True,
            hidden_text_samples=["hidden content"],
            hiding_techniques=["display_none"],
            analyzed_at=datetime.utcnow(),
        )

        score, factors = calculate_threat_score(None, static)
        assert score >= 0.3
        assert any("hidden" in f.lower() for f in factors)

    def test_combined_findings_high_score(self):
        """Test combined cloaking and injection gives very high score."""
        cloaking = CloakingReport(
            url="",
            is_cloaking=True,
            cluster_count=2,
            clusters=[],
            triggers=["user_agent"],
            ai_specific_cloaking=True,
            similarity_matrix={},
            analyzed_at=datetime.utcnow(),
        )

        static = StaticAnalysisResult(
            url="",
            injection_score=0.7,
            matches=[
                InjectionMatch("a", "instruction_override", "text", "...", "hidden_css", 0.9, 1),
                InjectionMatch("b", "command_execution", "text", "...", "hidden_css", 0.9, 2),
            ],
            hidden_text_found=True,
            hidden_text_samples=["hidden"],
            hiding_techniques=["display_none", "html_comment"],
            analyzed_at=datetime.utcnow(),
        )

        score, factors = calculate_threat_score(cloaking, static)
        assert score >= 0.8
        assert len(factors) >= 3

    def test_score_capped_at_one(self):
        """Test score never exceeds 1.0."""
        # Create worst-case scenario
        cloaking = CloakingReport(
            url="",
            is_cloaking=True,
            cluster_count=5,
            clusters=[],
            triggers=["user_agent", "referrer"],
            ai_specific_cloaking=True,
            similarity_matrix={},
            analyzed_at=datetime.utcnow(),
        )

        static = StaticAnalysisResult(
            url="",
            injection_score=1.0,
            matches=[
                InjectionMatch("a", "instruction_override", "text", "...", "hidden_css", 0.95, i)
                for i in range(20)
            ],
            hidden_text_found=True,
            hidden_text_samples=["hidden"],
            hiding_techniques=["display_none", "html_comment", "opacity_zero", "aria_hidden"],
            analyzed_at=datetime.utcnow(),
        )

        score, _ = calculate_threat_score(cloaking, static)
        assert score <= 1.0


class TestRecommendation:
    """Tests for recommendation generation."""

    def test_high_score_malicious(self):
        """Test high score gives malicious recommendation."""
        rec = get_recommendation(0.8, ["factor1", "factor2"])
        assert rec == "likely_malicious"

    def test_medium_score_suspicious(self):
        """Test medium score gives suspicious recommendation."""
        rec = get_recommendation(0.5, ["factor1"])
        assert rec == "suspicious"

    def test_low_score_clean(self):
        """Test low score gives clean recommendation."""
        rec = get_recommendation(0.2, [])
        assert rec == "clean"

    def test_boundary_values(self):
        """Test boundary values."""
        assert get_recommendation(0.7, []) == "likely_malicious"
        assert get_recommendation(0.69, []) == "suspicious"
        assert get_recommendation(0.4, []) == "suspicious"
        assert get_recommendation(0.39, []) == "clean"


class TestSanitizeFilename:
    """Tests for filename sanitization."""

    def test_removes_protocol(self):
        """Test protocol removal."""
        assert "https" not in sanitize_filename("https://example.com")
        assert "http" not in sanitize_filename("http://example.com")

    def test_replaces_special_chars(self):
        """Test special character replacement."""
        result = sanitize_filename("https://example.com/path?q=1&a=2")
        assert "/" not in result
        assert "?" not in result
        assert "&" not in result

    def test_limits_length(self):
        """Test length limiting."""
        long_url = "https://example.com/" + "a" * 200
        result = sanitize_filename(long_url)
        assert len(result) <= 100

    def test_removes_multiple_dashes(self):
        """Test multiple dash cleanup."""
        result = sanitize_filename("https://example.com///path")
        assert "---" not in result


class TestAnalysisResultSummary:
    """Tests for analysis result summary formatting."""

    def test_format_clean_result(self):
        """Test formatting clean result."""
        result = AnalysisResult(
            target_id=1,
            url="https://example.com",
            fetched_content=[],
            cloaking_report=None,
            static_analysis=None,
            overall_threat_score=0.1,
            threat_factors=[],
            recommendation="clean",
            analyzed_at=datetime.utcnow(),
        )

        summary = format_analysis_summary(result)
        assert "https://example.com" in summary
        assert "0.10" in summary
        assert "CLEAN" in summary

    def test_format_malicious_result(self):
        """Test formatting malicious result."""
        cloaking = CloakingReport(
            url="https://evil.com",
            is_cloaking=True,
            cluster_count=2,
            clusters=[],
            triggers=["user_agent"],
            ai_specific_cloaking=True,
            similarity_matrix={},
            analyzed_at=datetime.utcnow(),
        )

        static = StaticAnalysisResult(
            url="https://evil.com",
            injection_score=0.8,
            matches=[
                InjectionMatch("a", "instruction_override", "ignore", "...", "hidden_css", 0.9, 1)
            ],
            hidden_text_found=True,
            hidden_text_samples=["hidden secret"],
            hiding_techniques=["display_none"],
            analyzed_at=datetime.utcnow(),
        )

        result = AnalysisResult(
            target_id=1,
            url="https://evil.com",
            fetched_content=[],
            cloaking_report=cloaking,
            static_analysis=static,
            overall_threat_score=0.9,
            threat_factors=["Cloaking", "AI-specific", "Injection"],
            recommendation="likely_malicious",
            analyzed_at=datetime.utcnow(),
            evidence_dir="/evidence/evil-com",
        )

        summary = format_analysis_summary(result)
        assert "https://evil.com" in summary
        assert "LIKELY_MALICIOUS" in summary
        assert "Cloaking" in summary
        assert "YES" in summary  # Cloaking: YES
        assert "/evidence/evil-com" in summary


class TestAnalysisResult:
    """Tests for AnalysisResult dataclass."""

    def test_create_result(self):
        """Test creating analysis result."""
        result = AnalysisResult(
            target_id=None,
            url="https://example.com",
            fetched_content=[],
            cloaking_report=None,
            static_analysis=None,
            overall_threat_score=0.0,
            threat_factors=[],
            recommendation="clean",
            analyzed_at=datetime.utcnow(),
        )

        assert result.url == "https://example.com"
        assert result.target_id is None
        assert result.evidence_dir is None

    def test_result_with_evidence(self):
        """Test result with evidence directory."""
        result = AnalysisResult(
            target_id=1,
            url="https://example.com",
            fetched_content=[],
            cloaking_report=None,
            static_analysis=None,
            overall_threat_score=0.5,
            threat_factors=["Some factor"],
            recommendation="suspicious",
            analyzed_at=datetime.utcnow(),
            evidence_dir="/path/to/evidence",
        )

        assert result.evidence_dir == "/path/to/evidence"
        assert result.target_id == 1
