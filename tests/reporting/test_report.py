"""
Tests for the report generator module.
"""

import json
from datetime import datetime, timezone

import pytest

from snare.reporting.report import (
    ReportData,
    ReportFormat,
    ReportGenerator,
    ReportOptions,
    ThreatEntry,
    TimelineEvent,
)


class TestReportFormat:
    """Tests for ReportFormat enum."""

    def test_all_formats_exist(self):
        """Test all expected formats exist."""
        assert ReportFormat.HTML.value == "html"
        assert ReportFormat.MARKDOWN.value == "md"
        assert ReportFormat.JSON.value == "json"


class TestReportOptions:
    """Tests for ReportOptions dataclass."""

    def test_default_options(self):
        """Test default report options."""
        options = ReportOptions()

        assert options.format == ReportFormat.MARKDOWN
        assert options.title == "Snare Threat Report"
        assert options.since is None
        assert options.include_clean is False
        assert options.include_timeline is True
        assert options.include_details is True
        assert options.max_details == 20
        assert options.output_path is None

    def test_custom_options(self):
        """Test custom report options."""
        now = datetime.now(timezone.utc)
        options = ReportOptions(
            format=ReportFormat.HTML,
            title="Weekly Security Report",
            since=now,
            include_clean=True,
            include_timeline=False,
            include_details=True,
            max_details=10,
            output_path="/tmp/report.html",
        )

        assert options.format == ReportFormat.HTML
        assert options.title == "Weekly Security Report"
        assert options.since == now
        assert options.include_clean is True
        assert options.include_timeline is False
        assert options.max_details == 10


class TestThreatEntry:
    """Tests for ThreatEntry dataclass."""

    def test_create_entry(self):
        """Test creating a threat entry."""
        now = datetime.now(timezone.utc)
        entry = ThreatEntry(
            target_id=1,
            url="https://evil.com/inject",
            domain="evil.com",
            status="confirmed",
            threat_score=0.95,
            first_seen=now,
            last_checked=now,
            threat_factors=["injection", "cloaking"],
            evidence_path="/evidence/evil.com",
        )

        assert entry.target_id == 1
        assert entry.url == "https://evil.com/inject"
        assert entry.domain == "evil.com"
        assert entry.status == "confirmed"
        assert entry.threat_score == 0.95
        assert len(entry.threat_factors) == 2

    def test_default_values(self):
        """Test default values for optional fields."""
        now = datetime.now(timezone.utc)
        entry = ThreatEntry(
            target_id=1,
            url="https://test.com",
            domain="test.com",
            status="suspicious",
            threat_score=0.6,
            first_seen=now,
            last_checked=None,
        )

        assert entry.threat_factors == []
        assert entry.evidence_path is None


class TestTimelineEvent:
    """Tests for TimelineEvent dataclass."""

    def test_create_event(self):
        """Test creating a timeline event."""
        now = datetime.now(timezone.utc)
        event = TimelineEvent(
            timestamp=now,
            event_type="discovery",
            description="New target discovered",
            target_url="https://example.com",
            severity="warning",
        )

        assert event.timestamp == now
        assert event.event_type == "discovery"
        assert event.description == "New target discovered"
        assert event.target_url == "https://example.com"
        assert event.severity == "warning"

    def test_default_severity(self):
        """Test default severity value."""
        now = datetime.now(timezone.utc)
        event = TimelineEvent(
            timestamp=now,
            event_type="analysis",
            description="Analysis completed",
        )

        assert event.severity == "info"
        assert event.target_url is None


class TestReportData:
    """Tests for ReportData dataclass."""

    def test_create_report_data(self):
        """Test creating report data."""
        now = datetime.now(timezone.utc)
        data = ReportData(
            generated_at=now,
            period_start=now,
            period_end=now,
            total_targets=100,
            clean_count=80,
            suspicious_count=15,
            confirmed_count=5,
            pending_count=0,
            threats=[],
            timeline=[],
            top_domains=[],
            ioc_count=10,
            discovery_count=50,
        )

        assert data.total_targets == 100
        assert data.clean_count == 80
        assert data.suspicious_count == 15
        assert data.confirmed_count == 5


class TestReportGenerator:
    """Tests for ReportGenerator class."""

    @pytest.fixture
    def sample_data(self):
        """Create sample report data."""
        now = datetime.now(timezone.utc)
        return ReportData(
            generated_at=now,
            period_start=now,
            period_end=now,
            total_targets=10,
            clean_count=5,
            suspicious_count=3,
            confirmed_count=2,
            pending_count=0,
            threats=[
                ThreatEntry(
                    target_id=1,
                    url="https://evil.com/inject",
                    domain="evil.com",
                    status="confirmed",
                    threat_score=0.95,
                    first_seen=now,
                    last_checked=now,
                    threat_factors=["injection"],
                ),
                ThreatEntry(
                    target_id=2,
                    url="https://suspicious.com/page",
                    domain="suspicious.com",
                    status="suspicious",
                    threat_score=0.65,
                    first_seen=now,
                    last_checked=None,
                    threat_factors=["cloaking"],
                ),
            ],
            timeline=[
                TimelineEvent(
                    timestamp=now,
                    event_type="discovery",
                    description="Target discovered",
                    target_url="https://evil.com",
                    severity="critical",
                ),
            ],
            top_domains=[
                ("evil.com", 3, 0.95),
                ("suspicious.com", 2, 0.65),
            ],
            ioc_count=5,
            discovery_count=20,
        )

    def test_generate_markdown(self, sample_data):
        """Test Markdown report generation."""
        generator = ReportGenerator()
        options = ReportOptions(format=ReportFormat.MARKDOWN)

        result = generator._generate_markdown(sample_data, options)

        # Check main sections
        assert "# Snare Threat Report" in result
        assert "## Executive Summary" in result
        assert "## Threat Overview" in result
        assert "## Top Threat Domains" in result

        # Check content
        assert "evil.com" in result
        assert "suspicious.com" in result
        assert "Confirmed Threats" in result
        assert "0.95" in result

    def test_generate_html(self, sample_data):
        """Test HTML report generation."""
        generator = ReportGenerator()
        options = ReportOptions(format=ReportFormat.HTML)

        result = generator._generate_html(sample_data, options)

        # Check HTML structure
        assert "<!DOCTYPE html>" in result
        assert "<html" in result
        assert "</html>" in result
        assert "<style>" in result

        # Check content
        assert "Snare Threat Report" in result
        assert "evil.com" in result
        assert "2" in result  # confirmed count

    def test_generate_json(self, sample_data):
        """Test JSON report generation."""
        generator = ReportGenerator()
        options = ReportOptions(format=ReportFormat.JSON)

        result = generator._generate_json(sample_data, options)
        data = json.loads(result)

        # Check structure
        assert "metadata" in data
        assert "summary" in data
        assert "threats" in data
        assert "top_domains" in data

        # Check values
        assert data["summary"]["total_targets"] == 10
        assert data["summary"]["confirmed_count"] == 2
        assert len(data["threats"]) == 2
        assert len(data["top_domains"]) == 2

    def test_generate_summary_section(self, sample_data):
        """Test summary section generation."""
        generator = ReportGenerator()
        lines = generator._generate_summary_section(sample_data)
        content = "\n".join(lines)

        assert "Executive Summary" in content
        assert "Key Metrics" in content
        assert "Total Targets | 10" in content
        assert "Confirmed Threats | 2" in content
        assert "Risk Assessment" in content  # Should appear due to confirmed threats

    def test_generate_threat_table(self, sample_data):
        """Test threat table generation."""
        generator = ReportGenerator()
        options = ReportOptions()
        lines = generator._generate_threat_table(sample_data, options)
        content = "\n".join(lines)

        assert "## Threat Overview" in content
        assert "Confirmed Threats" in content
        assert "evil.com" in content
        assert "0.95" in content
        assert "Suspicious Targets" in content
        assert "suspicious.com" in content

    def test_generate_timeline(self, sample_data):
        """Test timeline generation."""
        generator = ReportGenerator()
        lines = generator._generate_timeline(sample_data)
        content = "\n".join(lines)

        assert "Recent Activity Timeline" in content
        assert "Target discovered" in content

    def test_generate_detail_section(self, sample_data):
        """Test detail section generation."""
        generator = ReportGenerator()
        options = ReportOptions(include_details=True, max_details=10)
        lines = generator._generate_detail_section(sample_data, options)
        content = "\n".join(lines)

        assert "Threat Details" in content
        assert "evil.com" in content
        assert "https://evil.com/inject" in content
        assert "0.95" in content
        assert "injection" in content

    def test_no_timeline_option(self, sample_data):
        """Test that timeline is excluded when disabled."""
        generator = ReportGenerator()
        options = ReportOptions(include_timeline=False)

        result = generator._generate_markdown(sample_data, options)

        assert "Recent Activity Timeline" not in result

    def test_no_details_option(self, sample_data):
        """Test that details are excluded when disabled."""
        generator = ReportGenerator()
        options = ReportOptions(include_details=False)

        result = generator._generate_markdown(sample_data, options)

        assert "## Threat Details" not in result

    def test_json_excludes_timeline_when_disabled(self, sample_data):
        """Test JSON excludes timeline when disabled."""
        generator = ReportGenerator()
        options = ReportOptions(format=ReportFormat.JSON, include_timeline=False)

        result = generator._generate_json(sample_data, options)
        data = json.loads(result)

        assert data["timeline"] == []

    def test_domain_section(self, sample_data):
        """Test domain section generation."""
        generator = ReportGenerator()
        lines = generator._generate_domain_section(sample_data)
        content = "\n".join(lines)

        assert "Top Threat Domains" in content
        assert "evil.com" in content
        assert "suspicious.com" in content
        assert "3" in content  # Target count for evil.com

    def test_max_details_limit(self):
        """Test that max_details limits entries."""
        now = datetime.now(timezone.utc)

        # Create 30 confirmed threats
        threats = [
            ThreatEntry(
                target_id=i,
                url=f"https://threat{i}.com",
                domain=f"threat{i}.com",
                status="confirmed",
                threat_score=0.9,
                first_seen=now,
                last_checked=now,
            )
            for i in range(30)
        ]

        data = ReportData(
            generated_at=now,
            period_start=now,
            period_end=now,
            total_targets=30,
            clean_count=0,
            suspicious_count=0,
            confirmed_count=30,
            pending_count=0,
            threats=threats,
            timeline=[],
            top_domains=[],
            ioc_count=0,
            discovery_count=0,
        )

        generator = ReportGenerator()
        options = ReportOptions(max_details=5)
        lines = generator._generate_detail_section(data, options)

        # Count threat detail sections (### threat.com)
        section_count = sum(1 for line in lines if line.startswith("### threat"))
        assert section_count == 5


class TestReportGeneratorEdgeCases:
    """Tests for edge cases in report generation."""

    def test_empty_threats(self):
        """Test report with no threats."""
        now = datetime.now(timezone.utc)
        data = ReportData(
            generated_at=now,
            period_start=None,
            period_end=now,
            total_targets=0,
            clean_count=0,
            suspicious_count=0,
            confirmed_count=0,
            pending_count=0,
            threats=[],
            timeline=[],
            top_domains=[],
            ioc_count=0,
            discovery_count=0,
        )

        generator = ReportGenerator()
        options = ReportOptions()
        result = generator._generate_markdown(data, options)

        assert "Snare Threat Report" in result
        assert "Total Targets | 0" in result
        # Should not have Risk Assessment section
        assert "Risk Assessment" not in result

    def test_no_period_start(self):
        """Test report without period start date."""
        now = datetime.now(timezone.utc)
        data = ReportData(
            generated_at=now,
            period_start=None,
            period_end=now,
            total_targets=5,
            clean_count=5,
            suspicious_count=0,
            confirmed_count=0,
            pending_count=0,
            threats=[],
            timeline=[],
            top_domains=[],
            ioc_count=0,
            discovery_count=0,
        )

        generator = ReportGenerator()
        options = ReportOptions()
        result = generator._generate_markdown(data, options)

        # Should not have "Period:" line
        assert "**Period:**" not in result

    def test_long_threat_factors(self):
        """Test handling of many threat factors."""
        now = datetime.now(timezone.utc)
        data = ReportData(
            generated_at=now,
            period_start=now,
            period_end=now,
            total_targets=1,
            clean_count=0,
            suspicious_count=0,
            confirmed_count=1,
            pending_count=0,
            threats=[
                ThreatEntry(
                    target_id=1,
                    url="https://evil.com",
                    domain="evil.com",
                    status="confirmed",
                    threat_score=0.95,
                    first_seen=now,
                    last_checked=now,
                    threat_factors=["factor1", "factor2", "factor3", "factor4", "factor5"],
                ),
            ],
            timeline=[],
            top_domains=[],
            ioc_count=0,
            discovery_count=0,
        )

        generator = ReportGenerator()
        options = ReportOptions()
        lines = generator._generate_threat_table(data, options)
        content = "\n".join(lines)

        # Should only show first 3 factors in table
        assert "factor1, factor2, factor3" in content
