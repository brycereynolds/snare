"""
Tests for the IOC exporter module.
"""

import json
from datetime import datetime, timezone

import pytest

from snare.reporting.export import (
    ExportFormat,
    ExportOptions,
    IOCEntry,
    IOCExporter,
    create_misp_event,
    create_stix_bundle,
    create_stix_indicator,
)


class TestExportFormat:
    """Tests for ExportFormat enum."""

    def test_all_formats_exist(self):
        """Test all expected formats exist."""
        assert ExportFormat.JSON.value == "json"
        assert ExportFormat.CSV.value == "csv"
        assert ExportFormat.STIX.value == "stix"
        assert ExportFormat.MISP.value == "misp"
        assert ExportFormat.MARKDOWN.value == "md"


class TestIOCEntry:
    """Tests for IOCEntry dataclass."""

    def test_create_entry(self):
        """Test creating an IOC entry."""
        now = datetime.now(timezone.utc)
        entry = IOCEntry(
            type="url",
            value="https://malicious.example.com/payload",
            confidence="high",
            threat_score=0.95,
            first_seen=now,
            last_seen=now,
            context="Prompt injection payload",
            tags=["prompt-injection", "confirmed"],
            target_ids=[1, 2],
        )

        assert entry.type == "url"
        assert entry.value == "https://malicious.example.com/payload"
        assert entry.confidence == "high"
        assert entry.threat_score == 0.95
        assert len(entry.tags) == 2
        assert len(entry.target_ids) == 2

    def test_to_dict(self):
        """Test converting entry to dictionary."""
        now = datetime.now(timezone.utc)
        entry = IOCEntry(
            type="domain",
            value="evil.example.com",
            confidence="medium",
            threat_score=0.7,
            first_seen=now,
            last_seen=None,
            context="Suspicious domain",
            tags=["suspicious"],
            target_ids=[1],
        )

        data = entry.to_dict()

        assert data["type"] == "domain"
        assert data["value"] == "evil.example.com"
        assert data["confidence"] == "medium"
        assert data["threat_score"] == 0.7
        assert data["first_seen"] == now.isoformat()
        assert data["last_seen"] is None
        assert data["context"] == "Suspicious domain"
        assert data["tags"] == ["suspicious"]
        assert data["target_ids"] == [1]

    def test_default_values(self):
        """Test default values for optional fields."""
        now = datetime.now(timezone.utc)
        entry = IOCEntry(
            type="ip",
            value="192.168.1.1",
            confidence="low",
            threat_score=0.3,
            first_seen=now,
            last_seen=None,
            context="",
        )

        assert entry.tags == []
        assert entry.target_ids == []


class TestExportOptions:
    """Tests for ExportOptions dataclass."""

    def test_default_options(self):
        """Test default export options."""
        options = ExportOptions()

        assert options.format == ExportFormat.JSON
        assert options.confidence_filter is None
        assert options.status_filter is None
        assert options.since is None
        assert options.include_evidence is False
        assert options.output_path is None

    def test_custom_options(self):
        """Test custom export options."""
        now = datetime.now(timezone.utc)
        options = ExportOptions(
            format=ExportFormat.STIX,
            confidence_filter="high",
            status_filter=["confirmed"],
            since=now,
            include_evidence=True,
            output_path="/tmp/iocs.json",
        )

        assert options.format == ExportFormat.STIX
        assert options.confidence_filter == "high"
        assert options.status_filter == ["confirmed"]
        assert options.since == now
        assert options.include_evidence is True
        assert options.output_path == "/tmp/iocs.json"


class TestIOCExporter:
    """Tests for IOCExporter class."""

    @pytest.fixture
    def sample_iocs(self):
        """Create sample IOCs for testing."""
        now = datetime.now(timezone.utc)
        return [
            IOCEntry(
                type="url",
                value="https://evil.com/inject",
                confidence="high",
                threat_score=0.95,
                first_seen=now,
                last_seen=now,
                context="Confirmed injection",
                tags=["confirmed-threat"],
                target_ids=[1],
            ),
            IOCEntry(
                type="domain",
                value="suspicious.example.com",
                confidence="medium",
                threat_score=0.6,
                first_seen=now,
                last_seen=None,
                context="Suspicious hosting",
                tags=["suspicious"],
                target_ids=[2],
            ),
            IOCEntry(
                type="ip",
                value="10.0.0.1",
                confidence="low",
                threat_score=0.3,
                first_seen=now,
                last_seen=None,
                context="Related IP",
                tags=[],
                target_ids=[3],
            ),
        ]

    def test_to_json(self, sample_iocs):
        """Test JSON export."""
        exporter = IOCExporter()
        options = ExportOptions(format=ExportFormat.JSON)

        result = exporter.to_json(sample_iocs, options)
        data = json.loads(result)

        assert len(data) == 3
        assert data[0]["type"] == "url"
        assert data[0]["value"] == "https://evil.com/inject"
        assert data[1]["type"] == "domain"
        assert data[2]["type"] == "ip"

    def test_to_csv(self, sample_iocs):
        """Test CSV export."""
        exporter = IOCExporter()
        options = ExportOptions(format=ExportFormat.CSV)

        result = exporter.to_csv(sample_iocs, options)
        # Normalize line endings
        result = result.replace("\r\n", "\n").replace("\r", "\n")
        lines = result.strip().split("\n")

        # Check header
        assert lines[0] == "type,value,confidence,threat_score,first_seen,last_seen,context,tags"

        # Check data rows
        assert len(lines) == 4  # 1 header + 3 data rows
        assert "url,https://evil.com/inject,high" in lines[1]
        assert "domain,suspicious.example.com,medium" in lines[2]

    def test_to_stix(self, sample_iocs):
        """Test STIX 2.1 export."""
        exporter = IOCExporter()
        options = ExportOptions(format=ExportFormat.STIX)

        result = exporter.to_stix(sample_iocs, options)
        data = json.loads(result)

        assert data["type"] == "bundle"
        assert "bundle--" in data["id"]
        assert "objects" in data

        # Should have identity + 3 indicators + 3 relationships
        objects = data["objects"]
        assert len(objects) >= 4

        # Check identity exists
        identity = next((o for o in objects if o["type"] == "identity"), None)
        assert identity is not None
        assert identity["name"] == "Snare Security Tool"

        # Check indicators exist
        indicators = [o for o in objects if o["type"] == "indicator"]
        assert len(indicators) == 3

    def test_to_misp(self, sample_iocs):
        """Test MISP event export."""
        exporter = IOCExporter()
        options = ExportOptions(format=ExportFormat.MISP)

        result = exporter.to_misp(sample_iocs, options)
        data = json.loads(result)

        assert "Event" in data
        event = data["Event"]

        assert event["info"] == "Snare Prompt Injection Detection"
        assert "Attribute" in event
        assert len(event["Attribute"]) == 3

        # Check threat level (should be high due to 0.95 score)
        assert event["threat_level_id"] == "1"

        # Check tags
        assert len(event["Tag"]) >= 2

    def test_to_markdown(self, sample_iocs):
        """Test Markdown export."""
        exporter = IOCExporter()
        options = ExportOptions(format=ExportFormat.MARKDOWN)

        result = exporter.to_markdown(sample_iocs, options)

        # Check headers
        assert "# Snare IOC Export" in result
        assert "## Summary by Type" in result
        assert "## Summary by Confidence" in result

        # Check content
        assert "url" in result.lower()
        assert "domain" in result.lower()
        assert "evil.com" in result

        # Check tables
        assert "|" in result  # Markdown tables use |


class TestCreateStixIndicator:
    """Tests for STIX indicator creation."""

    def test_url_indicator(self):
        """Test creating URL indicator."""
        now = datetime.now(timezone.utc)
        ioc = IOCEntry(
            type="url",
            value="https://test.com/inject",
            confidence="high",
            threat_score=0.9,
            first_seen=now,
            last_seen=now,
            context="Test URL",
            tags=["test"],
            target_ids=[1],
        )

        indicator = create_stix_indicator(ioc)

        assert indicator["type"] == "indicator"
        assert indicator["spec_version"] == "2.1"
        assert "indicator--" in indicator["id"]
        assert "[url:value = 'https://test.com/inject']" in indicator["pattern"]
        assert indicator["pattern_type"] == "stix"
        assert indicator["confidence"] == 85  # High = 85

    def test_domain_indicator(self):
        """Test creating domain indicator."""
        now = datetime.now(timezone.utc)
        ioc = IOCEntry(
            type="domain",
            value="malicious.example.com",
            confidence="medium",
            threat_score=0.6,
            first_seen=now,
            last_seen=None,
            context="Test domain",
            tags=[],
            target_ids=[1],
        )

        indicator = create_stix_indicator(ioc)

        assert "[domain-name:value = 'malicious.example.com']" in indicator["pattern"]
        assert indicator["confidence"] == 50  # Medium = 50

    def test_ip_indicator(self):
        """Test creating IP indicator."""
        now = datetime.now(timezone.utc)
        ioc = IOCEntry(
            type="ip",
            value="192.168.1.1",
            confidence="low",
            threat_score=0.3,
            first_seen=now,
            last_seen=None,
            context="Test IP",
            tags=[],
            target_ids=[1],
        )

        indicator = create_stix_indicator(ioc)

        assert "[ipv4-addr:value = '192.168.1.1']" in indicator["pattern"]
        assert indicator["confidence"] == 25  # Low = 25

    def test_hash_indicator(self):
        """Test creating hash indicator."""
        now = datetime.now(timezone.utc)
        ioc = IOCEntry(
            type="hash",
            value="abc123def456",
            confidence="high",
            threat_score=0.9,
            first_seen=now,
            last_seen=None,
            context="Test hash",
            tags=[],
            target_ids=[1],
        )

        indicator = create_stix_indicator(ioc)

        assert "[file:hashes.'SHA-256' = 'abc123def456']" in indicator["pattern"]

    def test_custom_type_indicator(self):
        """Test creating indicator for custom type."""
        now = datetime.now(timezone.utc)
        ioc = IOCEntry(
            type="pattern",
            value="some_pattern",
            confidence="medium",
            threat_score=0.5,
            first_seen=now,
            last_seen=None,
            context="Test pattern",
            tags=[],
            target_ids=[1],
        )

        indicator = create_stix_indicator(ioc)

        assert "[x-snare-indicator:value = 'some_pattern']" in indicator["pattern"]


class TestCreateStixBundle:
    """Tests for STIX bundle creation."""

    def test_create_bundle(self):
        """Test creating a STIX bundle."""
        identity = {
            "type": "identity",
            "id": "identity--test",
            "name": "Test Identity",
        }
        indicators = [
            {"type": "indicator", "id": "indicator--1"},
            {"type": "indicator", "id": "indicator--2"},
        ]

        bundle = create_stix_bundle(indicators, identity)

        assert bundle["type"] == "bundle"
        assert "bundle--" in bundle["id"]
        assert len(bundle["objects"]) == 3  # identity + 2 indicators

    def test_bundle_with_relationships(self):
        """Test creating bundle with relationships."""
        identity = {"type": "identity", "id": "identity--test"}
        indicators = [{"type": "indicator", "id": "indicator--1"}]
        relationships = [{"type": "relationship", "id": "relationship--1"}]

        bundle = create_stix_bundle(indicators, identity, relationships)

        assert len(bundle["objects"]) == 3  # identity + indicator + relationship


class TestCreateMispEvent:
    """Tests for MISP event creation."""

    def test_create_event(self):
        """Test creating a MISP event."""
        now = datetime.now(timezone.utc)
        iocs = [
            IOCEntry(
                type="url",
                value="https://test.com",
                confidence="high",
                threat_score=0.9,
                first_seen=now,
                last_seen=None,
                context="Test",
                tags=[],
                target_ids=[1],
            ),
        ]

        event = create_misp_event(iocs, "Test Event")

        assert "Event" in event
        assert event["Event"]["info"] == "Test Event"
        assert event["Event"]["threat_level_id"] == "1"  # High
        assert len(event["Event"]["Attribute"]) == 1

    def test_threat_level_mapping(self):
        """Test threat level is mapped correctly."""
        now = datetime.now(timezone.utc)

        # Low threat score
        low_iocs = [
            IOCEntry(
                type="url",
                value="https://test.com",
                confidence="low",
                threat_score=0.3,
                first_seen=now,
                last_seen=None,
                context="",
                tags=[],
                target_ids=[],
            ),
        ]
        low_event = create_misp_event(low_iocs, "Low")
        assert low_event["Event"]["threat_level_id"] == "3"

        # Medium threat score
        med_iocs = [
            IOCEntry(
                type="url",
                value="https://test.com",
                confidence="medium",
                threat_score=0.6,
                first_seen=now,
                last_seen=None,
                context="",
                tags=[],
                target_ids=[],
            ),
        ]
        med_event = create_misp_event(med_iocs, "Medium")
        assert med_event["Event"]["threat_level_id"] == "2"

    def test_misp_attribute_types(self):
        """Test MISP attribute type mapping."""
        now = datetime.now(timezone.utc)

        iocs = [
            IOCEntry(type="url", value="https://test.com", confidence="high",
                     threat_score=0.9, first_seen=now, last_seen=None,
                     context="", tags=[], target_ids=[]),
            IOCEntry(type="domain", value="test.com", confidence="high",
                     threat_score=0.9, first_seen=now, last_seen=None,
                     context="", tags=[], target_ids=[]),
            IOCEntry(type="ip", value="1.2.3.4", confidence="high",
                     threat_score=0.9, first_seen=now, last_seen=None,
                     context="", tags=[], target_ids=[]),
        ]

        event = create_misp_event(iocs, "Test")
        attrs = event["Event"]["Attribute"]

        assert attrs[0]["type"] == "url"
        assert attrs[1]["type"] == "domain"
        assert attrs[2]["type"] == "ip-dst"
