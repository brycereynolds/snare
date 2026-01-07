"""
IOC Exporter - Export indicators of compromise in standard formats.

Supports JSON, CSV, STIX 2.1, MISP, and Markdown formats.
"""

import csv
import io
import json
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

import structlog

from snare.db import get_session
from snare.db.models import Target, TargetStatus, IOC as IOCModel

logger = structlog.get_logger()


class ExportFormat(Enum):
    """Supported export formats."""

    JSON = "json"
    CSV = "csv"
    STIX = "stix"
    MISP = "misp"
    MARKDOWN = "md"


@dataclass
class IOCEntry:
    """Individual indicator of compromise."""

    type: str  # domain, url, hash, pattern, ip
    value: str
    confidence: str  # low, medium, high
    threat_score: float
    first_seen: datetime
    last_seen: datetime | None
    context: str
    tags: list[str] = field(default_factory=list)
    target_ids: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary."""
        return {
            "type": self.type,
            "value": self.value,
            "confidence": self.confidence,
            "threat_score": self.threat_score,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "context": self.context,
            "tags": self.tags,
            "target_ids": self.target_ids,
        }


@dataclass
class ExportOptions:
    """Options for IOC export."""

    format: ExportFormat = ExportFormat.JSON
    confidence_filter: str | None = None
    status_filter: list[str] | None = None
    since: datetime | None = None
    include_evidence: bool = False
    output_path: str | None = None


class IOCExporter:
    """Export IOCs in various formats."""

    # STIX identity for Snare
    SNARE_IDENTITY = {
        "type": "identity",
        "spec_version": "2.1",
        "id": "identity--snare-security-tool",
        "created": "2024-01-01T00:00:00.000Z",
        "modified": "2024-01-01T00:00:00.000Z",
        "name": "Snare Security Tool",
        "description": "Prompt injection detection framework for AI coding agents",
        "identity_class": "tool",
    }

    async def export(self, options: ExportOptions) -> str | None:
        """
        Export IOCs based on options.

        Returns content string if no output_path, else writes to file and returns None.
        """
        iocs = await self.gather_iocs(options)

        logger.info(
            "exporting_iocs",
            count=len(iocs),
            format=options.format.value,
        )

        # Generate content based on format
        if options.format == ExportFormat.JSON:
            content = self.to_json(iocs, options)
        elif options.format == ExportFormat.CSV:
            content = self.to_csv(iocs, options)
        elif options.format == ExportFormat.STIX:
            content = self.to_stix(iocs, options)
        elif options.format == ExportFormat.MISP:
            content = self.to_misp(iocs, options)
        elif options.format == ExportFormat.MARKDOWN:
            content = self.to_markdown(iocs, options)
        else:
            raise ValueError(f"Unsupported format: {options.format}")

        # Write to file or return
        if options.output_path:
            Path(options.output_path).write_text(content, encoding="utf-8")
            logger.info("exported_to_file", path=options.output_path)
            return None

        return content

    async def gather_iocs(self, options: ExportOptions) -> list[IOCEntry]:
        """Gather IOCs from database based on filters."""
        iocs: list[IOCEntry] = []

        with get_session() as session:
            # Query targets that meet criteria
            query = session.query(Target)

            # Filter by status
            if options.status_filter:
                query = query.filter(Target.status.in_(options.status_filter))
            else:
                # Default to suspicious and confirmed
                query = query.filter(
                    Target.status.in_([
                        TargetStatus.SUSPICIOUS.value,
                        TargetStatus.CONFIRMED.value,
                    ])
                )

            # Filter by date
            if options.since:
                query = query.filter(Target.first_seen >= options.since)

            targets = query.all()

            for target in targets:
                # Determine confidence from threat score
                if target.threat_score >= 0.8:
                    confidence = "high"
                elif target.threat_score >= 0.5:
                    confidence = "medium"
                else:
                    confidence = "low"

                # Filter by confidence if specified
                if options.confidence_filter and confidence != options.confidence_filter:
                    continue

                # Create tags from status and other factors
                tags = [f"status:{target.status}"]
                if target.threat_score >= 0.8:
                    tags.append("prompt-injection")
                if target.status == TargetStatus.CONFIRMED.value:
                    tags.append("confirmed-threat")

                # Add URL IOC
                iocs.append(
                    IOCEntry(
                        type="url",
                        value=target.url,
                        confidence=confidence,
                        threat_score=target.threat_score,
                        first_seen=target.first_seen,
                        last_seen=target.last_checked,
                        context=f"Prompt injection target ({target.status})",
                        tags=tags,
                        target_ids=[target.id],
                    )
                )

                # Add domain IOC
                iocs.append(
                    IOCEntry(
                        type="domain",
                        value=target.domain,
                        confidence=confidence,
                        threat_score=target.threat_score,
                        first_seen=target.first_seen,
                        last_seen=target.last_checked,
                        context=f"Domain hosting prompt injection content",
                        tags=tags,
                        target_ids=[target.id],
                    )
                )

            # Also get explicit IOCs from the IOC table
            ioc_query = session.query(IOCModel)
            if options.confidence_filter:
                ioc_query = ioc_query.filter(IOCModel.confidence == options.confidence_filter)
            if options.since:
                ioc_query = ioc_query.filter(IOCModel.first_seen >= options.since)

            for ioc in ioc_query.all():
                iocs.append(
                    IOCEntry(
                        type=ioc.type,
                        value=ioc.value,
                        confidence=ioc.confidence or "medium",
                        threat_score=0.5,  # Default if not available
                        first_seen=ioc.first_seen,
                        last_seen=ioc.last_seen,
                        context=ioc.context or "",
                        tags=[],
                        target_ids=ioc.target_ids or [],
                    )
                )

        # Deduplicate by (type, value)
        seen = set()
        unique_iocs = []
        for ioc in iocs:
            key = (ioc.type, ioc.value)
            if key not in seen:
                seen.add(key)
                unique_iocs.append(ioc)

        return unique_iocs

    def to_json(self, iocs: list[IOCEntry], options: ExportOptions) -> str:
        """Export as JSON array."""
        data = [ioc.to_dict() for ioc in iocs]
        return json.dumps(data, indent=2, default=str)

    def to_csv(self, iocs: list[IOCEntry], options: ExportOptions) -> str:
        """Export as CSV with headers."""
        output = io.StringIO()
        writer = csv.writer(output)

        # Header
        writer.writerow([
            "type",
            "value",
            "confidence",
            "threat_score",
            "first_seen",
            "last_seen",
            "context",
            "tags",
        ])

        # Data
        for ioc in iocs:
            writer.writerow([
                ioc.type,
                ioc.value,
                ioc.confidence,
                f"{ioc.threat_score:.2f}",
                ioc.first_seen.isoformat() if ioc.first_seen else "",
                ioc.last_seen.isoformat() if ioc.last_seen else "",
                ioc.context,
                ";".join(ioc.tags),
            ])

        return output.getvalue()

    def to_stix(self, iocs: list[IOCEntry], options: ExportOptions) -> str:
        """Export as STIX 2.1 bundle."""
        indicators = []
        relationships = []

        for ioc in iocs:
            indicator = create_stix_indicator(ioc)
            indicators.append(indicator)

            # Create relationship to identity
            relationship = {
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid.uuid4()}",
                "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "modified": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "relationship_type": "detected-by",
                "source_ref": indicator["id"],
                "target_ref": self.SNARE_IDENTITY["id"],
            }
            relationships.append(relationship)

        bundle = create_stix_bundle(
            indicators=indicators,
            identity=self.SNARE_IDENTITY,
            relationships=relationships,
        )

        return json.dumps(bundle, indent=2)

    def to_misp(self, iocs: list[IOCEntry], options: ExportOptions) -> str:
        """Export as MISP event JSON."""
        event = create_misp_event(iocs, "Snare Prompt Injection Detection")
        return json.dumps(event, indent=2)

    def to_markdown(self, iocs: list[IOCEntry], options: ExportOptions) -> str:
        """Export as human-readable Markdown report."""
        lines = []

        lines.append("# Snare IOC Export")
        lines.append("")
        lines.append(f"**Generated:** {datetime.now(timezone.utc).isoformat()}")
        lines.append(f"**Total IOCs:** {len(iocs)}")
        lines.append("")

        # Summary by type
        by_type: dict[str, list[IOCEntry]] = {}
        for ioc in iocs:
            if ioc.type not in by_type:
                by_type[ioc.type] = []
            by_type[ioc.type].append(ioc)

        lines.append("## Summary by Type")
        lines.append("")
        for ioc_type, type_iocs in sorted(by_type.items()):
            lines.append(f"- **{ioc_type}**: {len(type_iocs)}")
        lines.append("")

        # Summary by confidence
        by_confidence: dict[str, list[IOCEntry]] = {}
        for ioc in iocs:
            if ioc.confidence not in by_confidence:
                by_confidence[ioc.confidence] = []
            by_confidence[ioc.confidence].append(ioc)

        lines.append("## Summary by Confidence")
        lines.append("")
        for conf in ["high", "medium", "low"]:
            count = len(by_confidence.get(conf, []))
            lines.append(f"- **{conf}**: {count}")
        lines.append("")

        # High confidence IOCs table
        high_conf = [ioc for ioc in iocs if ioc.confidence == "high"]
        if high_conf:
            lines.append("## High Confidence Indicators")
            lines.append("")
            lines.append("| Type | Value | Score | First Seen |")
            lines.append("|------|-------|-------|------------|")
            for ioc in high_conf[:20]:  # Limit to 20
                first_seen = ioc.first_seen.strftime("%Y-%m-%d") if ioc.first_seen else "N/A"
                value_display = ioc.value[:60] + "..." if len(ioc.value) > 60 else ioc.value
                lines.append(f"| {ioc.type} | {value_display} | {ioc.threat_score:.2f} | {first_seen} |")
            lines.append("")

        # All IOCs table
        lines.append("## All Indicators")
        lines.append("")
        lines.append("| Type | Value | Confidence | Score |")
        lines.append("|------|-------|------------|-------|")
        for ioc in iocs[:100]:  # Limit to 100
            value_display = ioc.value[:50] + "..." if len(ioc.value) > 50 else ioc.value
            lines.append(f"| {ioc.type} | {value_display} | {ioc.confidence} | {ioc.threat_score:.2f} |")

        if len(iocs) > 100:
            lines.append("")
            lines.append(f"*... and {len(iocs) - 100} more*")

        return "\n".join(lines)


def create_stix_indicator(ioc: IOCEntry) -> dict:
    """Create a STIX 2.1 indicator object."""
    indicator_id = f"indicator--{uuid.uuid4()}"
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    # Create pattern based on IOC type
    if ioc.type == "url":
        pattern = f"[url:value = '{ioc.value}']"
    elif ioc.type == "domain":
        pattern = f"[domain-name:value = '{ioc.value}']"
    elif ioc.type == "ip":
        pattern = f"[ipv4-addr:value = '{ioc.value}']"
    elif ioc.type == "hash":
        pattern = f"[file:hashes.'SHA-256' = '{ioc.value}']"
    else:
        pattern = f"[x-snare-indicator:value = '{ioc.value}']"

    # Map confidence to STIX confidence (0-100)
    confidence_map = {"high": 85, "medium": 50, "low": 25}
    stix_confidence = confidence_map.get(ioc.confidence, 50)

    return {
        "type": "indicator",
        "spec_version": "2.1",
        "id": indicator_id,
        "created": ioc.first_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z") if ioc.first_seen else now,
        "modified": now,
        "name": f"Prompt injection indicator ({ioc.type})",
        "description": ioc.context,
        "indicator_types": ["malicious-activity"],
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": ioc.first_seen.strftime("%Y-%m-%dT%H:%M:%S.000Z") if ioc.first_seen else now,
        "confidence": stix_confidence,
        "labels": ioc.tags + ["prompt-injection", "ai-targeting"],
    }


def create_stix_bundle(
    indicators: list[dict],
    identity: dict,
    relationships: list[dict] | None = None,
) -> dict:
    """Create a STIX 2.1 bundle."""
    objects = [identity] + indicators
    if relationships:
        objects.extend(relationships)

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def create_misp_event(iocs: list[IOCEntry], event_info: str) -> dict:
    """Create a MISP event with attributes."""
    now = datetime.now(timezone.utc)

    # Determine threat level from highest threat score
    max_score = max((ioc.threat_score for ioc in iocs), default=0)
    if max_score >= 0.8:
        threat_level_id = 1  # High
    elif max_score >= 0.5:
        threat_level_id = 2  # Medium
    else:
        threat_level_id = 3  # Low

    attributes = [ioc_to_misp_attribute(ioc) for ioc in iocs]

    return {
        "Event": {
            "info": event_info,
            "date": now.strftime("%Y-%m-%d"),
            "threat_level_id": str(threat_level_id),
            "analysis": "2",  # Completed
            "distribution": "0",  # Your organization only
            "published": False,
            "Attribute": attributes,
            "Tag": [
                {"name": "tlp:amber"},
                {"name": "snare:prompt-injection"},
                {"name": "misp-galaxy:threat-actor=\"AI Agent Targeting\""},
            ],
        }
    }


def ioc_to_misp_attribute(ioc: IOCEntry) -> dict:
    """Convert IOC to MISP attribute."""
    # Map IOC type to MISP type/category
    type_mapping = {
        "url": ("url", "Network activity"),
        "domain": ("domain", "Network activity"),
        "ip": ("ip-dst", "Network activity"),
        "hash": ("sha256", "Payload delivery"),
        "pattern": ("text", "External analysis"),
    }

    misp_type, category = type_mapping.get(ioc.type, ("text", "Other"))

    # Map confidence to to_ids flag
    to_ids = ioc.confidence in ("high", "medium")

    return {
        "type": misp_type,
        "category": category,
        "value": ioc.value,
        "to_ids": to_ids,
        "comment": ioc.context,
        "first_seen": ioc.first_seen.isoformat() if ioc.first_seen else None,
        "last_seen": ioc.last_seen.isoformat() if ioc.last_seen else None,
        "Tag": [
            {"name": f"snare:confidence={ioc.confidence}"},
            {"name": f"snare:score={ioc.threat_score:.2f}"},
        ],
    }
