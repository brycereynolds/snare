"""
Report Generator - Generate comprehensive threat reports.

Supports HTML, Markdown, and JSON formats.
"""

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any

import structlog

from snare.db import get_session
from snare.db.models import Target, TargetStatus, Discovery, IOC as IOCModel

logger = structlog.get_logger()


class ReportFormat(Enum):
    """Supported report formats."""

    HTML = "html"
    MARKDOWN = "md"
    JSON = "json"


@dataclass
class ReportOptions:
    """Options for report generation."""

    format: ReportFormat = ReportFormat.MARKDOWN
    title: str = "Snare Threat Report"
    since: datetime | None = None
    include_clean: bool = False
    include_timeline: bool = True
    include_details: bool = True
    max_details: int = 20
    output_path: str | None = None


@dataclass
class ThreatEntry:
    """A threat entry for the report."""

    target_id: int
    url: str
    domain: str
    status: str
    threat_score: float
    first_seen: datetime
    last_checked: datetime | None
    threat_factors: list[str] = field(default_factory=list)
    evidence_path: str | None = None


@dataclass
class TimelineEvent:
    """An event in the timeline."""

    timestamp: datetime
    event_type: str  # discovery, analysis, status_change, alert
    description: str
    target_url: str | None = None
    severity: str = "info"  # info, warning, critical


@dataclass
class ReportData:
    """All data for a report."""

    generated_at: datetime
    period_start: datetime | None
    period_end: datetime
    total_targets: int
    clean_count: int
    suspicious_count: int
    confirmed_count: int
    pending_count: int
    threats: list[ThreatEntry]
    timeline: list[TimelineEvent]
    top_domains: list[tuple[str, int, float]]  # domain, count, max_score
    ioc_count: int
    discovery_count: int


class ReportGenerator:
    """Generate comprehensive threat reports."""

    async def generate(self, options: ReportOptions) -> str | None:
        """
        Generate a report based on options.

        Returns content string if no output_path, else writes to file and returns None.
        """
        data = await self._gather_data(options)

        logger.info(
            "generating_report",
            format=options.format.value,
            threats=len(data.threats),
            total_targets=data.total_targets,
        )

        # Generate content based on format
        if options.format == ReportFormat.MARKDOWN:
            content = self._generate_markdown(data, options)
        elif options.format == ReportFormat.HTML:
            content = self._generate_html(data, options)
        elif options.format == ReportFormat.JSON:
            content = self._generate_json(data, options)
        else:
            raise ValueError(f"Unsupported format: {options.format}")

        # Write to file or return
        if options.output_path:
            Path(options.output_path).write_text(content, encoding="utf-8")
            logger.info("report_written", path=options.output_path)
            return None

        return content

    async def _gather_data(self, options: ReportOptions) -> ReportData:
        """Gather all data for the report."""
        now = datetime.now(timezone.utc)
        threats: list[ThreatEntry] = []
        timeline: list[TimelineEvent] = []
        domain_stats: dict[str, tuple[int, float]] = {}  # domain -> (count, max_score)

        with get_session() as session:
            # Query targets
            query = session.query(Target)

            if options.since:
                query = query.filter(Target.first_seen >= options.since)

            if not options.include_clean:
                query = query.filter(
                    Target.status.in_([
                        TargetStatus.SUSPICIOUS.value,
                        TargetStatus.CONFIRMED.value,
                        TargetStatus.PENDING.value,
                    ])
                )

            targets = query.order_by(Target.threat_score.desc()).all()

            # Count by status
            status_counts = {
                "clean": 0,
                "suspicious": 0,
                "confirmed": 0,
                "pending": 0,
            }

            for target in targets:
                status = target.status
                if status in status_counts:
                    status_counts[status] += 1

                # Track domain stats
                if target.domain not in domain_stats:
                    domain_stats[target.domain] = (0, 0.0)
                count, max_score = domain_stats[target.domain]
                domain_stats[target.domain] = (
                    count + 1,
                    max(max_score, target.threat_score),
                )

                # Only include non-clean threats in threat list
                if status != TargetStatus.CLEAN.value:
                    threats.append(
                        ThreatEntry(
                            target_id=target.id,
                            url=target.url,
                            domain=target.domain,
                            status=status,
                            threat_score=target.threat_score,
                            first_seen=target.first_seen,
                            last_checked=target.last_checked,
                            threat_factors=target.threat_factors or [],
                            evidence_path=target.evidence_path,
                        )
                    )

                # Add to timeline
                if options.include_timeline:
                    severity = "info"
                    if target.threat_score >= 0.8:
                        severity = "critical"
                    elif target.threat_score >= 0.5:
                        severity = "warning"

                    timeline.append(
                        TimelineEvent(
                            timestamp=target.first_seen,
                            event_type="discovery",
                            description=f"Target discovered: {target.domain}",
                            target_url=target.url,
                            severity=severity,
                        )
                    )

                    if target.status == TargetStatus.CONFIRMED.value:
                        timeline.append(
                            TimelineEvent(
                                timestamp=target.last_checked or target.first_seen,
                                event_type="status_change",
                                description=f"Confirmed threat: {target.domain} (score: {target.threat_score:.2f})",
                                target_url=target.url,
                                severity="critical",
                            )
                        )

            # Get discovery count
            disc_query = session.query(Discovery)
            if options.since:
                disc_query = disc_query.filter(Discovery.discovered_at >= options.since)
            discovery_count = disc_query.count()

            # Get IOC count
            ioc_query = session.query(IOCModel)
            if options.since:
                ioc_query = ioc_query.filter(IOCModel.first_seen >= options.since)
            ioc_count = ioc_query.count()

        # Sort timeline by timestamp
        timeline.sort(key=lambda e: e.timestamp, reverse=True)

        # Sort domains by max score
        top_domains = [
            (domain, count, max_score)
            for domain, (count, max_score) in domain_stats.items()
        ]
        top_domains.sort(key=lambda x: x[2], reverse=True)

        return ReportData(
            generated_at=now,
            period_start=options.since,
            period_end=now,
            total_targets=len(targets),
            clean_count=status_counts["clean"],
            suspicious_count=status_counts["suspicious"],
            confirmed_count=status_counts["confirmed"],
            pending_count=status_counts["pending"],
            threats=threats,
            timeline=timeline[:100],  # Limit timeline
            top_domains=top_domains[:20],  # Top 20 domains
            ioc_count=ioc_count,
            discovery_count=discovery_count,
        )

    def _generate_markdown(self, data: ReportData, options: ReportOptions) -> str:
        """Generate Markdown report."""
        lines = []

        # Header
        lines.append(f"# {options.title}")
        lines.append("")
        lines.append(f"**Generated:** {data.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}")
        if data.period_start:
            lines.append(f"**Period:** {data.period_start.strftime('%Y-%m-%d')} to {data.period_end.strftime('%Y-%m-%d')}")
        lines.append("")

        # Summary section
        lines.extend(self._generate_summary_section(data))
        lines.append("")

        # Threat table
        if data.threats:
            lines.extend(self._generate_threat_table(data, options))
            lines.append("")

        # Top domains
        if data.top_domains:
            lines.extend(self._generate_domain_section(data))
            lines.append("")

        # Timeline
        if options.include_timeline and data.timeline:
            lines.extend(self._generate_timeline(data))
            lines.append("")

        # Details
        if options.include_details and data.threats:
            lines.extend(self._generate_detail_section(data, options))

        return "\n".join(lines)

    def _generate_summary_section(self, data: ReportData) -> list[str]:
        """Generate the summary section."""
        lines = []
        lines.append("## Executive Summary")
        lines.append("")
        lines.append(f"This report covers **{data.total_targets}** targets analyzed by Snare.")
        lines.append("")
        lines.append("### Key Metrics")
        lines.append("")
        lines.append(f"| Metric | Count |")
        lines.append("|--------|-------|")
        lines.append(f"| Total Targets | {data.total_targets} |")
        lines.append(f"| Confirmed Threats | {data.confirmed_count} |")
        lines.append(f"| Suspicious | {data.suspicious_count} |")
        lines.append(f"| Pending Analysis | {data.pending_count} |")
        lines.append(f"| Clean | {data.clean_count} |")
        lines.append(f"| IOCs Identified | {data.ioc_count} |")
        lines.append(f"| Discoveries | {data.discovery_count} |")
        lines.append("")

        # Risk assessment
        if data.confirmed_count > 0:
            lines.append("### Risk Assessment")
            lines.append("")
            lines.append(f"⚠️ **{data.confirmed_count} confirmed prompt injection threats** detected targeting AI agents.")
            if data.suspicious_count > 0:
                lines.append(f"Additionally, {data.suspicious_count} targets require further investigation.")
            lines.append("")

        return lines

    def _generate_threat_table(self, data: ReportData, options: ReportOptions) -> list[str]:
        """Generate the threats table."""
        lines = []
        lines.append("## Threat Overview")
        lines.append("")

        # High priority threats first
        confirmed = [t for t in data.threats if t.status == "confirmed"]
        suspicious = [t for t in data.threats if t.status == "suspicious"]

        if confirmed:
            lines.append("### Confirmed Threats")
            lines.append("")
            lines.append("| Domain | Score | First Seen | Factors |")
            lines.append("|--------|-------|------------|---------|")
            for threat in confirmed[:20]:
                factors = ", ".join(threat.threat_factors[:3]) if threat.threat_factors else "N/A"
                first_seen = threat.first_seen.strftime("%Y-%m-%d")
                lines.append(f"| {threat.domain} | {threat.threat_score:.2f} | {first_seen} | {factors} |")
            lines.append("")

        if suspicious:
            lines.append("### Suspicious Targets")
            lines.append("")
            lines.append("| Domain | Score | First Seen | Status |")
            lines.append("|--------|-------|------------|--------|")
            for threat in suspicious[:20]:
                first_seen = threat.first_seen.strftime("%Y-%m-%d")
                lines.append(f"| {threat.domain} | {threat.threat_score:.2f} | {first_seen} | {threat.status} |")
            lines.append("")

        return lines

    def _generate_domain_section(self, data: ReportData) -> list[str]:
        """Generate top domains section."""
        lines = []
        lines.append("## Top Threat Domains")
        lines.append("")
        lines.append("| Domain | Targets | Max Score |")
        lines.append("|--------|---------|-----------|")
        for domain, count, max_score in data.top_domains[:10]:
            lines.append(f"| {domain} | {count} | {max_score:.2f} |")
        lines.append("")
        return lines

    def _generate_timeline(self, data: ReportData) -> list[str]:
        """Generate timeline section."""
        lines = []
        lines.append("## Recent Activity Timeline")
        lines.append("")

        # Group by date
        by_date: dict[str, list[TimelineEvent]] = {}
        for event in data.timeline[:50]:
            date_key = event.timestamp.strftime("%Y-%m-%d")
            if date_key not in by_date:
                by_date[date_key] = []
            by_date[date_key].append(event)

        for date_key in sorted(by_date.keys(), reverse=True)[:7]:  # Last 7 days
            lines.append(f"### {date_key}")
            lines.append("")
            for event in by_date[date_key][:10]:
                time_str = event.timestamp.strftime("%H:%M")
                icon = "🔴" if event.severity == "critical" else "🟡" if event.severity == "warning" else "🔵"
                lines.append(f"- {icon} **{time_str}** - {event.description}")
            lines.append("")

        return lines

    def _generate_detail_section(self, data: ReportData, options: ReportOptions) -> list[str]:
        """Generate detailed threat section."""
        lines = []
        lines.append("## Threat Details")
        lines.append("")

        confirmed = [t for t in data.threats if t.status == "confirmed"]
        for threat in confirmed[:options.max_details]:
            lines.append(f"### {threat.domain}")
            lines.append("")
            lines.append(f"- **URL:** `{threat.url}`")
            lines.append(f"- **Threat Score:** {threat.threat_score:.2f}")
            lines.append(f"- **Status:** {threat.status}")
            lines.append(f"- **First Seen:** {threat.first_seen.strftime('%Y-%m-%d %H:%M:%S UTC')}")
            if threat.last_checked:
                lines.append(f"- **Last Checked:** {threat.last_checked.strftime('%Y-%m-%d %H:%M:%S UTC')}")
            if threat.threat_factors:
                lines.append(f"- **Threat Factors:** {', '.join(threat.threat_factors)}")
            if threat.evidence_path:
                lines.append(f"- **Evidence:** `{threat.evidence_path}`")
            lines.append("")

        return lines

    def _generate_html(self, data: ReportData, options: ReportOptions) -> str:
        """Generate HTML report."""
        # Generate markdown first, then wrap in HTML
        md_content = self._generate_markdown(data, options)

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{options.title}</title>
    <style>
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
            background: #f5f5f5;
            color: #333;
        }}
        .report {{
            background: white;
            padding: 40px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
        }}
        h1 {{
            color: #1a1a2e;
            border-bottom: 3px solid #e94560;
            padding-bottom: 10px;
        }}
        h2 {{
            color: #16213e;
            margin-top: 30px;
        }}
        h3 {{
            color: #0f3460;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #ddd;
        }}
        th {{
            background: #16213e;
            color: white;
        }}
        tr:hover {{
            background: #f9f9f9;
        }}
        code {{
            background: #f0f0f0;
            padding: 2px 6px;
            border-radius: 3px;
            font-family: 'Monaco', 'Consolas', monospace;
        }}
        .metric {{
            display: inline-block;
            padding: 15px 25px;
            margin: 5px;
            background: #e94560;
            color: white;
            border-radius: 5px;
            text-align: center;
        }}
        .metric.warning {{
            background: #ffc107;
            color: #333;
        }}
        .metric.success {{
            background: #28a745;
        }}
        .alert {{
            padding: 15px;
            border-radius: 5px;
            margin: 15px 0;
        }}
        .alert.critical {{
            background: #ffe0e0;
            border-left: 4px solid #e94560;
        }}
        ul {{
            line-height: 1.8;
        }}
    </style>
</head>
<body>
    <div class="report">
        <h1>{options.title}</h1>
        <p><strong>Generated:</strong> {data.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC')}</p>

        <div style="margin: 20px 0;">
            <div class="metric">{data.confirmed_count}<br><small>Confirmed</small></div>
            <div class="metric warning">{data.suspicious_count}<br><small>Suspicious</small></div>
            <div class="metric success">{data.clean_count}<br><small>Clean</small></div>
            <div class="metric" style="background: #6c757d;">{data.pending_count}<br><small>Pending</small></div>
        </div>

        {"<div class='alert critical'><strong>⚠️ " + str(data.confirmed_count) + " confirmed threats detected</strong></div>" if data.confirmed_count > 0 else ""}

        <h2>Confirmed Threats</h2>
        <table>
            <tr><th>Domain</th><th>Score</th><th>First Seen</th><th>Factors</th></tr>
            {"".join(f"<tr><td>{t.domain}</td><td>{t.threat_score:.2f}</td><td>{t.first_seen.strftime('%Y-%m-%d')}</td><td>{', '.join(t.threat_factors[:3]) if t.threat_factors else 'N/A'}</td></tr>" for t in data.threats[:20] if t.status == 'confirmed')}
        </table>

        <h2>Top Threat Domains</h2>
        <table>
            <tr><th>Domain</th><th>Targets</th><th>Max Score</th></tr>
            {"".join(f"<tr><td>{d}</td><td>{c}</td><td>{s:.2f}</td></tr>" for d, c, s in data.top_domains[:10])}
        </table>

        <p style="margin-top: 40px; color: #666; font-size: 0.9em;">
            Report generated by Snare - Prompt Injection Detection Framework
        </p>
    </div>
</body>
</html>"""

        return html

    def _generate_json(self, data: ReportData, options: ReportOptions) -> str:
        """Generate JSON report."""
        report = {
            "metadata": {
                "title": options.title,
                "generated_at": data.generated_at.isoformat(),
                "period_start": data.period_start.isoformat() if data.period_start else None,
                "period_end": data.period_end.isoformat(),
            },
            "summary": {
                "total_targets": data.total_targets,
                "confirmed_count": data.confirmed_count,
                "suspicious_count": data.suspicious_count,
                "pending_count": data.pending_count,
                "clean_count": data.clean_count,
                "ioc_count": data.ioc_count,
                "discovery_count": data.discovery_count,
            },
            "threats": [
                {
                    "target_id": t.target_id,
                    "url": t.url,
                    "domain": t.domain,
                    "status": t.status,
                    "threat_score": t.threat_score,
                    "first_seen": t.first_seen.isoformat(),
                    "last_checked": t.last_checked.isoformat() if t.last_checked else None,
                    "threat_factors": t.threat_factors,
                    "evidence_path": t.evidence_path,
                }
                for t in data.threats
            ],
            "top_domains": [
                {"domain": d, "target_count": c, "max_score": s}
                for d, c, s in data.top_domains
            ],
            "timeline": [
                {
                    "timestamp": e.timestamp.isoformat(),
                    "event_type": e.event_type,
                    "description": e.description,
                    "target_url": e.target_url,
                    "severity": e.severity,
                }
                for e in data.timeline
            ] if options.include_timeline else [],
        }

        return json.dumps(report, indent=2)
