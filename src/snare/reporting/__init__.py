"""
Snare Reporting Module.

Provides IOC export, alerting, and report generation capabilities.

Components:
- export: IOC export in STIX, MISP, CSV, JSON, Markdown formats
- alerts: Slack, Discord, email notifications
- report: Comprehensive threat report generation
"""

from snare.reporting.alerts import (
    Alert,
    AlertManager,
    AlertProvider,
    AlertSeverity,
    DiscordAlertProvider,
    EmailAlertProvider,
    SlackAlertProvider,
)
from snare.reporting.export import (
    ExportFormat,
    ExportOptions,
    IOCEntry,
    IOCExporter,
    create_misp_event,
    create_stix_bundle,
    create_stix_indicator,
)
from snare.reporting.report import (
    ReportData,
    ReportFormat,
    ReportGenerator,
    ReportOptions,
    ThreatEntry,
    TimelineEvent,
)

__all__ = [
    # Export
    "ExportFormat",
    "ExportOptions",
    "IOCEntry",
    "IOCExporter",
    "create_stix_indicator",
    "create_stix_bundle",
    "create_misp_event",
    # Alerts
    "Alert",
    "AlertSeverity",
    "AlertProvider",
    "AlertManager",
    "SlackAlertProvider",
    "DiscordAlertProvider",
    "EmailAlertProvider",
    # Reports
    "ReportFormat",
    "ReportOptions",
    "ReportData",
    "ReportGenerator",
    "ThreatEntry",
    "TimelineEvent",
]
