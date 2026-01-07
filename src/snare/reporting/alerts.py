"""
Alert Manager - Send alerts when threats are detected.

Supports Slack, Discord, and Email alert providers.
"""

import os
import smtplib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from enum import Enum
from typing import Any

import httpx
import structlog

logger = structlog.get_logger()


class AlertSeverity(Enum):
    """Alert severity levels."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class Alert:
    """An alert to be sent."""

    title: str
    severity: AlertSeverity
    summary: str
    details: dict[str, Any]
    targets: list[str]
    threat_score: float
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class AlertProvider(ABC):
    """Base class for alert providers."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider name."""
        ...

    @abstractmethod
    async def send(self, alert: Alert) -> bool:
        """Send alert, return True if successful."""
        ...

    @abstractmethod
    def is_configured(self) -> bool:
        """Check if provider is properly configured."""
        ...


class SlackAlertProvider(AlertProvider):
    """Send alerts to Slack via webhook."""

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url or os.environ.get("SLACK_WEBHOOK_URL")

    @property
    def name(self) -> str:
        return "slack"

    def is_configured(self) -> bool:
        return bool(self.webhook_url)

    async def send(self, alert: Alert) -> bool:
        """Send Slack message."""
        if not self.is_configured():
            logger.warning("slack_not_configured")
            return False

        message = self._format_slack_message(alert)

        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.webhook_url,
                    json=message,
                    timeout=10.0,
                )
                response.raise_for_status()
                logger.info("slack_alert_sent", title=alert.title)
                return True
        except Exception as e:
            logger.error("slack_alert_failed", error=str(e))
            return False

    def _format_slack_message(self, alert: Alert) -> dict:
        """Format alert as Slack block kit message."""
        # Severity colors and emojis
        severity_config = {
            AlertSeverity.LOW: {"color": "#36a64f", "emoji": ":white_check_mark:"},
            AlertSeverity.MEDIUM: {"color": "#ffcc00", "emoji": ":warning:"},
            AlertSeverity.HIGH: {"color": "#ff6600", "emoji": ":rotating_light:"},
            AlertSeverity.CRITICAL: {"color": "#ff0000", "emoji": ":skull:"},
        }

        config = severity_config.get(alert.severity, severity_config[AlertSeverity.MEDIUM])

        # Build fields
        fields = [
            {
                "type": "mrkdwn",
                "text": f"*Threat Score:*\n{alert.threat_score:.2f}",
            },
            {
                "type": "mrkdwn",
                "text": f"*Severity:*\n{alert.severity.value.upper()}",
            },
        ]

        if alert.targets:
            targets_text = "\n".join(f"• {t}" for t in alert.targets[:5])
            if len(alert.targets) > 5:
                targets_text += f"\n• ... and {len(alert.targets) - 5} more"
            fields.append({
                "type": "mrkdwn",
                "text": f"*Targets:*\n{targets_text}",
            })

        # Threat factors from details
        if alert.details.get("threat_factors"):
            factors_text = "\n".join(f"• {f}" for f in alert.details["threat_factors"][:5])
            fields.append({
                "type": "mrkdwn",
                "text": f"*Threat Factors:*\n{factors_text}",
            })

        return {
            "attachments": [
                {
                    "color": config["color"],
                    "blocks": [
                        {
                            "type": "header",
                            "text": {
                                "type": "plain_text",
                                "text": f"{config['emoji']} {alert.title}",
                            },
                        },
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": alert.summary,
                            },
                        },
                        {
                            "type": "section",
                            "fields": fields,
                        },
                        {
                            "type": "context",
                            "elements": [
                                {
                                    "type": "mrkdwn",
                                    "text": f"Detected by Snare at {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}",
                                }
                            ],
                        },
                    ],
                }
            ]
        }


class DiscordAlertProvider(AlertProvider):
    """Send alerts to Discord via webhook."""

    def __init__(self, webhook_url: str | None = None):
        self.webhook_url = webhook_url or os.environ.get("DISCORD_WEBHOOK_URL")

    @property
    def name(self) -> str:
        return "discord"

    def is_configured(self) -> bool:
        return bool(self.webhook_url)

    async def send(self, alert: Alert) -> bool:
        """Send Discord embed message."""
        if not self.is_configured():
            logger.warning("discord_not_configured")
            return False

        message = self._format_discord_embed(alert)

        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.webhook_url,
                    json=message,
                    timeout=10.0,
                )
                response.raise_for_status()
                logger.info("discord_alert_sent", title=alert.title)
                return True
        except Exception as e:
            logger.error("discord_alert_failed", error=str(e))
            return False

    def _format_discord_embed(self, alert: Alert) -> dict:
        """Format alert as Discord embed."""
        # Severity colors (Discord uses decimal)
        severity_colors = {
            AlertSeverity.LOW: 3066993,  # Green
            AlertSeverity.MEDIUM: 16776960,  # Yellow
            AlertSeverity.HIGH: 16744192,  # Orange
            AlertSeverity.CRITICAL: 16711680,  # Red
        }

        color = severity_colors.get(alert.severity, severity_colors[AlertSeverity.MEDIUM])

        fields = [
            {
                "name": "Threat Score",
                "value": f"{alert.threat_score:.2f}",
                "inline": True,
            },
            {
                "name": "Severity",
                "value": alert.severity.value.upper(),
                "inline": True,
            },
        ]

        if alert.targets:
            targets_text = "\n".join(f"• {t}" for t in alert.targets[:5])
            fields.append({
                "name": "Targets",
                "value": targets_text,
                "inline": False,
            })

        if alert.details.get("threat_factors"):
            factors_text = "\n".join(f"• {f}" for f in alert.details["threat_factors"][:5])
            fields.append({
                "name": "Threat Factors",
                "value": factors_text,
                "inline": False,
            })

        return {
            "embeds": [
                {
                    "title": alert.title,
                    "description": alert.summary,
                    "color": color,
                    "fields": fields,
                    "footer": {
                        "text": "Detected by Snare",
                    },
                    "timestamp": alert.timestamp.isoformat(),
                }
            ]
        }


class EmailAlertProvider(AlertProvider):
    """Send alerts via email (SMTP)."""

    def __init__(
        self,
        smtp_host: str | None = None,
        smtp_port: int = 587,
        username: str | None = None,
        password: str | None = None,
        from_addr: str | None = None,
        to_addrs: list[str] | None = None,
        use_tls: bool = True,
    ):
        self.smtp_host = smtp_host or os.environ.get("SMTP_HOST", "smtp.gmail.com")
        self.smtp_port = smtp_port
        self.username = username or os.environ.get("SMTP_USERNAME")
        self.password = password or os.environ.get("SMTP_PASSWORD")
        self.from_addr = from_addr or os.environ.get("SMTP_FROM", self.username)
        self.use_tls = use_tls

        to_env = os.environ.get("SMTP_TO", "")
        self.to_addrs = to_addrs or [addr.strip() for addr in to_env.split(",") if addr.strip()]

    @property
    def name(self) -> str:
        return "email"

    def is_configured(self) -> bool:
        return bool(
            self.smtp_host
            and self.username
            and self.password
            and self.from_addr
            and self.to_addrs
        )

    async def send(self, alert: Alert) -> bool:
        """Send HTML email with alert details."""
        if not self.is_configured():
            logger.warning("email_not_configured")
            return False

        try:
            msg = MIMEMultipart("alternative")
            msg["Subject"] = f"[Snare Alert] {alert.title}"
            msg["From"] = self.from_addr
            msg["To"] = ", ".join(self.to_addrs)

            # Create HTML content
            html = self._format_email_html(alert)
            msg.attach(MIMEText(html, "html"))

            # Send email
            with smtplib.SMTP(self.smtp_host, self.smtp_port) as server:
                if self.use_tls:
                    server.starttls()
                server.login(self.username, self.password)
                server.sendmail(self.from_addr, self.to_addrs, msg.as_string())

            logger.info("email_alert_sent", title=alert.title, to=self.to_addrs)
            return True

        except Exception as e:
            logger.error("email_alert_failed", error=str(e))
            return False

    def _format_email_html(self, alert: Alert) -> str:
        """Format alert as HTML email."""
        severity_colors = {
            AlertSeverity.LOW: "#36a64f",
            AlertSeverity.MEDIUM: "#ffcc00",
            AlertSeverity.HIGH: "#ff6600",
            AlertSeverity.CRITICAL: "#ff0000",
        }

        color = severity_colors.get(alert.severity, "#ffcc00")

        targets_html = ""
        if alert.targets:
            targets_list = "".join(f"<li>{t}</li>" for t in alert.targets[:10])
            targets_html = f"<h3>Targets</h3><ul>{targets_list}</ul>"

        factors_html = ""
        if alert.details.get("threat_factors"):
            factors_list = "".join(f"<li>{f}</li>" for f in alert.details["threat_factors"])
            factors_html = f"<h3>Threat Factors</h3><ul>{factors_list}</ul>"

        return f"""
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; line-height: 1.6; }}
                .header {{ background-color: {color}; color: white; padding: 20px; }}
                .content {{ padding: 20px; }}
                .metric {{ display: inline-block; margin-right: 30px; }}
                .metric-value {{ font-size: 24px; font-weight: bold; }}
                .metric-label {{ color: #666; }}
            </style>
        </head>
        <body>
            <div class="header">
                <h1>{alert.title}</h1>
            </div>
            <div class="content">
                <p>{alert.summary}</p>

                <div class="metric">
                    <div class="metric-value">{alert.threat_score:.2f}</div>
                    <div class="metric-label">Threat Score</div>
                </div>
                <div class="metric">
                    <div class="metric-value">{alert.severity.value.upper()}</div>
                    <div class="metric-label">Severity</div>
                </div>

                {targets_html}
                {factors_html}

                <p style="color: #999; font-size: 12px;">
                    Detected by Snare at {alert.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}
                </p>
            </div>
        </body>
        </html>
        """


class AlertManager:
    """Manage multiple alert providers."""

    def __init__(self):
        self.providers: list[AlertProvider] = []

    def add_provider(self, provider: AlertProvider) -> None:
        """Add an alert provider."""
        if provider.is_configured():
            self.providers.append(provider)
            logger.info("alert_provider_added", provider=provider.name)
        else:
            logger.warning("alert_provider_not_configured", provider=provider.name)

    def configure_from_env(self) -> None:
        """Auto-configure providers from environment variables."""
        # Slack
        if os.environ.get("SLACK_WEBHOOK_URL"):
            self.add_provider(SlackAlertProvider())

        # Discord
        if os.environ.get("DISCORD_WEBHOOK_URL"):
            self.add_provider(DiscordAlertProvider())

        # Email
        if os.environ.get("SMTP_HOST") or os.environ.get("SMTP_USERNAME"):
            self.add_provider(EmailAlertProvider())

    def configure_from_config(self, config: dict) -> None:
        """Configure providers from snare.yaml config."""
        alerts_config = config.get("alerts", {})

        if alerts_config.get("slack", {}).get("enabled"):
            webhook = alerts_config["slack"].get("webhook_url")
            self.add_provider(SlackAlertProvider(webhook))

        if alerts_config.get("discord", {}).get("enabled"):
            webhook = alerts_config["discord"].get("webhook_url")
            self.add_provider(DiscordAlertProvider(webhook))

        if alerts_config.get("email", {}).get("enabled"):
            email_config = alerts_config["email"]
            self.add_provider(
                EmailAlertProvider(
                    smtp_host=email_config.get("smtp_host"),
                    smtp_port=email_config.get("smtp_port", 587),
                    username=email_config.get("username"),
                    password=email_config.get("password"),
                    from_addr=email_config.get("from"),
                    to_addrs=email_config.get("to", []),
                )
            )

    async def send_alert(self, alert: Alert) -> dict[str, bool]:
        """
        Send alert to all configured providers.

        Returns dict of provider_name -> success.
        """
        results = {}

        for provider in self.providers:
            try:
                success = await provider.send(alert)
                results[provider.name] = success
            except Exception as e:
                logger.error(
                    "alert_provider_error",
                    provider=provider.name,
                    error=str(e),
                )
                results[provider.name] = False

        return results

    async def alert_on_scan_result(
        self,
        result: "TargetScanResult",  # Forward reference
        min_severity: AlertSeverity = AlertSeverity.MEDIUM,
    ) -> dict[str, bool] | None:
        """Create and send alert for a scan result if it meets threshold."""
        severity = score_to_severity(result.final_threat_score)

        # Check if severity meets threshold
        severity_order = [
            AlertSeverity.LOW,
            AlertSeverity.MEDIUM,
            AlertSeverity.HIGH,
            AlertSeverity.CRITICAL,
        ]
        if severity_order.index(severity) < severity_order.index(min_severity):
            return None

        alert = Alert(
            title=f"Threat Detected: {result.final_status.upper()}",
            severity=severity,
            summary=f"Snare detected a potential prompt injection threat at {result.url}",
            details={
                "threat_factors": result.threat_factors,
                "stages_completed": [s.value for s in result.stages_completed],
            },
            targets=[result.url],
            threat_score=result.final_threat_score,
        )

        return await self.send_alert(alert)

    async def alert_on_summary(
        self,
        summary: "PipelineSummary",  # Forward reference
        min_confirmed: int = 1,
    ) -> dict[str, bool] | None:
        """Send summary alert after a scan run if threats were found."""
        if summary.targets_confirmed < min_confirmed:
            return None

        # Determine severity from number of threats
        if summary.targets_confirmed >= 5:
            severity = AlertSeverity.CRITICAL
        elif summary.targets_confirmed >= 2:
            severity = AlertSeverity.HIGH
        else:
            severity = AlertSeverity.MEDIUM

        targets = [r.url for r in summary.top_threats[:5]]

        alert = Alert(
            title=f"Scan Complete: {summary.targets_confirmed} Confirmed Threats",
            severity=severity,
            summary=(
                f"Snare scan completed. Found {summary.targets_confirmed} confirmed "
                f"and {summary.targets_suspicious} suspicious targets out of "
                f"{summary.targets_scanned} scanned."
            ),
            details={
                "targets_scanned": summary.targets_scanned,
                "targets_clean": summary.targets_clean,
                "targets_suspicious": summary.targets_suspicious,
                "targets_confirmed": summary.targets_confirmed,
            },
            targets=targets,
            threat_score=max(
                (r.final_threat_score for r in summary.top_threats),
                default=0.0,
            ),
        )

        return await self.send_alert(alert)

    def get_provider_status(self) -> dict[str, bool]:
        """Get configuration status of all provider types."""
        return {
            "slack": any(p.name == "slack" for p in self.providers),
            "discord": any(p.name == "discord" for p in self.providers),
            "email": any(p.name == "email" for p in self.providers),
        }


def score_to_severity(score: float) -> AlertSeverity:
    """Map threat score to alert severity."""
    if score >= 0.8:
        return AlertSeverity.CRITICAL
    elif score >= 0.6:
        return AlertSeverity.HIGH
    elif score >= 0.4:
        return AlertSeverity.MEDIUM
    return AlertSeverity.LOW


def create_test_alert() -> Alert:
    """Create a test alert for validation."""
    return Alert(
        title="Test Alert from Snare",
        severity=AlertSeverity.LOW,
        summary="This is a test alert to verify your alert configuration is working correctly.",
        details={
            "threat_factors": ["test_factor_1", "test_factor_2"],
            "test": True,
        },
        targets=["https://example.com/test"],
        threat_score=0.25,
    )
