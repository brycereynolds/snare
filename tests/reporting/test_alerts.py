"""
Tests for the alert module.
"""

from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from snare.reporting.alerts import (
    Alert,
    AlertManager,
    AlertSeverity,
    DiscordAlertProvider,
    EmailAlertProvider,
    SlackAlertProvider,
    score_to_severity,
)


class TestAlertSeverity:
    """Tests for AlertSeverity enum."""

    def test_all_severities_exist(self):
        """Test all expected severities exist."""
        assert AlertSeverity.LOW.value == "low"
        assert AlertSeverity.MEDIUM.value == "medium"
        assert AlertSeverity.HIGH.value == "high"
        assert AlertSeverity.CRITICAL.value == "critical"


class TestAlert:
    """Tests for Alert dataclass."""

    def test_create_alert(self):
        """Test creating an alert."""
        now = datetime.now(timezone.utc)
        alert = Alert(
            title="Test Alert",
            severity=AlertSeverity.HIGH,
            summary="This is a test alert",
            details={"key": "value"},
            targets=["https://example.com"],
            threat_score=0.85,
            timestamp=now,
        )

        assert alert.title == "Test Alert"
        assert alert.severity == AlertSeverity.HIGH
        assert alert.summary == "This is a test alert"
        assert alert.details == {"key": "value"}
        assert alert.targets == ["https://example.com"]
        assert alert.threat_score == 0.85
        assert alert.timestamp == now

    def test_default_timestamp(self):
        """Test that timestamp defaults to now."""
        alert = Alert(
            title="Test",
            severity=AlertSeverity.LOW,
            summary="Test",
            details={},
            targets=[],
            threat_score=0.0,
        )

        assert alert.timestamp is not None
        # Should be recent (within last minute)
        diff = datetime.now(timezone.utc) - alert.timestamp
        assert diff.total_seconds() < 60


class TestScoreToSeverity:
    """Tests for score_to_severity function."""

    def test_critical_threshold(self):
        """Test critical severity threshold."""
        assert score_to_severity(0.8) == AlertSeverity.CRITICAL
        assert score_to_severity(0.9) == AlertSeverity.CRITICAL
        assert score_to_severity(1.0) == AlertSeverity.CRITICAL

    def test_high_threshold(self):
        """Test high severity threshold."""
        assert score_to_severity(0.6) == AlertSeverity.HIGH
        assert score_to_severity(0.7) == AlertSeverity.HIGH
        assert score_to_severity(0.79) == AlertSeverity.HIGH

    def test_medium_threshold(self):
        """Test medium severity threshold."""
        assert score_to_severity(0.4) == AlertSeverity.MEDIUM
        assert score_to_severity(0.5) == AlertSeverity.MEDIUM
        assert score_to_severity(0.59) == AlertSeverity.MEDIUM

    def test_low_threshold(self):
        """Test low severity threshold."""
        assert score_to_severity(0.0) == AlertSeverity.LOW
        assert score_to_severity(0.2) == AlertSeverity.LOW
        assert score_to_severity(0.39) == AlertSeverity.LOW


class TestSlackAlertProvider:
    """Tests for SlackAlertProvider."""

    def test_not_configured_without_url(self):
        """Test provider is not configured without webhook URL."""
        with patch.dict("os.environ", {}, clear=True):
            provider = SlackAlertProvider()
            assert provider.is_configured() is False

    def test_configured_with_url(self):
        """Test provider is configured with webhook URL."""
        provider = SlackAlertProvider(webhook_url="https://hooks.slack.com/test")
        assert provider.is_configured() is True

    def test_name(self):
        """Test provider name."""
        provider = SlackAlertProvider()
        assert provider.name == "slack"

    def test_format_slack_message(self):
        """Test message formatting."""
        provider = SlackAlertProvider(webhook_url="https://hooks.slack.com/test")
        now = datetime.now(timezone.utc)

        alert = Alert(
            title="Test Alert",
            severity=AlertSeverity.HIGH,
            summary="Test summary",
            details={"threat_factors": ["injection", "cloaking"]},
            targets=["https://target.com"],
            threat_score=0.8,
            timestamp=now,
        )

        payload = provider._format_slack_message(alert)

        assert "attachments" in payload
        assert len(payload["attachments"]) == 1
        # Check color - HIGH is orange
        assert payload["attachments"][0]["color"] == "#ff6600"

    def test_severity_colors(self):
        """Test severity to color mapping."""
        provider = SlackAlertProvider(webhook_url="https://hooks.slack.com/test")
        now = datetime.now(timezone.utc)

        color_map = {
            AlertSeverity.LOW: "#36a64f",      # Green
            AlertSeverity.MEDIUM: "#ffcc00",   # Yellow
            AlertSeverity.HIGH: "#ff6600",     # Orange
            AlertSeverity.CRITICAL: "#ff0000", # Red
        }

        for severity, expected_color in color_map.items():
            alert = Alert(
                title="Test",
                severity=severity,
                summary="Test",
                details={},
                targets=[],
                threat_score=0.5,
                timestamp=now,
            )
            payload = provider._format_slack_message(alert)
            assert payload["attachments"][0]["color"] == expected_color

    @pytest.mark.asyncio
    async def test_send_success(self):
        """Test successful alert sending."""
        provider = SlackAlertProvider(webhook_url="https://hooks.slack.com/test")
        now = datetime.now(timezone.utc)

        alert = Alert(
            title="Test",
            severity=AlertSeverity.MEDIUM,
            summary="Test",
            details={},
            targets=[],
            threat_score=0.5,
            timestamp=now,
        )

        with patch("httpx.AsyncClient") as mock_client:
            mock_response = MagicMock()
            mock_response.status_code = 200
            mock_response.raise_for_status = MagicMock()  # No exception
            mock_client_instance = AsyncMock()
            mock_client_instance.post = AsyncMock(return_value=mock_response)
            mock_client_instance.__aenter__ = AsyncMock(return_value=mock_client_instance)
            mock_client_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_client_instance

            result = await provider.send(alert)
            assert result is True

    @pytest.mark.asyncio
    async def test_send_failure(self):
        """Test failed alert sending."""
        provider = SlackAlertProvider(webhook_url="https://hooks.slack.com/test")
        now = datetime.now(timezone.utc)

        alert = Alert(
            title="Test",
            severity=AlertSeverity.MEDIUM,
            summary="Test",
            details={},
            targets=[],
            threat_score=0.5,
            timestamp=now,
        )

        with patch("httpx.AsyncClient") as mock_client:
            mock_client_instance = AsyncMock()
            mock_client_instance.post = AsyncMock(side_effect=Exception("Connection failed"))
            mock_client_instance.__aenter__ = AsyncMock(return_value=mock_client_instance)
            mock_client_instance.__aexit__ = AsyncMock(return_value=None)
            mock_client.return_value = mock_client_instance

            result = await provider.send(alert)
            assert result is False


class TestDiscordAlertProvider:
    """Tests for DiscordAlertProvider."""

    def test_not_configured_without_url(self):
        """Test provider is not configured without webhook URL."""
        with patch.dict("os.environ", {}, clear=True):
            provider = DiscordAlertProvider()
            assert provider.is_configured() is False

    def test_configured_with_url(self):
        """Test provider is configured with webhook URL."""
        provider = DiscordAlertProvider(webhook_url="https://discord.com/api/webhooks/test")
        assert provider.is_configured() is True

    def test_name(self):
        """Test provider name."""
        provider = DiscordAlertProvider()
        assert provider.name == "discord"

    def test_format_discord_embed(self):
        """Test Discord message formatting."""
        provider = DiscordAlertProvider(webhook_url="https://discord.com/api/webhooks/test")
        now = datetime.now(timezone.utc)

        alert = Alert(
            title="Test Alert",
            severity=AlertSeverity.CRITICAL,
            summary="Critical issue detected",
            details={"threat_factors": ["injection"]},
            targets=["https://evil.com"],
            threat_score=0.95,
            timestamp=now,
        )

        payload = provider._format_discord_embed(alert)

        assert "embeds" in payload
        assert len(payload["embeds"]) == 1
        embed = payload["embeds"][0]
        assert embed["title"] == "Test Alert"
        assert embed["color"] == 16711680  # Red for CRITICAL

    def test_severity_colors(self):
        """Test severity to Discord color mapping."""
        provider = DiscordAlertProvider(webhook_url="https://discord.com/test")
        now = datetime.now(timezone.utc)

        color_map = {
            AlertSeverity.LOW: 3066993,       # Green
            AlertSeverity.MEDIUM: 16776960,   # Yellow
            AlertSeverity.HIGH: 16744192,     # Orange
            AlertSeverity.CRITICAL: 16711680, # Red
        }

        for severity, expected_color in color_map.items():
            alert = Alert(
                title="Test",
                severity=severity,
                summary="Test",
                details={},
                targets=[],
                threat_score=0.5,
                timestamp=now,
            )
            payload = provider._format_discord_embed(alert)
            assert payload["embeds"][0]["color"] == expected_color


class TestEmailAlertProvider:
    """Tests for EmailAlertProvider."""

    def test_not_configured_without_settings(self):
        """Test provider is not configured without SMTP settings."""
        with patch.dict("os.environ", {}, clear=True):
            provider = EmailAlertProvider()
            assert provider.is_configured() is False

    def test_configured_with_settings(self):
        """Test provider is configured with SMTP settings."""
        provider = EmailAlertProvider(
            smtp_host="smtp.example.com",
            smtp_port=587,
            username="user@example.com",
            password="password123",
            from_addr="alerts@example.com",
            to_addrs=["security@example.com"],
        )
        assert provider.is_configured() is True

    def test_not_configured_missing_password(self):
        """Test provider is not configured without password."""
        provider = EmailAlertProvider(
            smtp_host="smtp.example.com",
            smtp_port=587,
            username="user@example.com",
            from_addr="alerts@example.com",
            to_addrs=["security@example.com"],
        )
        assert provider.is_configured() is False

    def test_not_configured_missing_to_addrs(self):
        """Test provider is not configured without recipients."""
        provider = EmailAlertProvider(
            smtp_host="smtp.example.com",
            smtp_port=587,
            username="user@example.com",
            password="password123",
            from_addr="alerts@example.com",
            to_addrs=[],
        )
        assert provider.is_configured() is False

    def test_name(self):
        """Test provider name."""
        provider = EmailAlertProvider()
        assert provider.name == "email"


class TestAlertManager:
    """Tests for AlertManager."""

    def test_create_manager(self):
        """Test creating an alert manager."""
        manager = AlertManager()
        assert manager.providers == []

    def test_add_configured_provider(self):
        """Test adding a configured provider."""
        manager = AlertManager()
        provider = SlackAlertProvider(webhook_url="https://hooks.slack.com/test")

        manager.add_provider(provider)

        assert len(manager.providers) == 1
        assert manager.providers[0] == provider

    def test_add_unconfigured_provider(self):
        """Test adding an unconfigured provider doesn't add it."""
        manager = AlertManager()
        with patch.dict("os.environ", {}, clear=True):
            provider = SlackAlertProvider()  # No webhook URL
            manager.add_provider(provider)
            assert len(manager.providers) == 0

    def test_get_provider_status_empty(self):
        """Test provider status when none configured."""
        manager = AlertManager()
        status = manager.get_provider_status()
        assert status == {"slack": False, "discord": False, "email": False}

    def test_get_provider_status_configured(self):
        """Test provider status when some configured."""
        manager = AlertManager()
        manager.add_provider(SlackAlertProvider(webhook_url="https://hooks.slack.com/test"))

        status = manager.get_provider_status()

        assert status["slack"] is True
        assert status["discord"] is False
        assert status["email"] is False

    def test_configure_from_env(self):
        """Test configuring from environment variables."""
        with patch.dict("os.environ", {
            "SLACK_WEBHOOK_URL": "https://hooks.slack.com/test",
            "DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/test",
        }, clear=True):
            manager = AlertManager()
            manager.configure_from_env()

            status = manager.get_provider_status()
            assert status["slack"] is True
            assert status["discord"] is True
            assert status["email"] is False

    def test_configure_from_config(self):
        """Test configuring from config dictionary."""
        config = {
            "alerts": {
                "slack": {
                    "enabled": True,
                    "webhook_url": "https://hooks.slack.com/test",
                },
                "discord": {
                    "enabled": True,
                    "webhook_url": "https://discord.com/api/webhooks/test",
                },
            },
        }

        manager = AlertManager()
        manager.configure_from_config(config)

        status = manager.get_provider_status()
        assert status["slack"] is True
        assert status["discord"] is True

    @pytest.mark.asyncio
    async def test_send_alert(self):
        """Test sending alert to all providers."""
        manager = AlertManager()

        # Create mock providers
        mock_slack = MagicMock(spec=SlackAlertProvider)
        mock_slack.is_configured.return_value = True
        mock_slack.name = "slack"
        mock_slack.send = AsyncMock(return_value=True)

        mock_discord = MagicMock(spec=DiscordAlertProvider)
        mock_discord.is_configured.return_value = True
        mock_discord.name = "discord"
        mock_discord.send = AsyncMock(return_value=False)

        manager.providers = [mock_slack, mock_discord]

        now = datetime.now(timezone.utc)
        alert = Alert(
            title="Test",
            severity=AlertSeverity.HIGH,
            summary="Test",
            details={},
            targets=[],
            threat_score=0.8,
            timestamp=now,
        )

        results = await manager.send_alert(alert)

        assert results["slack"] is True
        assert results["discord"] is False
        mock_slack.send.assert_called_once_with(alert)
        mock_discord.send.assert_called_once_with(alert)

    @pytest.mark.asyncio
    async def test_send_alert_empty_providers(self):
        """Test sending alert with no providers returns empty dict."""
        manager = AlertManager()

        now = datetime.now(timezone.utc)
        alert = Alert(
            title="Test",
            severity=AlertSeverity.LOW,
            summary="Test",
            details={},
            targets=[],
            threat_score=0.3,
            timestamp=now,
        )

        results = await manager.send_alert(alert)

        assert results == {}


class TestAlertManagerHelpers:
    """Tests for AlertManager helper methods."""

    @pytest.mark.asyncio
    async def test_alert_on_scan_result_high_score(self):
        """Test creating alert from high-score scan result."""
        manager = AlertManager()

        mock_provider = MagicMock(spec=SlackAlertProvider)
        mock_provider.is_configured.return_value = True
        mock_provider.name = "slack"
        mock_provider.send = AsyncMock(return_value=True)
        manager.providers = [mock_provider]

        # Mock scan result
        mock_result = MagicMock()
        mock_result.url = "https://evil.com"
        mock_result.final_status = "confirmed"
        mock_result.final_threat_score = 0.95
        mock_result.threat_factors = ["injection", "cloaking"]
        mock_result.stages_completed = []

        results = await manager.alert_on_scan_result(mock_result)

        assert results is not None
        assert results["slack"] is True
        mock_provider.send.assert_called_once()
        call_args = mock_provider.send.call_args[0][0]
        assert call_args.severity == AlertSeverity.CRITICAL

    @pytest.mark.asyncio
    async def test_alert_on_scan_result_skips_low_score(self):
        """Test that low-score results don't trigger alerts."""
        manager = AlertManager()

        mock_provider = MagicMock(spec=SlackAlertProvider)
        mock_provider.is_configured.return_value = True
        mock_provider.name = "slack"
        mock_provider.send = AsyncMock()
        manager.providers = [mock_provider]

        mock_result = MagicMock()
        mock_result.url = "https://clean.com"
        mock_result.final_status = "clean"
        mock_result.final_threat_score = 0.2

        # Min severity is MEDIUM (0.4-0.6), score 0.2 gives LOW
        results = await manager.alert_on_scan_result(
            mock_result, min_severity=AlertSeverity.MEDIUM
        )

        assert results is None
        mock_provider.send.assert_not_called()

    @pytest.mark.asyncio
    async def test_alert_on_summary(self):
        """Test creating alert from pipeline summary."""
        manager = AlertManager()

        mock_provider = MagicMock(spec=SlackAlertProvider)
        mock_provider.is_configured.return_value = True
        mock_provider.name = "slack"
        mock_provider.send = AsyncMock(return_value=True)
        manager.providers = [mock_provider]

        # Mock top threat
        mock_threat = MagicMock()
        mock_threat.url = "https://evil.com"
        mock_threat.final_threat_score = 0.9

        mock_summary = MagicMock()
        mock_summary.targets_scanned = 100
        mock_summary.targets_confirmed = 5
        mock_summary.targets_suspicious = 10
        mock_summary.targets_clean = 85
        mock_summary.top_threats = [mock_threat]
        mock_summary.started_at = datetime.now(timezone.utc)
        mock_summary.completed_at = datetime.now(timezone.utc)

        results = await manager.alert_on_summary(mock_summary, min_confirmed=1)

        assert results is not None
        assert results["slack"] is True
        mock_provider.send.assert_called_once()

    @pytest.mark.asyncio
    async def test_alert_on_summary_skips_when_no_threats(self):
        """Test that summary with no threats doesn't trigger alert."""
        manager = AlertManager()

        mock_provider = MagicMock(spec=SlackAlertProvider)
        mock_provider.is_configured.return_value = True
        mock_provider.name = "slack"
        mock_provider.send = AsyncMock()
        manager.providers = [mock_provider]

        mock_summary = MagicMock()
        mock_summary.targets_scanned = 100
        mock_summary.targets_confirmed = 0
        mock_summary.targets_suspicious = 2

        results = await manager.alert_on_summary(mock_summary, min_confirmed=1)

        assert results is None
        mock_provider.send.assert_not_called()
