"""Tests for Snare CLI."""

from click.testing import CliRunner

from snare.cli.main import cli


def test_cli_help():
    """Test that CLI help works."""
    runner = CliRunner()
    result = runner.invoke(cli, ["--help"])
    assert result.exit_code == 0
    assert "Hunt prompt injections" in result.output


def test_cli_version():
    """Test that version flag works."""
    runner = CliRunner()
    result = runner.invoke(cli, ["--version"])
    assert result.exit_code == 0
    assert "0.1.0" in result.output


def test_hunt_help():
    """Test hunt command help."""
    runner = CliRunner()
    result = runner.invoke(cli, ["hunt", "--help"])
    assert result.exit_code == 0
    assert "Hunt for suspicious pages" in result.output


def test_analyze_help():
    """Test analyze command help."""
    runner = CliRunner()
    result = runner.invoke(cli, ["analyze", "--help"])
    assert result.exit_code == 0
    assert "Analyze a URL" in result.output


def test_canary_help():
    """Test canary command help."""
    runner = CliRunner()
    result = runner.invoke(cli, ["canary", "--help"])
    assert result.exit_code == 0
    assert "canary agents" in result.output


def test_db_help():
    """Test db command help."""
    runner = CliRunner()
    result = runner.invoke(cli, ["db", "--help"])
    assert result.exit_code == 0
    assert "Database operations" in result.output


def test_export_help():
    """Test export command help."""
    runner = CliRunner()
    result = runner.invoke(cli, ["export", "--help"])
    assert result.exit_code == 0
    assert "Export IOCs" in result.output
