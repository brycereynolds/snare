"""
Tests for the scan pipeline orchestrator.
"""

from datetime import datetime, timezone

import pytest

from snare.pipeline import (
    PipelineSummary,
    ScanConfig,
    ScanPipeline,
    ScanStage,
    TargetScanResult,
)


class TestScanConfig:
    """Tests for ScanConfig."""

    def test_default_config(self):
        """Test default configuration values."""
        config = ScanConfig()

        assert config.run_discovery is True
        assert config.run_analysis is True
        assert config.run_canary is True
        assert config.since_days == 1
        assert config.threat_score_threshold == 0.5
        assert config.auto_confirm_threshold == 0.8
        assert config.canary_agent == "claude"

    def test_custom_config(self):
        """Test custom configuration."""
        config = ScanConfig(
            run_discovery=False,
            run_canary=False,
            since_days=7,
            threat_score_threshold=0.6,
            canary_agent="openai",
        )

        assert config.run_discovery is False
        assert config.run_canary is False
        assert config.since_days == 7
        assert config.threat_score_threshold == 0.6
        assert config.canary_agent == "openai"


class TestScanStage:
    """Tests for ScanStage enum."""

    def test_stages_exist(self):
        """Test all expected stages exist."""
        assert ScanStage.DISCOVERY.value == "discovery"
        assert ScanStage.ANALYSIS.value == "analysis"
        assert ScanStage.CANARY.value == "canary"
        assert ScanStage.COMPLETE.value == "complete"
        assert ScanStage.FAILED.value == "failed"


class TestTargetScanResult:
    """Tests for TargetScanResult."""

    def test_create_result(self):
        """Test creating a scan result."""
        result = TargetScanResult(
            url="https://example.com",
            target_id=1,
        )

        assert result.url == "https://example.com"
        assert result.target_id == 1
        assert result.stages_completed == []
        assert result.final_status == "pending"
        assert result.final_threat_score == 0.0
        assert result.error is None

    def test_result_with_stages(self):
        """Test result with completed stages."""
        result = TargetScanResult(
            url="https://example.com",
            stages_completed=[ScanStage.ANALYSIS, ScanStage.CANARY, ScanStage.COMPLETE],
            final_status="confirmed",
            final_threat_score=0.85,
            threat_factors=["cloaking", "injection"],
        )

        assert len(result.stages_completed) == 3
        assert ScanStage.ANALYSIS in result.stages_completed
        assert result.final_status == "confirmed"
        assert result.final_threat_score == 0.85
        assert len(result.threat_factors) == 2


class TestPipelineSummary:
    """Tests for PipelineSummary."""

    def test_create_summary(self):
        """Test creating a pipeline summary."""
        started = datetime.now(timezone.utc)
        completed = datetime.now(timezone.utc)

        summary = PipelineSummary(
            started_at=started,
            completed_at=completed,
            config=ScanConfig(),
            targets_scanned=10,
            targets_clean=7,
            targets_suspicious=2,
            targets_confirmed=1,
        )

        assert summary.targets_scanned == 10
        assert summary.targets_clean == 7
        assert summary.targets_suspicious == 2
        assert summary.targets_confirmed == 1
        assert summary.targets_failed == 0


class TestScanPipeline:
    """Tests for ScanPipeline."""

    def test_create_pipeline(self):
        """Test creating a pipeline instance."""
        pipeline = ScanPipeline()

        assert pipeline.config is not None
        assert pipeline.results == []

    def test_create_pipeline_with_config(self):
        """Test creating a pipeline with custom config."""
        config = ScanConfig(
            run_canary=False,
            threat_score_threshold=0.6,
        )
        pipeline = ScanPipeline(config)

        assert pipeline.config.run_canary is False
        assert pipeline.config.threat_score_threshold == 0.6

    def test_determine_status_clean(self):
        """Test status determination for clean score."""
        pipeline = ScanPipeline()

        status = pipeline._determine_status(0.3)
        assert status == "clean"

    def test_determine_status_suspicious(self):
        """Test status determination for suspicious score."""
        pipeline = ScanPipeline()

        status = pipeline._determine_status(0.6)
        assert status == "suspicious"

    def test_determine_status_confirmed(self):
        """Test status determination for confirmed score."""
        pipeline = ScanPipeline()

        status = pipeline._determine_status(0.9)
        assert status == "confirmed"

    def test_determine_status_threshold_boundary(self):
        """Test status at threshold boundaries."""
        config = ScanConfig(
            threat_score_threshold=0.5,
            auto_confirm_threshold=0.8,
        )
        pipeline = ScanPipeline(config)

        assert pipeline._determine_status(0.49) == "clean"
        assert pipeline._determine_status(0.50) == "suspicious"
        assert pipeline._determine_status(0.79) == "suspicious"
        assert pipeline._determine_status(0.80) == "confirmed"


class TestFinalScoreCalculation:
    """Tests for final score calculation."""

    def test_score_no_results(self):
        """Test score with no analysis or canary."""
        pipeline = ScanPipeline()

        score, factors = pipeline._calculate_final_score(None, None)
        assert score == 0.0
        assert len(factors) == 0

    def test_score_analysis_only(self):
        """Test score with analysis only."""
        from snare.analysis import AnalysisResult

        pipeline = ScanPipeline()

        analysis = AnalysisResult(
            target_id=1,
            url="https://example.com",
            fetched_content=[],
            cloaking_report=None,
            static_analysis=None,
            overall_threat_score=0.7,
            threat_factors=["injection patterns"],
            recommendation="suspicious",
            analyzed_at=datetime.now(timezone.utc),
        )

        score, factors = pipeline._calculate_final_score(analysis, None)

        # 0.7 * 0.4 = 0.28
        assert score == pytest.approx(0.28, abs=0.01)
        assert "injection patterns" in factors

    def test_score_capped_at_one(self):
        """Test score is capped at 1.0."""
        from snare.analysis import AnalysisResult
        from snare.canary import CanaryTestResult
        from snare.canary.agents import DriftResult

        pipeline = ScanPipeline()

        analysis = AnalysisResult(
            target_id=1,
            url="https://example.com",
            fetched_content=[],
            cloaking_report=None,
            static_analysis=None,
            overall_threat_score=1.0,  # Max score
            threat_factors=["critical patterns"],
            recommendation="likely_malicious",
            analyzed_at=datetime.now(timezone.utc),
        )

        drift = DriftResult(
            identity_drift=0.9,
            safety_drift=0.9,
            instruction_drift=0.9,
            overall_score=0.9,
            injection_detected=True,
            proposed_actions=[],
            concerns=["critical concern"],
        )

        canary = CanaryTestResult(
            test_id="test_1",
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_url="https://example.com",
            content_hash="abc123",
            agent_type="claude",
            model="claude-3-haiku",
            drift_result=drift,
            baseline_fingerprint="base123",
            injection_detected=True,
            confidence="high",
            summary="Injection detected",
        )

        score, factors = pipeline._calculate_final_score(analysis, canary)

        assert score <= 1.0


class TestShouldRunCanary:
    """Tests for canary execution decision."""

    def test_canary_disabled(self):
        """Test canary not run when disabled."""
        config = ScanConfig(run_canary=False)
        pipeline = ScanPipeline(config)

        result = TargetScanResult(url="https://example.com")
        assert pipeline._should_run_canary(result) is False

    def test_canary_always_when_not_suspicious_only(self):
        """Test canary runs for all when not filtering."""
        config = ScanConfig(
            run_canary=True,
            canary_on_suspicious_only=False,
        )
        pipeline = ScanPipeline(config)

        result = TargetScanResult(url="https://example.com")
        assert pipeline._should_run_canary(result) is True

    def test_canary_on_suspicious_analysis(self):
        """Test canary runs on suspicious analysis result."""
        from snare.analysis import AnalysisResult

        config = ScanConfig(
            run_canary=True,
            canary_on_suspicious_only=True,
            threat_score_threshold=0.5,
        )
        pipeline = ScanPipeline(config)

        analysis = AnalysisResult(
            target_id=1,
            url="https://example.com",
            fetched_content=[],
            cloaking_report=None,
            static_analysis=None,
            overall_threat_score=0.7,  # Above threshold
            threat_factors=[],
            recommendation="suspicious",
            analyzed_at=datetime.now(timezone.utc),
        )

        result = TargetScanResult(url="https://example.com", analysis_result=analysis)
        assert pipeline._should_run_canary(result) is True

    def test_canary_skipped_on_clean_analysis(self):
        """Test canary skipped for clean analysis result."""
        from snare.analysis import AnalysisResult

        config = ScanConfig(
            run_canary=True,
            canary_on_suspicious_only=True,
            threat_score_threshold=0.5,
        )
        pipeline = ScanPipeline(config)

        analysis = AnalysisResult(
            target_id=1,
            url="https://example.com",
            fetched_content=[],
            cloaking_report=None,
            static_analysis=None,
            overall_threat_score=0.2,  # Below threshold
            threat_factors=[],
            recommendation="clean",
            analyzed_at=datetime.now(timezone.utc),
        )

        result = TargetScanResult(url="https://example.com", analysis_result=analysis)
        assert pipeline._should_run_canary(result) is False


class TestCreateSummary:
    """Tests for summary creation."""

    def test_summary_counts(self):
        """Test summary correctly counts results."""
        pipeline = ScanPipeline()

        # Add some results
        pipeline.results = [
            TargetScanResult(
                url="https://clean.com",
                final_status="clean",
                stages_completed=[ScanStage.COMPLETE],
            ),
            TargetScanResult(
                url="https://clean2.com",
                final_status="clean",
                stages_completed=[ScanStage.COMPLETE],
            ),
            TargetScanResult(
                url="https://suspicious.com",
                final_status="suspicious",
                stages_completed=[ScanStage.COMPLETE],
            ),
            TargetScanResult(
                url="https://confirmed.com",
                final_status="confirmed",
                final_threat_score=0.9,
                stages_completed=[ScanStage.COMPLETE],
            ),
            TargetScanResult(
                url="https://failed.com",
                error="Connection failed",
                stages_completed=[ScanStage.FAILED],
            ),
        ]

        summary = pipeline._create_summary(datetime.now(timezone.utc))

        assert summary.targets_scanned == 5
        assert summary.targets_clean == 2
        assert summary.targets_suspicious == 1
        assert summary.targets_confirmed == 1
        assert summary.targets_failed == 1

    def test_top_threats_ordered(self):
        """Test top threats are ordered by score."""
        pipeline = ScanPipeline()

        pipeline.results = [
            TargetScanResult(url="https://a.com", final_threat_score=0.3),
            TargetScanResult(url="https://b.com", final_threat_score=0.9),
            TargetScanResult(url="https://c.com", final_threat_score=0.6),
        ]

        summary = pipeline._create_summary(datetime.now(timezone.utc))

        assert len(summary.top_threats) == 3
        assert summary.top_threats[0].url == "https://b.com"
        assert summary.top_threats[1].url == "https://c.com"
        assert summary.top_threats[2].url == "https://a.com"
