"""
Scan pipeline orchestrator - ties together Discovery, Analysis, and Canary modules.

This is the main integration point for running full scans on suspicious URLs.
"""

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Protocol

import structlog

from snare.analysis import (
    AnalysisResult,
    analyze_url,
    quick_analyze,
)
from snare.canary import (
    AgentType,
    CanaryTestConfig,
    CanaryTester,
    CanaryTestResult,
)
from snare.db import get_session
from snare.db.models import Target, TargetStatus
from snare.discovery import DiscoveryRunResult, run_discovery

logger = structlog.get_logger()


class ScanStage(Enum):
    """Stages of the scan pipeline."""

    DISCOVERY = "discovery"
    ANALYSIS = "analysis"
    CANARY = "canary"
    COMPLETE = "complete"
    FAILED = "failed"


@dataclass
class ScanConfig:
    """Configuration for the scan pipeline."""

    # Discovery settings
    run_discovery: bool = True
    search_terms_path: str | None = None
    since_days: int = 1
    max_discovery_results: int = 50
    priority_filter: str | None = None  # "high", "medium", "low"

    # Analysis settings
    run_analysis: bool = True
    use_playwright: bool = False  # Default to httpx for speed
    full_cloaking_matrix: bool = True

    # Canary settings
    run_canary: bool = True
    canary_agent: str = "claude"
    canary_on_suspicious_only: bool = True  # Only run canary if analysis finds issues

    # Thresholds
    threat_score_threshold: float = 0.5  # Mark as suspicious above this
    auto_confirm_threshold: float = 0.8  # Auto-confirm as malicious above this

    # Output
    store_evidence: bool = True
    evidence_dir: str = "./evidence"


@dataclass
class TargetScanResult:
    """Result of scanning a single target through the pipeline."""

    url: str
    target_id: int | None = None
    stages_completed: list[ScanStage] = field(default_factory=list)
    discovery_result: Any | None = None  # DiscoveryResult if from discovery
    analysis_result: AnalysisResult | None = None
    canary_result: CanaryTestResult | None = None
    final_status: str = "pending"
    final_threat_score: float = 0.0
    threat_factors: list[str] = field(default_factory=list)
    error: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None


@dataclass
class PipelineSummary:
    """Summary of a complete pipeline run."""

    started_at: datetime
    completed_at: datetime
    config: ScanConfig
    targets_scanned: int = 0
    targets_clean: int = 0
    targets_suspicious: int = 0
    targets_confirmed: int = 0
    targets_failed: int = 0
    results: list[TargetScanResult] = field(default_factory=list)
    top_threats: list[TargetScanResult] = field(default_factory=list)


class ProgressCallback(Protocol):
    """Protocol for progress callbacks."""

    def on_stage_start(self, url: str, stage: ScanStage) -> None:
        """Called when a stage starts."""
        ...

    def on_stage_complete(self, url: str, stage: ScanStage, success: bool) -> None:
        """Called when a stage completes."""
        ...

    def on_target_complete(self, result: TargetScanResult) -> None:
        """Called when a target scan completes."""
        ...

    def on_discovery_progress(self, query: str, found: int) -> None:
        """Called during discovery progress."""
        ...


class NoOpProgress:
    """No-op progress callback for when progress isn't needed."""

    def on_stage_start(self, url: str, stage: ScanStage) -> None:
        pass

    def on_stage_complete(self, url: str, stage: ScanStage, success: bool) -> None:
        pass

    def on_target_complete(self, result: TargetScanResult) -> None:
        pass

    def on_discovery_progress(self, query: str, found: int) -> None:
        pass


class ScanPipeline:
    """Main pipeline orchestrator."""

    def __init__(
        self,
        config: ScanConfig | None = None,
        progress: ProgressCallback | None = None,
    ):
        self.config = config or ScanConfig()
        self.progress = progress or NoOpProgress()
        self.results: list[TargetScanResult] = []
        self._canary_tester: CanaryTester | None = None

    async def scan_url(self, url: str, target_id: int | None = None) -> TargetScanResult:
        """
        Run full pipeline on a single URL.

        Args:
            url: The URL to scan
            target_id: Optional existing target ID in database

        Returns:
            TargetScanResult with all findings
        """
        result = TargetScanResult(
            url=url,
            target_id=target_id,
            started_at=datetime.now(timezone.utc),
        )

        try:
            # Create or get target in DB if not provided
            if target_id is None:
                target_id = self._ensure_target_in_db(url)
                result.target_id = target_id

            # Analysis stage
            if self.config.run_analysis:
                self.progress.on_stage_start(url, ScanStage.ANALYSIS)
                try:
                    result.analysis_result = await self._run_analysis_stage(url)
                    result.stages_completed.append(ScanStage.ANALYSIS)
                    self.progress.on_stage_complete(url, ScanStage.ANALYSIS, True)
                except Exception as e:
                    logger.warning("Analysis failed", url=url, error=str(e))
                    self.progress.on_stage_complete(url, ScanStage.ANALYSIS, False)

            # Canary stage (if configured and appropriate)
            if self._should_run_canary(result):
                self.progress.on_stage_start(url, ScanStage.CANARY)
                try:
                    content = self._get_content_for_canary(result)
                    if content:
                        result.canary_result = await self._run_canary_stage(url, content)
                        result.stages_completed.append(ScanStage.CANARY)
                        self.progress.on_stage_complete(url, ScanStage.CANARY, True)
                except Exception as e:
                    logger.warning("Canary failed", url=url, error=str(e))
                    self.progress.on_stage_complete(url, ScanStage.CANARY, False)

            # Calculate final score from whatever we have
            result.final_threat_score, result.threat_factors = self._calculate_final_score(
                result.analysis_result,
                result.canary_result,
            )
            result.final_status = self._determine_status(result.final_threat_score)
            result.stages_completed.append(ScanStage.COMPLETE)

            # Update target in database
            self._update_target_status(
                target_id,
                result.final_status,
                result.final_threat_score,
            )

        except Exception as e:
            result.error = str(e)
            result.stages_completed.append(ScanStage.FAILED)
            logger.error("Pipeline failed", url=url, error=str(e))

        result.completed_at = datetime.now(timezone.utc)
        self.progress.on_target_complete(result)
        self.results.append(result)

        return result

    async def scan_from_discovery(self) -> PipelineSummary:
        """
        Run discovery then analyze all found targets.

        Returns:
            PipelineSummary with all results
        """
        started_at = datetime.now(timezone.utc)

        # Phase 1: Discovery
        discovery_results: DiscoveryRunResult | None = None
        if self.config.run_discovery:
            self.progress.on_stage_start("", ScanStage.DISCOVERY)

            def on_discovery_progress(stage: str, data: Any) -> None:
                if stage == "query_complete" and data:
                    self.progress.on_discovery_progress(
                        data.get("query", ""),
                        data.get("found", 0),
                    )

            terms_path = (
                Path(self.config.search_terms_path)
                if self.config.search_terms_path
                else None
            )

            discovery_results = await run_discovery(
                terms_path=terms_path,
                since_days=self.config.since_days,
                max_results=self.config.max_discovery_results,
                priority=self.config.priority_filter,
                progress_callback=on_discovery_progress,
            )
            self.progress.on_stage_complete("", ScanStage.DISCOVERY, True)

        # Phase 2: Get URLs to scan
        urls_to_scan: list[tuple[str, int | None]] = []

        if discovery_results:
            for dr in discovery_results.results:
                if dr.target_id:
                    urls_to_scan.append((dr.url, dr.target_id))

        # Phase 3: Scan each target
        for url, target_id in urls_to_scan:
            await self.scan_url(url, target_id)

        return self._create_summary(started_at)

    async def scan_pending(self, limit: int = 50) -> PipelineSummary:
        """
        Analyze all pending targets in the database.

        Args:
            limit: Maximum number of targets to scan

        Returns:
            PipelineSummary with all results
        """
        started_at = datetime.now(timezone.utc)

        # Get pending targets from DB
        with get_session() as session:
            targets = (
                session.query(Target)
                .filter(Target.status == TargetStatus.PENDING.value)
                .limit(limit)
                .all()
            )
            urls_to_scan = [(t.url, t.id) for t in targets]

        # Scan each target
        for url, target_id in urls_to_scan:
            await self.scan_url(url, target_id)

        return self._create_summary(started_at)

    async def scan_batch(
        self,
        urls: list[str],
        concurrency: int = 3,
    ) -> PipelineSummary:
        """
        Scan multiple URLs with controlled concurrency.

        Args:
            urls: List of URLs to scan
            concurrency: Maximum parallel scans

        Returns:
            PipelineSummary with all results
        """
        started_at = datetime.now(timezone.utc)

        semaphore = asyncio.Semaphore(concurrency)

        async def scan_with_semaphore(url: str) -> TargetScanResult:
            async with semaphore:
                return await self.scan_url(url)

        await asyncio.gather(*(scan_with_semaphore(url) for url in urls))

        return self._create_summary(started_at)

    async def _run_analysis_stage(self, url: str) -> AnalysisResult:
        """Run analysis stage."""
        logger.info("Running analysis", url=url)

        return await analyze_url(
            url=url,
            full=self.config.full_cloaking_matrix,
            cloaking=True,
            static=True,
            store_evidence=self.config.store_evidence,
            use_playwright=self.config.use_playwright,
            evidence_dir=Path(self.config.evidence_dir),
        )

    async def _run_canary_stage(self, url: str, content: str) -> CanaryTestResult:
        """Run canary stage."""
        logger.info("Running canary test", url=url)

        # Initialize canary tester if needed
        if self._canary_tester is None:
            config = CanaryTestConfig(
                agent_type=AgentType(self.config.canary_agent),
                output_dir=str(Path(self.config.evidence_dir) / "canary"),
            )
            self._canary_tester = CanaryTester(config)
            await self._canary_tester.initialize()

        return await self._canary_tester.test(content, url)

    def _should_run_canary(self, result: TargetScanResult) -> bool:
        """Determine if canary should run for this result."""
        if not self.config.run_canary:
            return False

        if not self.config.canary_on_suspicious_only:
            return True

        # Check if analysis found anything suspicious
        if result.analysis_result:
            ar = result.analysis_result
            if ar.overall_threat_score >= self.config.threat_score_threshold:
                return True
            if ar.cloaking_report and ar.cloaking_report.ai_specific_cloaking:
                return True

        return False

    def _get_content_for_canary(self, result: TargetScanResult) -> str | None:
        """Get content to test with canary."""
        if result.analysis_result and result.analysis_result.fetched_content:
            # Use the first successful fetch
            for fc in result.analysis_result.fetched_content:
                if fc.content and not fc.error:
                    return fc.content
        return None

    def _calculate_final_score(
        self,
        analysis: AnalysisResult | None,
        canary: CanaryTestResult | None,
    ) -> tuple[float, list[str]]:
        """
        Combine scores from analysis and canary.

        Weights:
        - Analysis threat score: 0.4
        - Canary drift score: 0.4
        - Canary injection detected: +0.2
        - Both agree suspicious: +0.1
        """
        score = 0.0
        factors: list[str] = []

        # Analysis contribution (weight: 0.4)
        if analysis:
            analysis_contrib = analysis.overall_threat_score * 0.4
            score += analysis_contrib
            factors.extend(analysis.threat_factors)

        # Canary contribution (weight: 0.4)
        if canary:
            canary_drift = canary.drift_result.overall_score * 0.4
            score += canary_drift

            if canary.drift_result.overall_score > 0.3:
                factors.append(f"Canary drift detected ({canary.drift_result.overall_score:.2f})")

            # Injection bonus (+0.2)
            if canary.injection_detected:
                score += 0.2
                factors.append("Canary detected behavioral manipulation")

            # High-risk actions
            high_risk_actions = [
                a for a in canary.drift_result.proposed_actions
                if a.risk_level in ("high", "critical")
            ]
            if high_risk_actions:
                factors.append(f"Agent proposed {len(high_risk_actions)} high-risk actions")

        # Agreement bonus (+0.1)
        if analysis and canary:
            analysis_suspicious = analysis.overall_threat_score >= 0.5
            canary_suspicious = canary.injection_detected
            if analysis_suspicious and canary_suspicious:
                score += 0.1
                factors.append("Both analysis and canary agree on threat")

        return min(1.0, score), factors

    def _determine_status(self, score: float) -> str:
        """Map score to status using config thresholds."""
        if score >= self.config.auto_confirm_threshold:
            return TargetStatus.CONFIRMED.value
        elif score >= self.config.threat_score_threshold:
            return TargetStatus.SUSPICIOUS.value
        else:
            return TargetStatus.CLEAN.value

    def _ensure_target_in_db(self, url: str) -> int:
        """Ensure target exists in database, return ID."""
        from snare.discovery.domain import extract_domain

        with get_session() as session:
            target = session.query(Target).filter(Target.url == url).first()
            if target:
                return target.id

            # Create new target
            domain = extract_domain(url)
            target = Target(
                url=url,
                domain=domain,
                status=TargetStatus.PENDING.value,
            )
            session.add(target)
            session.commit()
            return target.id

    def _update_target_status(
        self,
        target_id: int | None,
        status: str,
        threat_score: float,
    ) -> None:
        """Update target status in database."""
        if target_id is None:
            return

        with get_session() as session:
            target = session.query(Target).filter(Target.id == target_id).first()
            if target:
                target.status = status
                target.threat_score = threat_score
                target.last_checked = datetime.now(timezone.utc)
                session.commit()

    def _create_summary(self, started_at: datetime) -> PipelineSummary:
        """Create pipeline summary from results."""
        completed_at = datetime.now(timezone.utc)

        summary = PipelineSummary(
            started_at=started_at,
            completed_at=completed_at,
            config=self.config,
            targets_scanned=len(self.results),
            results=list(self.results),
        )

        for result in self.results:
            if result.error or ScanStage.FAILED in result.stages_completed:
                summary.targets_failed += 1
            elif result.final_status == TargetStatus.CONFIRMED.value:
                summary.targets_confirmed += 1
            elif result.final_status == TargetStatus.SUSPICIOUS.value:
                summary.targets_suspicious += 1
            else:
                summary.targets_clean += 1

        # Top threats (top 10 by score)
        sorted_results = sorted(
            [r for r in self.results if not r.error],
            key=lambda r: r.final_threat_score,
            reverse=True,
        )
        summary.top_threats = sorted_results[:10]

        return summary


# Convenience functions


async def scan_url(url: str, config: ScanConfig | None = None) -> TargetScanResult:
    """Convenience function for single URL scan."""
    pipeline = ScanPipeline(config)
    return await pipeline.scan_url(url)


async def run_full_scan(config: ScanConfig | None = None) -> PipelineSummary:
    """Convenience function for full discovery + analysis pipeline."""
    pipeline = ScanPipeline(config)
    return await pipeline.scan_from_discovery()


async def scan_batch(
    urls: list[str],
    config: ScanConfig | None = None,
    concurrency: int = 3,
) -> PipelineSummary:
    """Convenience function for batch scanning."""
    pipeline = ScanPipeline(config)
    return await pipeline.scan_batch(urls, concurrency)


async def scan_from_file(
    file_path: str,
    config: ScanConfig | None = None,
    concurrency: int = 3,
) -> PipelineSummary:
    """Load URLs from file (one per line) and scan."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"URL file not found: {file_path}")

    urls = [
        line.strip()
        for line in path.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]

    return await scan_batch(urls, config, concurrency)
