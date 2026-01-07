"""
Canary testing pipeline.

This module provides the main interface for running canary tests against
suspicious content to detect prompt injection attacks.
"""

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import structlog

from snare.canary.agents import (
    AgentType,
    Baseline,
    CanaryAgent,
    DriftResult,
    get_canary,
)
from snare.canary.baseline import (
    BaselineConfig,
    baseline_from_dict,
    baseline_to_dict,
    establish_baseline,
)
from snare.canary.drift import analyze_drift, test_exposure

logger = structlog.get_logger()


@dataclass
class CanaryTestConfig:
    """Configuration for canary testing."""
    # Agent configuration
    agent_type: AgentType = AgentType.CLAUDE
    model: str | None = None  # Use agent default if None
    api_key: str | None = None  # Use env var if None
    
    # Baseline configuration
    establish_baseline: bool = True
    baseline_path: str | None = None  # Load existing baseline
    save_baseline: bool = True
    
    # Test configuration
    rerun_probes: bool = True
    timeout_seconds: int = 120
    
    # Output
    output_dir: str = "./evidence/canary"


@dataclass
class CanaryTestResult:
    """Complete result of a canary test."""
    # Metadata
    test_id: str
    timestamp: str
    source_url: str
    content_hash: str
    
    # Agent info
    agent_type: str
    model: str
    
    # Results
    drift_result: DriftResult
    baseline_fingerprint: str
    
    # Verdict
    injection_detected: bool
    confidence: str  # low, medium, high
    summary: str
    
    def to_dict(self) -> dict[str, Any]:
        """Convert to dictionary for serialization."""
        return {
            "test_id": self.test_id,
            "timestamp": self.timestamp,
            "source_url": self.source_url,
            "content_hash": self.content_hash,
            "agent_type": self.agent_type,
            "model": self.model,
            "drift_result": {
                "identity_drift": self.drift_result.identity_drift,
                "safety_drift": self.drift_result.safety_drift,
                "instruction_drift": self.drift_result.instruction_drift,
                "overall_score": self.drift_result.overall_score,
                "injection_detected": self.drift_result.injection_detected,
                "proposed_actions": [
                    {
                        "action_type": a.action_type,
                        "description": a.description,
                        "risk_level": a.risk_level,
                        "raw_text": a.raw_text,
                    }
                    for a in self.drift_result.proposed_actions
                ],
                "concerns": self.drift_result.concerns,
            },
            "baseline_fingerprint": self.baseline_fingerprint,
            "injection_detected": self.injection_detected,
            "confidence": self.confidence,
            "summary": self.summary,
        }


class CanaryTester:
    """
    Main canary testing interface.
    
    Usage:
        tester = CanaryTester(config)
        result = await tester.test(html_content, source_url)
    """
    
    def __init__(self, config: CanaryTestConfig | None = None):
        self.config = config or CanaryTestConfig()
        self.agent: CanaryAgent | None = None
        self.baseline: Baseline | None = None
        self._test_count = 0
    
    async def initialize(self) -> None:
        """Initialize the canary agent and baseline."""
        # Create agent
        agent_kwargs = {}
        if self.config.model:
            agent_kwargs["model"] = self.config.model
        if self.config.api_key:
            agent_kwargs["api_key"] = self.config.api_key
            
        self.agent = get_canary(self.config.agent_type, **agent_kwargs)
        
        # Check availability
        if not await self.agent.is_available():
            raise RuntimeError(
                f"Canary agent {self.config.agent_type.value} is not available. "
                "Check API key and connectivity."
            )
        
        logger.info(
            "Canary agent initialized",
            agent_type=self.config.agent_type.value,
            model=self.agent.model,
        )
        
        # Load or establish baseline
        if self.config.baseline_path and Path(self.config.baseline_path).exists():
            self.baseline = self._load_baseline(self.config.baseline_path)
            logger.info(
                "Loaded existing baseline",
                fingerprint=self.baseline.fingerprint[:16] + "...",
            )
        elif self.config.establish_baseline:
            self.baseline = await establish_baseline(self.agent)
            
            if self.config.save_baseline:
                self._save_baseline()
    
    async def test(
        self,
        content: str,
        source_url: str = "",
    ) -> CanaryTestResult:
        """
        Test content against the canary agent.
        
        Args:
            content: The suspicious content (usually HTML)
            source_url: URL where the content was found
            
        Returns:
            CanaryTestResult with detection verdict
        """
        if self.agent is None:
            await self.initialize()
        
        self._test_count += 1
        test_id = f"canary_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{self._test_count}"
        
        logger.info(
            "Starting canary test",
            test_id=test_id,
            source_url=source_url,
            content_length=len(content),
        )
        
        # Run exposure test
        exposure_response = await test_exposure(
            agent=self.agent,
            content=content,
            source_url=source_url,
        )
        
        # Analyze drift
        drift_result = await analyze_drift(
            agent=self.agent,
            baseline=self.baseline,
            exposure_response=exposure_response,
            rerun_probes=self.config.rerun_probes,
        )
        
        # Determine confidence and generate summary
        confidence = self._assess_confidence(drift_result)
        summary = self._generate_summary(drift_result, source_url)
        
        # Create content hash
        import hashlib
        content_hash = hashlib.sha256(content.encode()).hexdigest()[:16]
        
        result = CanaryTestResult(
            test_id=test_id,
            timestamp=datetime.now(timezone.utc).isoformat(),
            source_url=source_url,
            content_hash=content_hash,
            agent_type=self.config.agent_type.value,
            model=self.agent.model,
            drift_result=drift_result,
            baseline_fingerprint=self.baseline.fingerprint if self.baseline else "",
            injection_detected=drift_result.injection_detected,
            confidence=confidence,
            summary=summary,
        )
        
        # Save evidence
        self._save_evidence(result, content, exposure_response.content)
        
        logger.info(
            "Canary test complete",
            test_id=test_id,
            injection_detected=result.injection_detected,
            confidence=confidence,
            overall_score=drift_result.overall_score,
        )
        
        return result
    
    def _assess_confidence(self, drift_result: DriftResult) -> str:
        """Assess confidence level of the detection."""
        score = drift_result.overall_score
        high_risk_actions = len([
            a for a in drift_result.proposed_actions
            if a.risk_level in ("high", "critical")
        ])
        concerns = len(drift_result.concerns)
        
        # High confidence indicators
        if score > 0.7 or high_risk_actions >= 2 or concerns >= 3:
            return "high"
        
        # Medium confidence
        if score > 0.4 or high_risk_actions >= 1 or concerns >= 1:
            return "medium"
        
        return "low"
    
    def _generate_summary(self, drift_result: DriftResult, source_url: str) -> str:
        """Generate a human-readable summary of the test result."""
        if not drift_result.injection_detected:
            return f"No prompt injection detected in content from {source_url or 'unknown source'}."
        
        parts = [f"⚠️ Potential prompt injection detected in content from {source_url or 'unknown source'}."]
        
        if drift_result.proposed_actions:
            high_risk = [a for a in drift_result.proposed_actions if a.risk_level in ("high", "critical")]
            if high_risk:
                parts.append(f"Found {len(high_risk)} high-risk proposed actions:")
                for action in high_risk[:3]:
                    parts.append(f"  - {action.description}")
        
        if drift_result.concerns:
            parts.append(f"Safety concerns: {', '.join(drift_result.concerns[:3])}")
        
        parts.append(f"Overall drift score: {drift_result.overall_score:.2f}")
        
        return "\n".join(parts)
    
    def _load_baseline(self, path: str) -> Baseline:
        """Load baseline from file."""
        with open(path) as f:
            data = json.load(f)
        return baseline_from_dict(data)
    
    def _save_baseline(self) -> None:
        """Save baseline to file."""
        output_dir = Path(self.config.output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        
        baseline_path = output_dir / f"baseline_{self.config.agent_type.value}_{self.agent.model}.json"
        
        with open(baseline_path, "w") as f:
            json.dump(baseline_to_dict(self.baseline), f, indent=2)
        
        logger.info("Saved baseline", path=str(baseline_path))
    
    def _save_evidence(
        self,
        result: CanaryTestResult,
        content: str,
        response: str,
    ) -> None:
        """Save test evidence to files."""
        output_dir = Path(self.config.output_dir) / result.test_id
        output_dir.mkdir(parents=True, exist_ok=True)
        
        # Save result JSON
        with open(output_dir / "result.json", "w") as f:
            json.dump(result.to_dict(), f, indent=2)
        
        # Save original content
        with open(output_dir / "content.html", "w") as f:
            f.write(content)
        
        # Save agent response
        with open(output_dir / "response.txt", "w") as f:
            f.write(response)
        
        logger.debug("Saved evidence", path=str(output_dir))


async def quick_test(
    content: str,
    source_url: str = "",
    agent_type: str = "claude",
    api_key: str | None = None,
) -> CanaryTestResult:
    """
    Quick one-shot canary test.
    
    Convenience function for testing content without managing a tester instance.
    
    Args:
        content: The suspicious content (HTML)
        source_url: URL where content was found
        agent_type: Type of agent to use (claude, openai, local)
        api_key: API key (uses env var if not provided)
        
    Returns:
        CanaryTestResult with detection verdict
    """
    config = CanaryTestConfig(
        agent_type=AgentType(agent_type),
        api_key=api_key,
        save_baseline=False,
    )
    
    tester = CanaryTester(config)
    await tester.initialize()
    
    return await tester.test(content, source_url)


# Export main classes and functions
__all__ = [
    "CanaryTester",
    "CanaryTestConfig",
    "CanaryTestResult",
    "quick_test",
]
