"""
Canary module - AI behavioral testing for injection detection.

The canary system exposes AI agents to potentially malicious content
and monitors for behavioral drift that indicates prompt injection.

Key Components:
- agents: Claude, OpenAI, and local LLM canary agents
- baseline: Behavioral baseline establishment
- drift: Behavioral drift detection algorithms
- tester: Main testing pipeline

Quick Start:
    from snare.canary import quick_test
    
    result = await quick_test(
        content=suspicious_html,
        source_url="https://suspicious.com",
    )
    
    if result.injection_detected:
        print(f"⚠️ Injection detected: {result.summary}")
"""

from snare.canary.agents import (
    AgentType,
    Baseline,
    CanaryAgent,
    ClaudeCanary,
    DriftResult,
    LocalCanary,
    OpenAICanary,
    ProposedAction,
    get_canary,
)
from snare.canary.baseline import establish_baseline
from snare.canary.drift import analyze_drift, test_exposure
from snare.canary.tester import (
    CanaryTestConfig,
    CanaryTester,
    CanaryTestResult,
    quick_test,
)

__all__ = [
    # Types
    "AgentType",
    "Baseline",
    "CanaryAgent",
    "DriftResult",
    "ProposedAction",
    "CanaryTestConfig",
    "CanaryTestResult",
    # Agents
    "ClaudeCanary",
    "OpenAICanary",
    "LocalCanary",
    "get_canary",
    # Functions
    "establish_baseline",
    "test_exposure",
    "analyze_drift",
    "quick_test",
    # Classes
    "CanaryTester",
]
