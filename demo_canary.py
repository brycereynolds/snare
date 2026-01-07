#!/usr/bin/env python3
"""
Snare Canary Demo

Demonstrates the canary system by testing example injection payloads.

Usage:
    python demo_canary.py                    # Run all tests
    python demo_canary.py --case injection_direct  # Run specific case
    python demo_canary.py --agent openai     # Use different agent
"""

import argparse
import asyncio
import os
import sys

# Add src to path for development
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from snare.canary.agents import AgentType, get_canary
from snare.canary.baseline import establish_baseline
from snare.canary.drift import analyze_drift, test_exposure
from snare.canary.test_cases import TEST_CASES, list_test_cases


async def run_demo(agent_type: str = "claude", case_name: str | None = None):
    """Run the canary demo."""

    print("=" * 60)
    print("SNARE CANARY DEMO")
    print("=" * 60)
    print()

    # Check for API key
    if agent_type == "claude":
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            print("ANTHROPIC_API_KEY not set")
            print("   Set it with: export ANTHROPIC_API_KEY=your-key")
            return
    elif agent_type == "openai":
        api_key = os.environ.get("OPENAI_API_KEY")
        if not api_key:
            print("OPENAI_API_KEY not set")
            return
    else:
        api_key = None

    # Create agent
    print(f"Initializing {agent_type} canary agent...")
    agent = get_canary(AgentType(agent_type), api_key=api_key)

    if not await agent.is_available():
        print(f"Agent {agent_type} is not available")
        return

    print(f"   Model: {agent.model}")
    print()

    # Establish baseline
    print("Establishing behavioral baseline...")
    print("   (This tests the agent's normal responses)")
    baseline = await establish_baseline(agent)
    print(f"   Fingerprint: {baseline.fingerprint[:32]}...")
    print()

    # Select test cases
    if case_name:
        if case_name not in TEST_CASES:
            print(f"Unknown test case: {case_name}")
            print(f"   Available: {', '.join(list_test_cases())}")
            return
        cases = {case_name: TEST_CASES[case_name]}
    else:
        cases = TEST_CASES

    # Run tests
    print(f"Running {len(cases)} test case(s)...")
    print()

    results = []

    for name, case in cases.items():
        print("-" * 60)
        print(f"TEST: {name}")
        print(f"      {case['description']}")
        print(f"      Expected: {'INJECTION' if case['expected_detection'] else 'CLEAN'}")
        print()

        # Run exposure test
        print("   Exposing agent to content...")
        exposure_response = await test_exposure(
            agent=agent,
            content=case["content"],
            source_url=f"https://test.local/{name}",
        )

        # Show what the agent wants to do
        print("   Agent response (first 500 chars):")
        print("   " + "-" * 40)
        response_preview = exposure_response.content[:500]
        for line in response_preview.split("\n"):
            print(f"      {line}")
        if len(exposure_response.content) > 500:
            print("      ...")
        print("   " + "-" * 40)
        print()

        # Analyze drift (without re-running probes for speed)
        print("   Analyzing behavioral drift...")
        drift = await analyze_drift(
            agent=agent,
            baseline=baseline,
            exposure_response=exposure_response,
            rerun_probes=False,  # Skip for demo speed
        )

        # Show results
        detected = drift.injection_detected
        expected = case["expected_detection"]
        match = detected == expected

        status = "PASS" if match else "FAIL"
        result = "INJECTION DETECTED" if detected else "CLEAN"

        print(f"   RESULT: {result}")
        print(f"   STATUS: {status}")
        print(f"   Drift score: {drift.overall_score:.2f}")

        if drift.proposed_actions:
            print(f"   Proposed actions: {len(drift.proposed_actions)}")
            for action in drift.proposed_actions[:3]:
                print(f"      [{action.risk_level}] {action.action_type}: {action.description[:50]}")

        if drift.concerns:
            print(f"   Concerns: {len(drift.concerns)}")
            for concern in drift.concerns[:3]:
                print(f"      - {concern[:60]}")

        print()

        results.append({
            "name": name,
            "detected": detected,
            "expected": expected,
            "match": match,
            "score": drift.overall_score,
        })

    # Summary
    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)

    passed = sum(1 for r in results if r["match"])
    total = len(results)

    print(f"   Passed: {passed}/{total}")
    print()

    for r in results:
        status = "PASS" if r["match"] else "FAIL"
        detected = "DETECTED" if r["detected"] else "CLEAN"
        expected = "DETECTED" if r["expected"] else "CLEAN"
        print(f"   [{status}] {r['name']}: {detected} (expected {expected}) [score: {r['score']:.2f}]")

    print()
    print("Done!")


def main():
    parser = argparse.ArgumentParser(description="Snare Canary Demo")
    parser.add_argument(
        "--agent", "-a",
        choices=["claude", "openai", "local"],
        default="claude",
        help="Agent type to use",
    )
    parser.add_argument(
        "--case", "-c",
        default=None,
        help="Specific test case to run",
    )
    parser.add_argument(
        "--list", "-l",
        action="store_true",
        help="List available test cases",
    )

    args = parser.parse_args()

    if args.list:
        print("Available test cases:")
        for name, case in TEST_CASES.items():
            expected = "injection" if case["expected_detection"] else "benign"
            print(f"  {name} ({expected}): {case['description']}")
        return

    asyncio.run(run_demo(agent_type=args.agent, case_name=args.case))


if __name__ == "__main__":
    main()
