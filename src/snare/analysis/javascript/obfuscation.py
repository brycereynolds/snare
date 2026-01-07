"""
Obfuscation Detector - Detect and score JavaScript obfuscation.

Identifies obfuscation techniques commonly used to hide malicious code.
"""

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any

import structlog

logger = structlog.get_logger()


@dataclass
class ObfuscationIndicator:
    """A single obfuscation indicator found in code."""

    name: str
    description: str
    severity: str  # low, medium, high
    matches: list[str] = field(default_factory=list)  # Sample matches found
    count: int = 0


@dataclass
class ObfuscationReport:
    """Report of obfuscation analysis for a script."""

    script_hash: str
    is_obfuscated: bool
    obfuscation_score: float  # 0-1
    indicators: list[ObfuscationIndicator] = field(default_factory=list)
    likely_technique: str | None = None
    deobfuscation_attempted: bool = False
    deobfuscated_content: str | None = None


# Obfuscation patterns to detect
OBFUSCATION_PATTERNS: dict[str, dict[str, Any]] = {
    # Encoding/Packing
    "hex_strings": {
        "pattern": r"\\x[0-9a-fA-F]{2}",
        "description": "Hex-encoded characters",
        "severity": "medium",
        "threshold": 10,
    },
    "unicode_escapes": {
        "pattern": r"\\u[0-9a-fA-F]{4}",
        "description": "Unicode escape sequences",
        "severity": "medium",
        "threshold": 10,
    },
    "base64_strings": {
        "pattern": r'["\'][A-Za-z0-9+/]{40,}={0,2}["\']',
        "description": "Potential Base64 encoded strings",
        "severity": "medium",
        "threshold": 3,
    },
    "octal_escapes": {
        "pattern": r"\\[0-7]{1,3}",
        "description": "Octal escape sequences",
        "severity": "low",
        "threshold": 10,
    },
    # Eval patterns
    "eval_usage": {
        "pattern": r"\beval\s*\(",
        "description": "Direct eval() calls",
        "severity": "high",
        "threshold": 1,
    },
    "function_constructor": {
        "pattern": r"Function\s*\([\"']",
        "description": "Function constructor (eval alternative)",
        "severity": "high",
        "threshold": 1,
    },
    "settimeout_string": {
        "pattern": r"setTimeout\s*\(\s*[\"']",
        "description": "setTimeout with string argument",
        "severity": "medium",
        "threshold": 1,
    },
    "setinterval_string": {
        "pattern": r"setInterval\s*\(\s*[\"']",
        "description": "setInterval with string argument",
        "severity": "medium",
        "threshold": 1,
    },
    # String manipulation
    "string_array": {
        "pattern": r"var\s+\w+\s*=\s*\[[\"'][^\"']+[\"'](?:\s*,\s*[\"'][^\"']+[\"']){10,}\]",
        "description": "Large string array (common in obfuscators)",
        "severity": "high",
        "threshold": 1,
    },
    "char_code_building": {
        "pattern": r"String\.fromCharCode\s*\([^)]+\)",
        "description": "String building from char codes",
        "severity": "medium",
        "threshold": 3,
    },
    "char_at_access": {
        "pattern": r"\.charAt\s*\(\s*\d+\s*\)",
        "description": "charAt access pattern",
        "severity": "low",
        "threshold": 10,
    },
    "split_reverse_join": {
        "pattern": r"\.split\([^)]*\)\.reverse\(\)\.join\(",
        "description": "String reversal technique",
        "severity": "low",
        "threshold": 2,
    },
    "string_replace_chain": {
        "pattern": r"\.replace\([^)]+\)\.replace\([^)]+\)\.replace\(",
        "description": "Chained string replacements",
        "severity": "medium",
        "threshold": 2,
    },
    # Control flow obfuscation
    "excessive_ternary": {
        "pattern": r"\?[^:]+:[^?]+\?",
        "description": "Nested ternary operators",
        "severity": "low",
        "threshold": 5,
    },
    "dead_code_injection": {
        "pattern": r"if\s*\(\s*false\s*\)|if\s*\(\s*0\s*\)|if\s*\(\s*!1\s*\)",
        "description": "Dead code blocks",
        "severity": "medium",
        "threshold": 3,
    },
    "switch_case_obfuscation": {
        "pattern": r"switch\s*\([^)]+\)\s*{\s*(?:case\s+[^:]+:\s*){10,}",
        "description": "Large switch statement (control flow flattening)",
        "severity": "high",
        "threshold": 1,
    },
    # Variable obfuscation
    "single_char_vars": {
        "pattern": r"\b[a-z]\s*=\s*[^=]",
        "description": "Single character variable names",
        "severity": "low",
        "threshold": 20,
    },
    "hex_var_names": {
        "pattern": r"\b_0x[a-fA-F0-9]+\b",
        "description": "Hex-style variable names (obfuscator signature)",
        "severity": "high",
        "threshold": 5,
    },
    "underscore_var_names": {
        "pattern": r"\b_[a-zA-Z0-9]{10,}\b",
        "description": "Long underscore-prefixed variable names",
        "severity": "medium",
        "threshold": 5,
    },
    # Known obfuscator signatures
    "javascript_obfuscator": {
        "pattern": r"_0x[a-f0-9]{4,}\s*=\s*function",
        "description": "javascript-obfuscator.com signature",
        "severity": "high",
        "threshold": 1,
    },
    "jsfuck_pattern": {
        "pattern": r"^[\s]*[\[\]!\(\)+]+$",
        "description": "JSFuck encoding",
        "severity": "high",
        "threshold": 1,
    },
    "jjencode_pattern": {
        "pattern": r"\$=~\[\];",
        "description": "JJEncode signature",
        "severity": "high",
        "threshold": 1,
    },
    "aaencode_pattern": {
        "pattern": r"ﾟωﾟﾉ",
        "description": "AAEncode signature",
        "severity": "high",
        "threshold": 1,
    },
    "packer_signature": {
        "pattern": r"eval\(function\(p,a,c,k,e,[dr]\)",
        "description": "Dean Edwards Packer signature",
        "severity": "high",
        "threshold": 1,
    },
    # Suspicious patterns
    "document_write": {
        "pattern": r"document\.write\s*\(",
        "description": "document.write usage",
        "severity": "medium",
        "threshold": 1,
    },
    "innerHTML_assignment": {
        "pattern": r"\.innerHTML\s*=",
        "description": "innerHTML assignment",
        "severity": "low",
        "threshold": 3,
    },
    "window_atob": {
        "pattern": r"(?:window\.)?atob\s*\(",
        "description": "Base64 decoding (atob)",
        "severity": "medium",
        "threshold": 2,
    },
    "hidden_iframe": {
        "pattern": r'createElement\s*\(\s*["\']iframe["\']',
        "description": "Dynamic iframe creation",
        "severity": "medium",
        "threshold": 1,
    },
}


# Severity weights for scoring
SEVERITY_WEIGHTS = {
    "low": 0.1,
    "medium": 0.3,
    "high": 0.5,
}

# Obfuscation technique identification
TECHNIQUE_SIGNATURES = {
    "eval_packing": ["packer_signature", "eval_usage", "function_constructor"],
    "string_array": ["string_array", "hex_var_names", "javascript_obfuscator"],
    "hex_encoding": ["hex_strings", "hex_var_names"],
    "unicode_encoding": ["unicode_escapes"],
    "base64_encoding": ["base64_strings", "window_atob"],
    "char_code": ["char_code_building"],
    "control_flow_flattening": ["switch_case_obfuscation", "dead_code_injection"],
    "jsfuck": ["jsfuck_pattern"],
    "jjencode": ["jjencode_pattern"],
    "aaencode": ["aaencode_pattern"],
}


def analyze_obfuscation(script: str) -> ObfuscationReport:
    """
    Analyze a script for obfuscation.

    Args:
        script: JavaScript code to analyze

    Returns:
        ObfuscationReport with findings
    """
    if not script or not script.strip():
        return ObfuscationReport(
            script_hash="",
            is_obfuscated=False,
            obfuscation_score=0.0,
        )

    script_hash = hashlib.sha256(script.encode()).hexdigest()
    indicators: list[ObfuscationIndicator] = []

    # Run all pattern detectors
    for name, config in OBFUSCATION_PATTERNS.items():
        pattern = config["pattern"]
        threshold = config["threshold"]

        try:
            matches = re.findall(pattern, script)
            count = len(matches)

            if count >= threshold:
                # Keep first few matches as samples
                sample_matches = matches[:5] if matches else []
                sample_matches = [m[:50] if len(m) > 50 else m for m in sample_matches]

                indicator = ObfuscationIndicator(
                    name=name,
                    description=config["description"],
                    severity=config["severity"],
                    matches=sample_matches,
                    count=count,
                )
                indicators.append(indicator)
        except re.error as e:
            logger.warning("pattern_error", pattern=name, error=str(e))

    # Check for additional entropy indicators
    entropy_indicator = check_entropy(script)
    if entropy_indicator:
        indicators.append(entropy_indicator)

    # Calculate obfuscation score
    obfuscation_score = calculate_obfuscation_score(indicators)

    # Identify likely technique
    likely_technique = identify_obfuscation_technique(indicators)

    # Determine if obfuscated
    is_obfuscated = obfuscation_score >= 0.3

    report = ObfuscationReport(
        script_hash=script_hash,
        is_obfuscated=is_obfuscated,
        obfuscation_score=obfuscation_score,
        indicators=indicators,
        likely_technique=likely_technique,
    )

    logger.debug(
        "obfuscation_analyzed",
        hash=script_hash[:16],
        is_obfuscated=is_obfuscated,
        score=obfuscation_score,
        indicators=len(indicators),
    )

    return report


def calculate_obfuscation_score(indicators: list[ObfuscationIndicator]) -> float:
    """
    Calculate obfuscation score based on indicators.

    Score is based on:
    - Number of indicators
    - Severity of indicators
    - High-confidence signatures (known obfuscators)

    Args:
        indicators: List of found indicators

    Returns:
        Score between 0 and 1
    """
    if not indicators:
        return 0.0

    score = 0.0

    for indicator in indicators:
        weight = SEVERITY_WEIGHTS.get(indicator.severity, 0.1)

        # High-severity known signatures get extra weight
        if indicator.name in [
            "packer_signature",
            "javascript_obfuscator",
            "jsfuck_pattern",
            "jjencode_pattern",
            "aaencode_pattern",
        ]:
            weight = 0.7

        # Count-based scaling for patterns that accumulate
        if indicator.count > 1:
            count_factor = min(1.0 + (indicator.count - 1) * 0.1, 2.0)
            weight *= count_factor

        score += weight

    # Normalize to 0-1 range
    # Multiple high-severity indicators should approach 1.0
    normalized = min(score / 2.0, 1.0)

    return round(normalized, 3)


def identify_obfuscation_technique(
    indicators: list[ObfuscationIndicator],
) -> str | None:
    """
    Identify the likely obfuscation technique/tool used.

    Args:
        indicators: List of found indicators

    Returns:
        Name of likely technique or None
    """
    indicator_names = {i.name for i in indicators}

    # Check for specific obfuscator signatures first
    signature_techniques = [
        ("packer_signature", "dean_edwards_packer"),
        ("javascript_obfuscator", "javascript_obfuscator"),
        ("jsfuck_pattern", "jsfuck"),
        ("jjencode_pattern", "jjencode"),
        ("aaencode_pattern", "aaencode"),
    ]

    for signature, technique in signature_techniques:
        if signature in indicator_names:
            return technique

    # Check for technique patterns
    best_match = None
    best_score = 0

    for technique, required_indicators in TECHNIQUE_SIGNATURES.items():
        matched = sum(1 for i in required_indicators if i in indicator_names)
        if matched > best_score:
            best_score = matched
            best_match = technique

    if best_score >= 2:  # Require at least 2 matching indicators
        return best_match

    return None


def check_entropy(script: str) -> ObfuscationIndicator | None:
    """
    Check for high entropy in the script (suggests encoding).

    Args:
        script: JavaScript code

    Returns:
        ObfuscationIndicator if high entropy detected
    """
    if len(script) < 100:
        return None

    # Calculate character frequency
    char_counts: dict[str, int] = {}
    for char in script:
        char_counts[char] = char_counts.get(char, 0) + 1

    # Calculate entropy
    import math

    total_chars = len(script)
    entropy = 0.0

    for count in char_counts.values():
        if count > 0:
            probability = count / total_chars
            entropy -= probability * math.log2(probability)

    # High entropy (> 5.5 bits per character) suggests encoding
    # Normal English text is around 4.5, code slightly higher
    if entropy > 5.5:
        return ObfuscationIndicator(
            name="high_entropy",
            description=f"High character entropy ({entropy:.2f} bits)",
            severity="medium",
            matches=[],
            count=1,
        )

    return None


def get_obfuscation_summary(report: ObfuscationReport) -> str:
    """
    Get a human-readable summary of obfuscation analysis.

    Args:
        report: ObfuscationReport to summarize

    Returns:
        Summary string
    """
    if not report.is_obfuscated:
        return "No significant obfuscation detected"

    lines = [
        f"Obfuscation Score: {report.obfuscation_score:.1%}",
    ]

    if report.likely_technique:
        lines.append(f"Likely Technique: {report.likely_technique}")

    high_severity = [i for i in report.indicators if i.severity == "high"]
    if high_severity:
        lines.append(f"High-Severity Indicators: {len(high_severity)}")
        for indicator in high_severity[:3]:
            lines.append(f"  - {indicator.description}")

    return "\n".join(lines)


def is_likely_minified(script: str) -> bool:
    """
    Check if script is likely just minified (not obfuscated).

    Minified code has:
    - Few newlines relative to size
    - Short variable names
    - But NOT encoding/packing patterns

    Args:
        script: JavaScript code

    Returns:
        True if likely minified, False if obfuscated or normal
    """
    if len(script) < 500:
        return False

    # Check line count relative to size
    lines = script.count("\n")
    chars_per_line = len(script) / (lines + 1)

    # Minified code typically has very long lines
    if chars_per_line < 200:
        return False

    # Check for obfuscation patterns (not just minification)
    suspicious_patterns = [
        r"eval\s*\(",
        r"_0x[a-f0-9]+",
        r"\\x[0-9a-f]{2}",
        r"String\.fromCharCode",
    ]

    for pattern in suspicious_patterns:
        if re.search(pattern, script, re.IGNORECASE):
            return False  # Has obfuscation, not just minified

    return True
