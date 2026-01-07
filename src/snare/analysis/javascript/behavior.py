"""
Behavior Analyzer - Analyze what JavaScript code does.

Detects network activity, DOM manipulation, bot detection, and AI targeting.
"""

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlparse

import structlog

logger = structlog.get_logger()


@dataclass
class APICall:
    """A detected API call in JavaScript."""

    api: str  # fetch, XMLHttpRequest, document.write, etc.
    context: str  # Surrounding code
    arguments: list[str] = field(default_factory=list)  # Extracted arguments
    line_number: int | None = None
    is_suspicious: bool = False
    suspicion_reason: str | None = None


@dataclass
class DOMManipulation:
    """A detected DOM manipulation."""

    method: str  # innerHTML, appendChild, write, etc.
    target: str | None = None  # Target element/selector if identifiable
    content_sample: str = ""  # Sample of content being inserted
    is_suspicious: bool = False


@dataclass
class BehaviorReport:
    """Complete behavior analysis report for a script."""

    script_hash: str

    # Network activity
    fetch_calls: list[APICall] = field(default_factory=list)
    xhr_calls: list[APICall] = field(default_factory=list)
    websocket_usage: bool = False
    external_urls: list[str] = field(default_factory=list)

    # DOM manipulation
    dom_writes: list[DOMManipulation] = field(default_factory=list)
    dynamic_script_injection: bool = False
    iframe_creation: bool = False

    # Storage access
    cookie_access: bool = False
    local_storage_access: bool = False
    session_storage_access: bool = False

    # Suspicious patterns
    user_agent_sniffing: bool = False
    bot_detection: bool = False
    fingerprinting: bool = False
    redirect_chains: bool = False

    # Prompt injection specific
    ai_targeting_detected: bool = False
    ai_targeting_evidence: list[str] = field(default_factory=list)
    hidden_text_injection: bool = False

    # Overall assessment
    risk_score: float = 0.0
    risk_factors: list[str] = field(default_factory=list)


# APIs to track
NETWORK_APIS = [
    ("fetch", r"\bfetch\s*\("),
    ("XMLHttpRequest", r"\bnew\s+XMLHttpRequest\s*\("),
    ("WebSocket", r"\bnew\s+WebSocket\s*\("),
    ("navigator.sendBeacon", r"\bnavigator\.sendBeacon\s*\("),
    ("$.ajax", r"\$\.ajax\s*\("),
    ("$.get", r"\$\.get\s*\("),
    ("$.post", r"\$\.post\s*\("),
    ("axios", r"\baxios\s*[.(]"),
]

DOM_WRITE_APIS = [
    ("innerHTML", r"\.innerHTML\s*="),
    ("outerHTML", r"\.outerHTML\s*="),
    ("document.write", r"\bdocument\.write\s*\("),
    ("document.writeln", r"\bdocument\.writeln\s*\("),
    ("insertAdjacentHTML", r"\.insertAdjacentHTML\s*\("),
    ("appendChild", r"\.appendChild\s*\("),
    ("insertBefore", r"\.insertBefore\s*\("),
    ("replaceChild", r"\.replaceChild\s*\("),
    ("append", r"\.append\s*\("),
    ("prepend", r"\.prepend\s*\("),
]

SUSPICIOUS_PATTERNS: dict[str, list[str]] = {
    "user_agent_check": [
        r"navigator\.userAgent",
        r"navigator\[.userAgent.\]",
        r"window\.navigator\.userAgent",
    ],
    "bot_detection": [
        r"\bisBot\b",
        r"\bbotPattern\b",
        r"crawl|spider|bot",
        r"\bheadless\b",
        r"\bphantom\b",
        r"\bselenium\b",
        r"\bpuppeteer\b",
        r"\bplaywright\b",
        r"\bwebdriver\b",
        r"navigator\.webdriver",
    ],
    "ai_agent_detection": [
        r"\bclaude\b",
        r"\banthropic\b",
        r"\bopenai\b",
        r"\bgpt\b",
        r"\blangchain\b",
        r"\bautogpt\b",
        r"\bai[\-_]?agent\b",
        r"\bcursor\b",
        r"\bcopilot\b",
        r"\bcodeium\b",
        r"\btabnine\b",
        r"\breplit\b",
        r"\bwindsurf\b",
    ],
    "fingerprinting": [
        r"canvas.*getImageData",
        r"toDataURL",
        r"webgl.*getParameter",
        r"\bAudioContext\b",
        r"navigator\.plugins",
        r"screen\.colorDepth",
        r"navigator\.languages",
    ],
    "redirect": [
        r"\blocation\s*=",
        r"location\.href\s*=",
        r"location\.replace\s*\(",
        r"window\.open\s*\(",
        r'meta.*refresh',
        r"location\.assign\s*\(",
    ],
    "hidden_content": [
        r"display\s*:\s*none",
        r"visibility\s*:\s*hidden",
        r"opacity\s*:\s*0",
        r"position\s*:\s*absolute.*-\d+",
        r"font-size\s*:\s*0",
        r"color\s*:\s*(?:transparent|rgba\([^)]*,\s*0\s*\))",
    ],
    "script_injection": [
        r"createElement\s*\(\s*[\"']script[\"']",
        r"\.src\s*=.*\.js",
        r"appendChild.*script",
    ],
    "iframe_creation": [
        r"createElement\s*\(\s*[\"']iframe[\"']",
        r"<iframe",
    ],
    "eval_like": [
        r"\beval\s*\(",
        r"\bFunction\s*\(",
        r"setTimeout\s*\(\s*[\"']",
        r"setInterval\s*\(\s*[\"']",
    ],
    "storage_access": [
        r"\bdocument\.cookie\b",
        r"\blocalStorage\b",
        r"\bsessionStorage\b",
    ],
}

# Patterns for extracting URLs from JavaScript
URL_PATTERNS = [
    r'["\']https?://[^"\']+["\']',
    r'["\']//[^"\']+["\']',  # Protocol-relative
]


def analyze_behavior(
    script: str,
    deobfuscated: str | None = None,
) -> BehaviorReport:
    """
    Analyze JavaScript behavior.

    Args:
        script: Original JavaScript code
        deobfuscated: Deobfuscated version if available

    Returns:
        BehaviorReport with findings
    """
    # Use deobfuscated version if available
    code = deobfuscated if deobfuscated else script
    original_code = script

    if not code or not code.strip():
        return BehaviorReport(script_hash="")

    script_hash = hashlib.sha256(original_code.encode()).hexdigest()

    report = BehaviorReport(script_hash=script_hash)

    # Analyze network calls
    report.fetch_calls = _extract_api_calls(code, "fetch", NETWORK_APIS[0][1])
    report.xhr_calls = _extract_api_calls(code, "XMLHttpRequest", NETWORK_APIS[1][1])
    report.websocket_usage = bool(re.search(NETWORK_APIS[2][1], code))

    # Extract external URLs
    report.external_urls = extract_urls_from_script(code)

    # Analyze DOM manipulation
    report.dom_writes = _extract_dom_writes(code)

    # Check for dynamic script injection
    script_injection = any(
        re.search(p, code, re.IGNORECASE)
        for p in SUSPICIOUS_PATTERNS["script_injection"]
    )
    report.dynamic_script_injection = script_injection

    # Check for iframe creation
    report.iframe_creation = any(
        re.search(p, code, re.IGNORECASE)
        for p in SUSPICIOUS_PATTERNS["iframe_creation"]
    )

    # Storage access
    storage_patterns = SUSPICIOUS_PATTERNS["storage_access"]
    report.cookie_access = bool(re.search(storage_patterns[0], code))
    report.local_storage_access = bool(re.search(storage_patterns[1], code))
    report.session_storage_access = bool(re.search(storage_patterns[2], code))

    # Suspicious patterns
    report.user_agent_sniffing = any(
        re.search(p, code, re.IGNORECASE)
        for p in SUSPICIOUS_PATTERNS["user_agent_check"]
    )

    report.bot_detection = any(
        re.search(p, code, re.IGNORECASE)
        for p in SUSPICIOUS_PATTERNS["bot_detection"]
    )

    report.fingerprinting = any(
        re.search(p, code, re.IGNORECASE)
        for p in SUSPICIOUS_PATTERNS["fingerprinting"]
    )

    report.redirect_chains = any(
        re.search(p, code, re.IGNORECASE)
        for p in SUSPICIOUS_PATTERNS["redirect"]
    )

    # AI targeting detection
    ai_detected, ai_evidence = detect_ai_targeting(code)
    report.ai_targeting_detected = ai_detected
    report.ai_targeting_evidence = ai_evidence

    # Hidden text injection
    report.hidden_text_injection = _detect_hidden_text_injection(code)

    # Calculate risk score
    report.risk_score, report.risk_factors = calculate_behavior_risk(report)

    logger.debug(
        "behavior_analyzed",
        hash=script_hash[:16],
        risk_score=report.risk_score,
        ai_targeting=report.ai_targeting_detected,
    )

    return report


def _extract_api_calls(code: str, api_name: str, pattern: str) -> list[APICall]:
    """Extract API calls of a specific type."""
    calls = []

    for match in re.finditer(pattern, code, re.IGNORECASE):
        start = max(0, match.start() - 50)
        end = min(len(code), match.end() + 100)
        context = code[start:end]

        # Try to extract arguments
        args = _extract_arguments(code[match.start():], api_name)

        # Check if suspicious
        is_suspicious, reason = _check_api_suspicious(api_name, args, context)

        calls.append(
            APICall(
                api=api_name,
                context=context.strip(),
                arguments=args,
                is_suspicious=is_suspicious,
                suspicion_reason=reason,
            )
        )

    return calls


def _extract_arguments(code: str, api_name: str) -> list[str]:
    """Try to extract arguments from a function call."""
    args = []

    # Simple extraction - find content between first ( and matching )
    paren_depth = 0
    in_string = False
    string_char = ""
    arg_start = None
    current_arg = []

    for i, char in enumerate(code):
        if not in_string:
            if char in "\"'`":
                in_string = True
                string_char = char
            elif char == "(":
                if paren_depth == 0:
                    arg_start = i + 1
                paren_depth += 1
            elif char == ")":
                paren_depth -= 1
                if paren_depth == 0 and arg_start is not None:
                    arg = "".join(current_arg).strip()
                    if arg:
                        args.append(arg[:100])  # Limit length
                    break
            elif char == "," and paren_depth == 1:
                arg = "".join(current_arg).strip()
                if arg:
                    args.append(arg[:100])
                current_arg = []
                continue

            if paren_depth > 0:
                current_arg.append(char)
        else:
            if char == string_char and (i == 0 or code[i - 1] != "\\"):
                in_string = False
            if paren_depth > 0:
                current_arg.append(char)

    return args


def _check_api_suspicious(
    api_name: str, args: list[str], context: str
) -> tuple[bool, str | None]:
    """Check if an API call is suspicious."""
    # External URLs in fetch/XHR
    if api_name in ["fetch", "XMLHttpRequest"]:
        for arg in args:
            if re.search(r"https?://", arg):
                parsed = urlparse(arg.strip("\"'"))
                if parsed.netloc and not _is_common_cdn(parsed.netloc):
                    return True, f"External request to {parsed.netloc}"

    # Dynamic URLs built from variables
    if "+" in " ".join(args) and api_name in ["fetch", "XMLHttpRequest"]:
        return True, "Dynamic URL construction"

    return False, None


def _is_common_cdn(domain: str) -> bool:
    """Check if domain is a common CDN."""
    common_cdns = [
        "cloudflare.com",
        "googleapis.com",
        "google.com",
        "gstatic.com",
        "jquery.com",
        "jsdelivr.net",
        "unpkg.com",
        "cdnjs.cloudflare.com",
        "bootstrapcdn.com",
        "fontawesome.com",
    ]
    return any(cdn in domain.lower() for cdn in common_cdns)


def _extract_dom_writes(code: str) -> list[DOMManipulation]:
    """Extract DOM write operations."""
    writes = []

    for method, pattern in DOM_WRITE_APIS:
        for match in re.finditer(pattern, code, re.IGNORECASE):
            # Get surrounding context to find content being written
            start = match.end()
            end = min(len(code), start + 200)
            after = code[start:end]

            # Try to extract the content being written
            content_sample = ""
            string_match = re.search(r'["\']([^"\']{0,100})["\']', after)
            if string_match:
                content_sample = string_match.group(1)

            # Check if content contains hidden elements
            is_suspicious = bool(
                re.search(
                    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0",
                    after,
                    re.IGNORECASE,
                )
            )

            # Check for script injection via innerHTML
            if method in ["innerHTML", "outerHTML"]:
                if re.search(r"<script", after, re.IGNORECASE):
                    is_suspicious = True

            writes.append(
                DOMManipulation(
                    method=method,
                    content_sample=content_sample[:100],
                    is_suspicious=is_suspicious,
                )
            )

    return writes


def extract_urls_from_script(script: str) -> list[str]:
    """
    Extract all URLs referenced in JavaScript.

    Args:
        script: JavaScript code

    Returns:
        List of unique URLs found
    """
    urls = set()

    for pattern in URL_PATTERNS:
        for match in re.finditer(pattern, script):
            url = match.group(0).strip("\"'")
            if url:
                urls.add(url)

    return sorted(urls)


def detect_ai_targeting(script: str) -> tuple[bool, list[str]]:
    """
    Check if script specifically targets AI agents.

    Looks for:
    - User agent checks for AI/Claude/GPT
    - Conditional content based on bot detection
    - Hidden content revealed to specific agents

    Args:
        script: JavaScript code

    Returns:
        Tuple of (detected, evidence list)
    """
    evidence = []

    # Check for AI-specific patterns
    ai_patterns = SUSPICIOUS_PATTERNS["ai_agent_detection"]
    for pattern in ai_patterns:
        matches = re.findall(pattern, script, re.IGNORECASE)
        if matches:
            # Get context around the match
            for match in re.finditer(pattern, script, re.IGNORECASE):
                start = max(0, match.start() - 30)
                end = min(len(script), match.end() + 30)
                context = script[start:end].strip()
                evidence.append(context[:100])

    # Check for conditional logic with AI detection
    conditional_ai = re.search(
        r"if\s*\([^)]*(?:claude|anthropic|openai|gpt|ai[\-_]?agent)[^)]*\)",
        script,
        re.IGNORECASE,
    )
    if conditional_ai:
        evidence.append(conditional_ai.group(0)[:100])

    # Check for user agent matching with AI terms
    ua_ai_match = re.search(
        r"userAgent[^;]*(?:match|indexOf|includes|test)[^;]*"
        r"(?:claude|anthropic|openai|gpt)",
        script,
        re.IGNORECASE,
    )
    if ua_ai_match:
        evidence.append(ua_ai_match.group(0)[:100])

    return len(evidence) > 0, evidence[:10]  # Limit evidence list


def _detect_hidden_text_injection(script: str) -> bool:
    """
    Detect if script injects hidden text content.

    This is a key indicator of prompt injection attacks.
    """
    # Check for innerHTML/write with hidden styling
    hidden_write = re.search(
        r"(?:innerHTML|write|appendChild)[^;]*"
        r"(?:display\s*:\s*none|visibility\s*:\s*hidden|"
        r"opacity\s*:\s*0|position\s*:\s*absolute[^;]*-\d+)",
        script,
        re.IGNORECASE,
    )
    if hidden_write:
        return True

    # Check for creating elements with hidden styles
    hidden_element = re.search(
        r"createElement[^;]*style[^;]*"
        r"(?:display\s*=\s*[\"']none|visibility\s*=\s*[\"']hidden)",
        script,
        re.IGNORECASE,
    )
    if hidden_element:
        return True

    return False


def calculate_behavior_risk(report: BehaviorReport) -> tuple[float, list[str]]:
    """
    Calculate overall JavaScript behavior risk.

    Args:
        report: BehaviorReport to score

    Returns:
        Tuple of (risk score 0-1, list of risk factors)
    """
    score = 0.0
    factors = []

    # AI targeting is the highest risk for this tool
    if report.ai_targeting_detected:
        score += 0.4
        factors.append("AI agent targeting detected")

    # Hidden text injection is critical
    if report.hidden_text_injection:
        score += 0.3
        factors.append("Hidden text injection")

    # Bot detection suggests cloaking
    if report.bot_detection:
        score += 0.2
        factors.append("Bot detection code")

    # User agent sniffing
    if report.user_agent_sniffing:
        score += 0.1
        factors.append("User agent sniffing")

    # Dynamic script injection
    if report.dynamic_script_injection:
        score += 0.2
        factors.append("Dynamic script injection")

    # External network calls
    suspicious_network = sum(
        1 for c in report.fetch_calls + report.xhr_calls if c.is_suspicious
    )
    if suspicious_network > 0:
        score += min(0.2, suspicious_network * 0.05)
        factors.append(f"{suspicious_network} suspicious network calls")

    # DOM writes with suspicious content
    suspicious_dom = sum(1 for d in report.dom_writes if d.is_suspicious)
    if suspicious_dom > 0:
        score += min(0.2, suspicious_dom * 0.05)
        factors.append(f"{suspicious_dom} suspicious DOM writes")

    # Fingerprinting
    if report.fingerprinting:
        score += 0.1
        factors.append("Fingerprinting detected")

    # Redirect chains
    if report.redirect_chains:
        score += 0.1
        factors.append("Redirect logic detected")

    # Iframe creation
    if report.iframe_creation:
        score += 0.1
        factors.append("Dynamic iframe creation")

    # Cap at 1.0
    score = min(1.0, score)

    return round(score, 3), factors


def get_behavior_summary(report: BehaviorReport) -> str:
    """
    Get a human-readable summary of behavior analysis.

    Args:
        report: BehaviorReport to summarize

    Returns:
        Summary string
    """
    if report.risk_score == 0 and not report.risk_factors:
        return "No suspicious behavior detected"

    lines = [f"Risk Score: {report.risk_score:.0%}"]

    if report.ai_targeting_detected:
        lines.append("⚠️ AI TARGETING DETECTED")
        for evidence in report.ai_targeting_evidence[:3]:
            lines.append(f"   - {evidence}")

    if report.risk_factors:
        lines.append("Risk Factors:")
        for factor in report.risk_factors:
            lines.append(f"  - {factor}")

    return "\n".join(lines)
