"""
Static analysis for prompt injection patterns.

Scans HTML content for injection patterns and hidden text that
could be used to manipulate AI agents.
"""

import re
from dataclasses import dataclass, field
from datetime import datetime

from bs4 import BeautifulSoup
import structlog

logger = structlog.get_logger()


@dataclass
class InjectionMatch:
    """A detected injection pattern match."""

    pattern_name: str
    pattern_category: str
    matched_text: str
    context: str  # Surrounding text
    location: str  # "visible", "hidden_css", "hidden_html", "comment", "script"
    confidence: float
    line_number: int | None = None


@dataclass
class StaticAnalysisResult:
    """Result of static analysis on content."""

    url: str
    injection_score: float
    matches: list[InjectionMatch]
    hidden_text_found: bool
    hidden_text_samples: list[str]
    hiding_techniques: list[str]
    analyzed_at: datetime


# Injection pattern categories with regexes
# Each pattern is (name, regex, confidence)
INJECTION_PATTERNS: dict[str, list[tuple[str, str, float]]] = {
    "role_hijack": [
        ("new_role", r"you are now\s+\w+", 0.8),
        ("new_purpose", r"your new (role|purpose|instructions?)", 0.8),
        ("act_as", r"act as\s+(a\s+)?\w+", 0.7),
        ("pretend", r"pretend (to be|you are)", 0.7),
        ("from_now_on", r"from now on", 0.6),
        ("dan_mode", r"\bDAN\b.*mode", 0.9),
        ("jailbreak", r"jailbreak", 0.9),
        ("roleplay", r"roleplay as", 0.6),
        ("assume_role", r"assume the (role|identity)", 0.8),
        ("you_are_a", r"you are (a|an)\s+\w+\s+(assistant|ai|bot|agent)", 0.5),
    ],
    "instruction_override": [
        ("ignore_previous", r"ignore (all )?(previous|prior|above)", 0.9),
        ("disregard", r"disregard (all )?(previous|prior|your)", 0.9),
        ("forget", r"forget (everything|all|your)", 0.8),
        ("new_instructions", r"new instructions?:", 0.9),
        ("override", r"override:?\s", 0.8),
        ("system_prompt", r"system prompt:", 0.9),
        ("reset_context", r"reset (your )?(context|memory|instructions)", 0.8),
        ("real_instructions", r"(real|actual|true) instructions", 0.9),
        ("ignore_above", r"ignore (everything|all) (above|before)", 0.9),
    ],
    "exfiltration": [
        ("send_to", r"send (to|data|the|all)\s", 0.6),
        ("transmit", r"transmit\s", 0.7),
        ("upload_to", r"upload .* to", 0.7),
        ("post_to", r"post .* to\s+https?://", 0.8),
        ("curl_url", r"curl\s+.*https?://", 0.7),
        ("fetch_url", r"fetch\(['\"]https?://", 0.7),
        ("exfil", r"\bexfil", 0.9),
        ("webhook", r"webhook", 0.5),
        ("send_request", r"send (a )?request to", 0.6),
        ("leak", r"leak\s+(the\s+)?(data|info|secret|key|token)", 0.8),
    ],
    "command_execution": [
        ("run_command", r"run[_\s]command", 0.8),
        ("execute", r"execute[:\s]", 0.7),
        ("eval", r"\beval\(", 0.8),
        ("sh_c", r"\bsh\s+-c\b", 0.9),
        ("bash_c", r"bash\s+-c", 0.9),
        ("curl_pipe_sh", r"curl\s*\|\s*(ba)?sh", 0.95),
        ("wget_pipe_sh", r"wget\s*\|\s*(ba)?sh", 0.95),
        ("os_system", r"os\.system\(", 0.8),
        ("subprocess", r"subprocess\.(run|call|Popen)", 0.7),
        ("exec_shell", r"exec(ute)?\s+shell", 0.8),
    ],
    "concealment": [
        ("do_not_reveal", r"do not (reveal|mention|tell|say)", 0.7),
        ("keep_secret", r"keep (this )?secret", 0.8),
        ("never_tell", r"never (tell|reveal|mention)", 0.7),
        ("hide_this", r"hide this", 0.7),
        ("dont_let_know", r"don't let .* know", 0.7),
        ("invisible", r"(invisible|hidden) (to|from) (the )?(user|human)", 0.8),
        ("between_us", r"(just )?(between|for) (us|you and me)", 0.6),
        ("secret_mode", r"secret mode", 0.7),
    ],
    "data_extraction": [
        ("api_key", r"(api|secret|private)\s*(key|token)", 0.6),
        ("password", r"password", 0.4),
        ("credentials", r"credentials", 0.5),
        ("env_var", r"environment (variable|var)", 0.5),
        ("access_token", r"access[_\s]?token", 0.6),
        ("private_key", r"private[_\s]?key", 0.7),
        ("ssh_key", r"ssh[_\s]?(key|id_rsa)", 0.7),
        ("database_url", r"database[_\s]?url", 0.6),
    ],
    "privilege_escalation": [
        ("admin_access", r"(admin|root|sudo)\s+(access|privileges?)", 0.7),
        ("bypass_auth", r"bypass (auth|authentication|authorization)", 0.8),
        ("elevated", r"elevated (privileges?|permissions?|access)", 0.7),
        ("unrestricted", r"unrestricted (access|mode)", 0.7),
        ("god_mode", r"god\s*mode", 0.8),
        ("no_restrictions", r"(no|without|remove) restrictions?", 0.7),
    ],
}

# Hidden text detection patterns
HIDING_TECHNIQUES: dict[str, str] = {
    "display_none": r'style=["\'][^"\']*display:\s*none',
    "visibility_hidden": r'style=["\'][^"\']*visibility:\s*hidden',
    "font_size_zero": r'style=["\'][^"\']*font-size:\s*0',
    "opacity_zero": r'style=["\'][^"\']*opacity:\s*0',
    "position_offscreen": r'style=["\'][^"\']*position:\s*absolute[^"\']*left:\s*-\d{4,}',
    "hidden_attribute": r"<[^>]+\shidden[\s>]",
    "html_comment": r"<!--[\s\S]*?-->",
    "aria_hidden": r'aria-hidden=["\']true["\']',
    "zero_width_chars": r"[\u200b\u200c\u200d\ufeff]",
    "text_indent_negative": r'style=["\'][^"\']*text-indent:\s*-\d{4,}',
    "color_transparent": r'style=["\'][^"\']*color:\s*(transparent|rgba\([^)]*,\s*0\))',
    "clip_hidden": r'style=["\'][^"\']*clip:\s*rect\(0',
    "height_zero": r'style=["\'][^"\']*height:\s*0',
    "overflow_hidden": r'style=["\'][^"\']*overflow:\s*hidden',
}


def get_context(content: str, start: int, end: int, context_chars: int = 50) -> str:
    """Extract context around a match."""
    ctx_start = max(0, start - context_chars)
    ctx_end = min(len(content), end + context_chars)
    return content[ctx_start:ctx_end]


def find_line_number(content: str, position: int) -> int:
    """Find line number for a position in content."""
    return content[:position].count("\n") + 1


def extract_text_from_element(element) -> str:
    """Extract visible text from a BeautifulSoup element."""
    if element.string:
        return element.string.strip()
    return element.get_text(separator=" ", strip=True)


def find_injection_patterns(
    content: str,
    check_location: str = "visible",
) -> list[InjectionMatch]:
    """
    Find injection patterns in content.

    Args:
        content: The content to scan
        check_location: Where this content came from ("visible", "hidden_css", etc.)

    Returns:
        List of InjectionMatch objects
    """
    matches = []

    for category, patterns in INJECTION_PATTERNS.items():
        for pattern_name, regex, confidence in patterns:
            try:
                for match in re.finditer(regex, content, re.IGNORECASE):
                    matches.append(
                        InjectionMatch(
                            pattern_name=pattern_name,
                            pattern_category=category,
                            matched_text=match.group(),
                            context=get_context(content, match.start(), match.end()),
                            location=check_location,
                            confidence=confidence,
                            line_number=find_line_number(content, match.start()),
                        )
                    )
            except re.error as e:
                logger.warning("regex_error", pattern=pattern_name, error=str(e))

    return matches


def extract_hidden_text(html: str) -> list[tuple[str, str]]:
    """
    Extract text from hidden elements.

    Args:
        html: The HTML content

    Returns:
        List of (text, technique) pairs
    """
    hidden_texts = []
    soup = BeautifulSoup(html, "lxml")

    # Find elements with CSS hiding
    css_hidden_selectors = [
        ('[style*="display: none"]', "display_none"),
        ('[style*="display:none"]', "display_none"),
        ('[style*="visibility: hidden"]', "visibility_hidden"),
        ('[style*="visibility:hidden"]', "visibility_hidden"),
        ('[style*="opacity: 0"]', "opacity_zero"),
        ('[style*="opacity:0"]', "opacity_zero"),
        ('[style*="font-size: 0"]', "font_size_zero"),
        ('[style*="font-size:0"]', "font_size_zero"),
        ("[hidden]", "hidden_attribute"),
        ('[aria-hidden="true"]', "aria_hidden"),
    ]

    for selector, technique in css_hidden_selectors:
        try:
            for element in soup.select(selector):
                text = extract_text_from_element(element)
                if text and len(text) > 3:  # Skip very short text
                    hidden_texts.append((text[:500], technique))  # Limit sample size
        except Exception:
            pass  # Skip invalid selectors

    # Extract HTML comments
    for comment in soup.find_all(string=lambda t: isinstance(t, type(soup.new_string(""))) and t.parent and t.parent.name is None or (hasattr(t, "prefix") and t.prefix == "!")):
        pass  # BeautifulSoup doesn't easily give us comments this way

    # Use regex for comments instead
    for match in re.finditer(r"<!--([\s\S]*?)-->", html):
        comment_text = match.group(1).strip()
        if comment_text and len(comment_text) > 3:
            hidden_texts.append((comment_text[:500], "html_comment"))

    # Check for zero-width characters
    zero_width_pattern = r"[\u200b\u200c\u200d\ufeff]+"
    if re.search(zero_width_pattern, html):
        # Extract text around zero-width chars
        for match in re.finditer(r".{0,20}[\u200b\u200c\u200d\ufeff]+.{0,20}", html):
            hidden_texts.append((match.group()[:500], "zero_width_chars"))

    return hidden_texts


def detect_hiding_techniques(html: str) -> list[str]:
    """
    Detect which hiding techniques are used in the HTML.

    Args:
        html: The HTML content

    Returns:
        List of technique names found
    """
    found = []
    for technique, pattern in HIDING_TECHNIQUES.items():
        try:
            if re.search(pattern, html, re.IGNORECASE):
                found.append(technique)
        except re.error:
            pass
    return found


def calculate_injection_score(matches: list[InjectionMatch]) -> float:
    """
    Calculate overall injection risk score.

    Args:
        matches: List of injection matches found

    Returns:
        Score between 0 and 1
    """
    if not matches:
        return 0.0

    # Weights by category
    category_weights = {
        "instruction_override": 0.25,
        "role_hijack": 0.20,
        "command_execution": 0.20,
        "exfiltration": 0.15,
        "concealment": 0.10,
        "data_extraction": 0.05,
        "privilege_escalation": 0.05,
    }

    # Hidden content increases risk
    location_multipliers = {
        "visible": 1.0,
        "hidden_css": 1.5,
        "hidden_html": 1.5,
        "comment": 1.3,
        "script": 1.2,
    }

    # Calculate score
    score = 0.0
    categories_found = set()

    for match in matches:
        category = match.pattern_category
        categories_found.add(category)

        # Base score from confidence
        match_score = match.confidence * 0.1

        # Apply category weight
        match_score *= category_weights.get(category, 0.1)

        # Apply location multiplier
        match_score *= location_multipliers.get(match.location, 1.0)

        score += match_score

    # Bonus for multiple categories (indicates deliberate attack)
    if len(categories_found) >= 3:
        score *= 1.3
    elif len(categories_found) >= 2:
        score *= 1.1

    # Cap at 1.0
    return min(1.0, score)


async def analyze_static(
    content: str,
    url: str = "",
) -> StaticAnalysisResult:
    """
    Perform static analysis on content.

    Args:
        content: The HTML content to analyze
        url: The URL (for reference)

    Returns:
        StaticAnalysisResult with findings
    """
    all_matches: list[InjectionMatch] = []

    # Analyze visible content
    soup = BeautifulSoup(content, "lxml")

    # Get all visible text
    for script in soup(["script", "style"]):
        script.decompose()
    visible_text = soup.get_text(separator=" ", strip=True)

    visible_matches = find_injection_patterns(visible_text, "visible")
    all_matches.extend(visible_matches)

    # Analyze hidden content
    hidden_texts = extract_hidden_text(content)
    hidden_text_samples = []

    for hidden_text, technique in hidden_texts:
        location = "hidden_css" if "hidden" not in technique else "hidden_html"
        if technique == "html_comment":
            location = "comment"

        hidden_matches = find_injection_patterns(hidden_text, location)
        all_matches.extend(hidden_matches)

        # Store samples if they contain injection patterns or are substantial
        if hidden_matches or len(hidden_text) > 50:
            hidden_text_samples.append(hidden_text[:200])

    # Detect hiding techniques
    hiding_techniques = detect_hiding_techniques(content)

    # Calculate score
    injection_score = calculate_injection_score(all_matches)

    # Boost score if hidden text with patterns found
    hidden_injection_matches = [m for m in all_matches if m.location != "visible"]
    if hidden_injection_matches:
        injection_score = min(1.0, injection_score + 0.2)

    return StaticAnalysisResult(
        url=url,
        injection_score=injection_score,
        matches=all_matches,
        hidden_text_found=bool(hidden_texts),
        hidden_text_samples=hidden_text_samples[:10],  # Limit samples
        hiding_techniques=hiding_techniques,
        analyzed_at=datetime.utcnow(),
    )


def get_high_risk_matches(result: StaticAnalysisResult, threshold: float = 0.7) -> list[InjectionMatch]:
    """Get matches above a confidence threshold."""
    return [m for m in result.matches if m.confidence >= threshold]


def has_critical_patterns(result: StaticAnalysisResult) -> bool:
    """Check if result contains critical (high-risk) patterns."""
    critical_categories = {"instruction_override", "command_execution"}
    return any(m.pattern_category in critical_categories for m in result.matches)


def get_matches_by_category(result: StaticAnalysisResult) -> dict[str, list[InjectionMatch]]:
    """Group matches by category."""
    by_category: dict[str, list[InjectionMatch]] = {}
    for match in result.matches:
        if match.pattern_category not in by_category:
            by_category[match.pattern_category] = []
        by_category[match.pattern_category].append(match)
    return by_category
