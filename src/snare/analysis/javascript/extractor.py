"""
Script Extractor - Extract and catalog all JavaScript from a page.

Extracts inline scripts, external scripts, event handlers, and javascript: URLs.
"""

import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from urllib.parse import urljoin, urlparse

import httpx
import structlog
from bs4 import BeautifulSoup

logger = structlog.get_logger()


class ScriptSource(Enum):
    """Source type for extracted scripts."""

    INLINE = "inline"  # <script>...</script>
    EXTERNAL = "external"  # <script src="...">
    EVENT_HANDLER = "handler"  # onclick="...", onload="..."
    DATA_ATTRIBUTE = "data"  # data-* attributes with JS
    HREF_JS = "href_js"  # href="javascript:..."


# Event handler attributes that can contain JavaScript
EVENT_HANDLER_ATTRS = [
    "onclick",
    "ondblclick",
    "onmousedown",
    "onmouseup",
    "onmouseover",
    "onmousemove",
    "onmouseout",
    "onmouseenter",
    "onmouseleave",
    "onkeydown",
    "onkeypress",
    "onkeyup",
    "onload",
    "onunload",
    "onabort",
    "onerror",
    "onresize",
    "onscroll",
    "onsubmit",
    "onreset",
    "onfocus",
    "onblur",
    "onchange",
    "onselect",
    "oninput",
    "oncontextmenu",
    "ondrag",
    "ondragend",
    "ondragenter",
    "ondragleave",
    "ondragover",
    "ondragstart",
    "ondrop",
    "oncopy",
    "oncut",
    "onpaste",
    "onwheel",
    "ontouchstart",
    "ontouchmove",
    "ontouchend",
    "ontouchcancel",
]


@dataclass
class ExtractedScript:
    """Individual extracted JavaScript."""

    source: ScriptSource
    content: str
    url: str | None = None  # For external scripts
    element_context: str | None = None  # Parent element info
    line_number: int | None = None
    sha256: str = ""
    size_bytes: int = 0
    is_fetched: bool = False  # True if external script was fetched

    def __post_init__(self):
        """Calculate hash and size if not provided."""
        if self.content and not self.sha256:
            self.sha256 = hashlib.sha256(self.content.encode()).hexdigest()
        if self.content and not self.size_bytes:
            self.size_bytes = len(self.content.encode())


@dataclass
class ScriptInventory:
    """Complete inventory of scripts found on a page."""

    url: str
    scripts: list[ExtractedScript] = field(default_factory=list)
    total_inline: int = 0
    total_external: int = 0
    total_handlers: int = 0
    external_domains: list[str] = field(default_factory=list)
    failed_fetches: list[str] = field(default_factory=list)


async def extract_scripts(
    html: str,
    base_url: str,
    fetch_external: bool = True,
    timeout: int = 10,
) -> ScriptInventory:
    """
    Extract all JavaScript from HTML.

    Args:
        html: The HTML content to analyze
        base_url: Base URL for resolving relative URLs
        fetch_external: Whether to fetch external scripts
        timeout: Timeout for fetching external scripts

    Returns:
        ScriptInventory with all found scripts
    """
    inventory = ScriptInventory(url=base_url)
    soup = BeautifulSoup(html, "html.parser")

    # Track unique external domains
    external_domains: set[str] = set()

    # 1. Extract inline and external <script> tags
    for script_tag in soup.find_all("script"):
        src = script_tag.get("src")

        if src:
            # External script
            full_url = urljoin(base_url, src)
            parsed = urlparse(full_url)
            external_domains.add(parsed.netloc)

            script = ExtractedScript(
                source=ScriptSource.EXTERNAL,
                content="",
                url=full_url,
                element_context=_get_element_context(script_tag),
            )

            if fetch_external:
                content = await fetch_external_script(full_url, timeout)
                if content:
                    script.content = content
                    script.sha256 = hashlib.sha256(content.encode()).hexdigest()
                    script.size_bytes = len(content.encode())
                    script.is_fetched = True
                else:
                    inventory.failed_fetches.append(full_url)

            inventory.scripts.append(script)
            inventory.total_external += 1
        else:
            # Inline script
            content = script_tag.string or ""
            if content.strip():
                script = ExtractedScript(
                    source=ScriptSource.INLINE,
                    content=content,
                    element_context=_get_element_context(script_tag),
                )
                inventory.scripts.append(script)
                inventory.total_inline += 1

    # 2. Extract event handlers
    handler_scripts = extract_event_handlers(soup)
    inventory.scripts.extend(handler_scripts)
    inventory.total_handlers = len(handler_scripts)

    # 3. Extract javascript: URLs
    js_urls = extract_javascript_urls(soup, base_url)
    inventory.scripts.extend(js_urls)

    # 4. Extract data attributes that might contain JS
    data_scripts = extract_data_attributes(soup)
    inventory.scripts.extend(data_scripts)

    inventory.external_domains = sorted(external_domains)

    logger.info(
        "scripts_extracted",
        url=base_url,
        inline=inventory.total_inline,
        external=inventory.total_external,
        handlers=inventory.total_handlers,
        total=len(inventory.scripts),
    )

    return inventory


async def fetch_external_script(url: str, timeout: int = 10) -> str | None:
    """
    Fetch an external script with error handling.

    Args:
        url: URL of the script to fetch
        timeout: Request timeout in seconds

    Returns:
        Script content or None if fetch failed
    """
    try:
        async with httpx.AsyncClient() as client:
            response = await client.get(
                url,
                timeout=timeout,
                follow_redirects=True,
                headers={
                    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
                    "Accept": "*/*",
                },
            )
            response.raise_for_status()

            # Check content type
            content_type = response.headers.get("content-type", "")
            if "javascript" in content_type or "text/" in content_type or not content_type:
                return response.text

            logger.warning(
                "unexpected_content_type",
                url=url,
                content_type=content_type,
            )
            return response.text

    except httpx.TimeoutException:
        logger.warning("script_fetch_timeout", url=url)
        return None
    except httpx.HTTPStatusError as e:
        logger.warning("script_fetch_error", url=url, status=e.response.status_code)
        return None
    except Exception as e:
        logger.warning("script_fetch_failed", url=url, error=str(e))
        return None


def extract_event_handlers(soup: BeautifulSoup) -> list[ExtractedScript]:
    """
    Extract inline event handlers from HTML attributes.

    Args:
        soup: BeautifulSoup parsed HTML

    Returns:
        List of extracted scripts from event handlers
    """
    scripts = []

    for element in soup.find_all(True):  # All elements
        for attr in EVENT_HANDLER_ATTRS:
            value = element.get(attr)
            if value and isinstance(value, str) and value.strip():
                script = ExtractedScript(
                    source=ScriptSource.EVENT_HANDLER,
                    content=value,
                    element_context=f"<{element.name} {attr}=...>",
                )
                scripts.append(script)

    return scripts


def extract_javascript_urls(soup: BeautifulSoup, base_url: str) -> list[ExtractedScript]:
    """
    Extract javascript: URLs from href and src attributes.

    Args:
        soup: BeautifulSoup parsed HTML
        base_url: Base URL for context

    Returns:
        List of extracted scripts from javascript: URLs
    """
    scripts = []

    # Find all elements with href or src containing javascript:
    for element in soup.find_all(True):
        for attr in ["href", "src", "action"]:
            value = element.get(attr)
            if value and isinstance(value, str):
                value = value.strip()
                if value.lower().startswith("javascript:"):
                    # Extract the JS code after "javascript:"
                    js_code = value[11:]  # len("javascript:") = 11
                    if js_code:
                        script = ExtractedScript(
                            source=ScriptSource.HREF_JS,
                            content=js_code,
                            element_context=f"<{element.name} {attr}=javascript:...>",
                        )
                        scripts.append(script)

    return scripts


def extract_data_attributes(soup: BeautifulSoup) -> list[ExtractedScript]:
    """
    Extract data attributes that might contain JavaScript.

    Looks for data-* attributes containing function calls, eval, etc.

    Args:
        soup: BeautifulSoup parsed HTML

    Returns:
        List of extracted scripts from data attributes
    """
    scripts = []

    # Patterns that suggest JavaScript in data attributes
    js_patterns = [
        r"function\s*\(",
        r"=>\s*{",
        r"\beval\s*\(",
        r"\.call\s*\(",
        r"\.apply\s*\(",
        r"new\s+Function\s*\(",
    ]
    combined_pattern = re.compile("|".join(js_patterns), re.IGNORECASE)

    for element in soup.find_all(True):
        for attr, value in element.attrs.items():
            if attr.startswith("data-") and isinstance(value, str):
                # Check if it looks like JavaScript
                if combined_pattern.search(value):
                    script = ExtractedScript(
                        source=ScriptSource.DATA_ATTRIBUTE,
                        content=value,
                        element_context=f"<{element.name} {attr}=...>",
                    )
                    scripts.append(script)

    return scripts


def _get_element_context(element) -> str:
    """Get a string representation of element context."""
    attrs = []
    for key, value in list(element.attrs.items())[:3]:  # First 3 attrs
        if key != "src" and isinstance(value, str):
            short_val = value[:20] + "..." if len(value) > 20 else value
            attrs.append(f'{key}="{short_val}"')
    attrs_str = " ".join(attrs)
    return f"<{element.name} {attrs_str}>"[:100]


def get_script_statistics(inventory: ScriptInventory) -> dict:
    """
    Get statistics about the script inventory.

    Args:
        inventory: The script inventory to analyze

    Returns:
        Dictionary with script statistics
    """
    total_size = sum(s.size_bytes for s in inventory.scripts)
    fetched_count = sum(1 for s in inventory.scripts if s.is_fetched)

    return {
        "total_scripts": len(inventory.scripts),
        "inline_scripts": inventory.total_inline,
        "external_scripts": inventory.total_external,
        "event_handlers": inventory.total_handlers,
        "external_domains": len(inventory.external_domains),
        "failed_fetches": len(inventory.failed_fetches),
        "fetched_external": fetched_count,
        "total_size_bytes": total_size,
        "unique_hashes": len(set(s.sha256 for s in inventory.scripts if s.sha256)),
    }
