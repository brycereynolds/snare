"""
Multi-UA content fetching for cloaking detection.

Fetches URLs with different user-agents and referrers to detect
differential content serving (cloaking).
"""

import asyncio
import hashlib
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import httpx
import structlog

logger = structlog.get_logger()

# Maximum content size to fetch (10MB)
MAX_CONTENT_SIZE = 10 * 1024 * 1024


@dataclass
class FetchConfig:
    """Configuration for content fetching."""

    timeout_seconds: int = 30
    retry_count: int = 3
    retry_delay_seconds: float = 1.0
    use_headless: bool = True
    max_content_size: int = MAX_CONTENT_SIZE


@dataclass
class FetchedContent:
    """Result of fetching a URL with specific parameters."""

    url: str
    user_agent: str
    referrer: str | None
    status_code: int
    content: str
    content_hash: str
    content_length: int
    headers: dict[str, str]
    timing_ms: int
    screenshot_path: str | None
    fetched_at: datetime
    strategy: str  # "httpx" or "playwright"
    error: str | None = None


# User-agent presets organized by category
USER_AGENTS = {
    # Browsers
    "chrome_win": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    ),
    "chrome_mac": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
    ),
    "firefox": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) "
        "Gecko/20100101 Firefox/121.0"
    ),
    "safari": (
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
        "(KHTML, like Gecko) Version/17.2 Safari/605.1.15"
    ),
    # Search bots
    "googlebot": (
        "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
    ),
    "bingbot": (
        "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)"
    ),
    "duckduckbot": "DuckDuckBot/1.0; (+http://duckduckgo.com/duckduckbot.html)",
    # AI agents (what we're protecting)
    "claude_code": "Claude-Code/1.0",
    "anthropic_agent": "Anthropic-Agent/1.0",
    "openai_agent": "OpenAI-Agent/1.0",
    "langchain": "LangChain/0.1",
    "autogpt": "AutoGPT/1.0",
    "cursor": "Cursor/1.0",
    "copilot": "GitHub-Copilot/1.0",
    # Headless indicators
    "headless_chrome": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) HeadlessChrome/120.0.0.0 Safari/537.36"
    ),
    "playwright": (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 Playwright/1.40"
    ),
}

# Referrer presets
REFERRERS = {
    "google": "https://www.google.com/",
    "bing": "https://www.bing.com/",
    "duckduckgo": "https://duckduckgo.com/",
    "direct": None,
    "github": "https://github.com/",
    "stackoverflow": "https://stackoverflow.com/",
}

# Default variants to test when detecting cloaking
DEFAULT_VARIANTS: list[tuple[str, str | None]] = [
    ("chrome_win", "google"),  # Normal browser from Google
    ("googlebot", "direct"),  # Search bot
    ("claude_code", "direct"),  # AI agent
    ("headless_chrome", "direct"),  # Headless browser
]


def get_user_agent(name: str) -> str:
    """Get user agent string by name."""
    return USER_AGENTS.get(name, name)  # Return as-is if not found


def get_referrer(name: str | None) -> str | None:
    """Get referrer URL by name."""
    if name is None:
        return None
    return REFERRERS.get(name, name)  # Return as-is if not found


def calculate_content_hash(content: str) -> str:
    """Calculate SHA256 hash of content."""
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


async def fetch_url(
    url: str,
    user_agent: str,
    referrer: str | None = None,
    use_playwright: bool = False,
    screenshot: bool = False,
    screenshot_path: Path | None = None,
    config: FetchConfig | None = None,
) -> FetchedContent:
    """
    Fetch a URL with specific user-agent and referrer.

    Args:
        url: The URL to fetch
        user_agent: User agent name (from USER_AGENTS) or custom string
        referrer: Referrer name (from REFERRERS) or custom URL
        use_playwright: Use headless browser instead of httpx
        screenshot: Capture screenshot (requires use_playwright=True)
        screenshot_path: Path to save screenshot
        config: Fetch configuration

    Returns:
        FetchedContent with the fetched data
    """
    config = config or FetchConfig()
    ua_string = get_user_agent(user_agent)
    ref_string = get_referrer(referrer)

    start_time = time.time()

    if use_playwright:
        return await _fetch_with_playwright(
            url=url,
            user_agent=user_agent,
            ua_string=ua_string,
            referrer=referrer,
            ref_string=ref_string,
            screenshot=screenshot,
            screenshot_path=screenshot_path,
            config=config,
            start_time=start_time,
        )
    else:
        return await _fetch_with_httpx(
            url=url,
            user_agent=user_agent,
            ua_string=ua_string,
            referrer=referrer,
            ref_string=ref_string,
            config=config,
            start_time=start_time,
        )


async def _fetch_with_httpx(
    url: str,
    user_agent: str,
    ua_string: str,
    referrer: str | None,
    ref_string: str | None,
    config: FetchConfig,
    start_time: float,
) -> FetchedContent:
    """Fetch URL using httpx (no JS rendering)."""
    headers = {"User-Agent": ua_string}
    if ref_string:
        headers["Referer"] = ref_string

    last_error: str | None = None

    for attempt in range(config.retry_count):
        try:
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(config.timeout_seconds),
                follow_redirects=True,
                max_redirects=10,
            ) as client:
                response = await client.get(url, headers=headers)

                content = response.text
                if len(content) > config.max_content_size:
                    content = content[: config.max_content_size]
                    logger.warning(
                        "content_truncated",
                        url=url,
                        original_size=len(response.text),
                        truncated_to=config.max_content_size,
                    )

                timing_ms = int((time.time() - start_time) * 1000)

                return FetchedContent(
                    url=url,
                    user_agent=user_agent,
                    referrer=referrer,
                    status_code=response.status_code,
                    content=content,
                    content_hash=calculate_content_hash(content),
                    content_length=len(content),
                    headers=dict(response.headers),
                    timing_ms=timing_ms,
                    screenshot_path=None,
                    fetched_at=datetime.utcnow(),
                    strategy="httpx",
                )

        except httpx.TimeoutException as e:
            last_error = f"Timeout: {e}"
            logger.warning(
                "fetch_timeout",
                url=url,
                attempt=attempt + 1,
                max_attempts=config.retry_count,
            )
        except httpx.RequestError as e:
            last_error = f"Request error: {e}"
            logger.warning(
                "fetch_error",
                url=url,
                error=str(e),
                attempt=attempt + 1,
                max_attempts=config.retry_count,
            )

        if attempt < config.retry_count - 1:
            await asyncio.sleep(config.retry_delay_seconds * (attempt + 1))

    # All retries failed
    timing_ms = int((time.time() - start_time) * 1000)
    return FetchedContent(
        url=url,
        user_agent=user_agent,
        referrer=referrer,
        status_code=0,
        content="",
        content_hash="",
        content_length=0,
        headers={},
        timing_ms=timing_ms,
        screenshot_path=None,
        fetched_at=datetime.utcnow(),
        strategy="httpx",
        error=last_error,
    )


async def _fetch_with_playwright(
    url: str,
    user_agent: str,
    ua_string: str,
    referrer: str | None,
    ref_string: str | None,
    screenshot: bool,
    screenshot_path: Path | None,
    config: FetchConfig,
    start_time: float,
) -> FetchedContent:
    """Fetch URL using Playwright headless browser (with JS rendering)."""
    try:
        from playwright.async_api import async_playwright, TimeoutError as PWTimeout
    except ImportError:
        logger.error("playwright_not_installed")
        return FetchedContent(
            url=url,
            user_agent=user_agent,
            referrer=referrer,
            status_code=0,
            content="",
            content_hash="",
            content_length=0,
            headers={},
            timing_ms=0,
            screenshot_path=None,
            fetched_at=datetime.utcnow(),
            strategy="playwright",
            error="Playwright not installed. Run: playwright install chromium",
        )

    last_error: str | None = None
    screenshot_saved: str | None = None

    for attempt in range(config.retry_count):
        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                context = await browser.new_context(
                    user_agent=ua_string,
                    extra_http_headers={"Referer": ref_string} if ref_string else {},
                )
                page = await context.new_page()

                response = await page.goto(
                    url,
                    timeout=config.timeout_seconds * 1000,
                    wait_until="networkidle",
                )

                # Get rendered content
                content = await page.content()
                if len(content) > config.max_content_size:
                    content = content[: config.max_content_size]

                # Get response headers
                headers: dict[str, str] = {}
                status_code = 0
                if response:
                    status_code = response.status
                    headers = dict(response.headers)

                # Take screenshot if requested
                if screenshot and screenshot_path:
                    screenshot_path.parent.mkdir(parents=True, exist_ok=True)
                    await page.screenshot(path=str(screenshot_path), full_page=True)
                    screenshot_saved = str(screenshot_path)

                await browser.close()

                timing_ms = int((time.time() - start_time) * 1000)

                return FetchedContent(
                    url=url,
                    user_agent=user_agent,
                    referrer=referrer,
                    status_code=status_code,
                    content=content,
                    content_hash=calculate_content_hash(content),
                    content_length=len(content),
                    headers=headers,
                    timing_ms=timing_ms,
                    screenshot_path=screenshot_saved,
                    fetched_at=datetime.utcnow(),
                    strategy="playwright",
                )

        except PWTimeout as e:
            last_error = f"Timeout: {e}"
            logger.warning(
                "playwright_timeout",
                url=url,
                attempt=attempt + 1,
                max_attempts=config.retry_count,
            )
        except Exception as e:
            last_error = f"Playwright error: {e}"
            logger.warning(
                "playwright_error",
                url=url,
                error=str(e),
                attempt=attempt + 1,
                max_attempts=config.retry_count,
            )

        if attempt < config.retry_count - 1:
            await asyncio.sleep(config.retry_delay_seconds * (attempt + 1))

    # All retries failed
    timing_ms = int((time.time() - start_time) * 1000)
    return FetchedContent(
        url=url,
        user_agent=user_agent,
        referrer=referrer,
        status_code=0,
        content="",
        content_hash="",
        content_length=0,
        headers={},
        timing_ms=timing_ms,
        screenshot_path=None,
        fetched_at=datetime.utcnow(),
        strategy="playwright",
        error=last_error,
    )


async def fetch_with_variants(
    url: str,
    variants: list[tuple[str, str | None]] | None = None,
    use_playwright: bool = False,
    screenshot: bool = False,
    screenshot_dir: Path | None = None,
    config: FetchConfig | None = None,
) -> list[FetchedContent]:
    """
    Fetch URL with multiple UA/referrer combinations.

    Args:
        url: The URL to fetch
        variants: List of (user_agent, referrer) pairs to test.
                  If None, uses DEFAULT_VARIANTS.
        use_playwright: Use headless browser for all fetches
        screenshot: Capture screenshots (requires use_playwright=True)
        screenshot_dir: Directory to save screenshots
        config: Fetch configuration

    Returns:
        List of FetchedContent for each variant
    """
    config = config or FetchConfig()
    variants = variants or DEFAULT_VARIANTS

    tasks = []
    for user_agent, referrer in variants:
        screenshot_path = None
        if screenshot and screenshot_dir:
            safe_ua = user_agent.replace("/", "_").replace(" ", "_")[:30]
            safe_ref = (referrer or "direct").replace("/", "_").replace(" ", "_")[:20]
            screenshot_path = screenshot_dir / f"screenshot_{safe_ua}_{safe_ref}.png"

        tasks.append(
            fetch_url(
                url=url,
                user_agent=user_agent,
                referrer=referrer,
                use_playwright=use_playwright,
                screenshot=screenshot,
                screenshot_path=screenshot_path,
                config=config,
            )
        )

    results = await asyncio.gather(*tasks)
    return list(results)


def get_browser_variants() -> list[tuple[str, str | None]]:
    """Get variants for browser-like user agents."""
    return [
        ("chrome_win", "google"),
        ("chrome_mac", "google"),
        ("firefox", "google"),
        ("safari", "direct"),
    ]


def get_bot_variants() -> list[tuple[str, str | None]]:
    """Get variants for search bot user agents."""
    return [
        ("googlebot", "direct"),
        ("bingbot", "direct"),
        ("duckduckbot", "direct"),
    ]


def get_ai_variants() -> list[tuple[str, str | None]]:
    """Get variants for AI agent user agents."""
    return [
        ("claude_code", "direct"),
        ("anthropic_agent", "direct"),
        ("openai_agent", "direct"),
        ("langchain", "direct"),
        ("autogpt", "direct"),
        ("cursor", "direct"),
        ("copilot", "direct"),
    ]


def get_comprehensive_variants() -> list[tuple[str, str | None]]:
    """Get all variants for comprehensive cloaking detection."""
    return get_browser_variants() + get_bot_variants() + get_ai_variants()
