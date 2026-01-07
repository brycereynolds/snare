"""
Domain intelligence for Snare discovery module.

Gathers WHOIS, DNS, and SSL information about discovered domains.
"""

import asyncio
import re
import socket
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta
from typing import Any
from urllib.parse import urlparse

import structlog

logger = structlog.get_logger()

# Free hosting platforms that are commonly abused
FREE_HOSTING_PATTERNS = [
    r".*\.blogspot\.com$",
    r".*\.wordpress\.com$",
    r".*\.pages\.dev$",
    r".*\.netlify\.app$",
    r".*\.vercel\.app$",
    r".*\.github\.io$",
    r".*\.gitlab\.io$",
    r".*\.herokuapp\.com$",
    r".*\.fly\.dev$",
    r".*\.render\.com$",
    r".*\.surge\.sh$",
    r".*\.web\.app$",
    r".*\.firebaseapp\.com$",
    r".*\.azurewebsites\.net$",
    r".*\.cloudflare\.dev$",
    r".*\.workers\.dev$",
    r".*\.deno\.dev$",
    r".*\.replit\.app$",
    r".*\.medium\.com$",
    r".*\.substack\.com$",
    r".*\.notion\.site$",
    r".*\.carrd\.co$",
]

# Suspicious TLDs often used for spam/malware
SUSPICIOUS_TLDS = [
    ".xyz",
    ".top",
    ".buzz",
    ".click",
    ".monster",
    ".link",
    ".work",
    ".live",
    ".life",
    ".icu",
    ".site",
    ".online",
    ".fun",
    ".club",
    ".vip",
    ".wang",
    ".space",
    ".pw",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
]


@dataclass
class DomainInfo:
    """Domain intelligence information."""

    domain: str
    created_date: date | None = None
    updated_date: date | None = None
    expiration_date: date | None = None
    registrar: str | None = None
    registrant_country: str | None = None
    registrant_org: str | None = None
    name_servers: list[str] = field(default_factory=list)
    age_days: int | None = None
    is_free_hosting: bool = False
    has_suspicious_tld: bool = False
    dns_records: dict[str, Any] | None = None
    ssl_issuer: str | None = None
    ssl_valid_from: date | None = None
    ssl_valid_to: date | None = None
    fetched_at: datetime = field(default_factory=datetime.utcnow)
    whois_error: str | None = None


def extract_domain(url: str) -> str:
    """Extract the domain from a URL.

    Args:
        url: Full URL (e.g., "https://example.com/path?query=1")

    Returns:
        Domain name (e.g., "example.com")
    """
    # Handle URLs without scheme
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)
    domain = parsed.netloc

    # Remove port if present
    if ":" in domain:
        domain = domain.split(":")[0]

    # Remove www. prefix
    if domain.startswith("www."):
        domain = domain[4:]

    return domain.lower()


def is_free_hosting(domain: str) -> bool:
    """Check if a domain is on a free hosting platform.

    Args:
        domain: Domain name to check.

    Returns:
        True if the domain appears to be on free hosting.
    """
    domain_lower = domain.lower()

    for pattern in FREE_HOSTING_PATTERNS:
        if re.match(pattern, domain_lower):
            return True

    return False


def has_suspicious_tld(domain: str) -> bool:
    """Check if a domain has a suspicious TLD.

    Args:
        domain: Domain name to check.

    Returns:
        True if the TLD is commonly associated with spam.
    """
    domain_lower = domain.lower()

    for tld in SUSPICIOUS_TLDS:
        if domain_lower.endswith(tld):
            return True

    return False


def get_tld(domain: str) -> str:
    """Extract the TLD from a domain.

    Args:
        domain: Domain name.

    Returns:
        TLD including the dot (e.g., ".com").
    """
    parts = domain.split(".")
    if len(parts) >= 2:
        return "." + parts[-1]
    return ""


async def get_domain_info(domain: str, timeout: int = 10) -> DomainInfo:
    """Gather intelligence about a domain.

    Args:
        domain: Domain name to investigate.
        timeout: Timeout in seconds for WHOIS lookup.

    Returns:
        DomainInfo with available information.
    """
    domain = domain.lower()

    info = DomainInfo(
        domain=domain,
        is_free_hosting=is_free_hosting(domain),
        has_suspicious_tld=has_suspicious_tld(domain),
    )

    # Run WHOIS lookup (can be slow/unreliable)
    try:
        whois_data = await asyncio.wait_for(
            _run_whois_lookup(domain),
            timeout=timeout,
        )
        _populate_from_whois(info, whois_data)
    except asyncio.TimeoutError:
        logger.warning("WHOIS lookup timed out", domain=domain)
        info.whois_error = "timeout"
    except Exception as e:
        logger.warning("WHOIS lookup failed", domain=domain, error=str(e))
        info.whois_error = str(e)

    # Calculate age if we have a creation date
    if info.created_date:
        info.age_days = (date.today() - info.created_date).days

    return info


async def _run_whois_lookup(domain: str) -> dict[str, Any]:
    """Run WHOIS lookup in a thread pool to avoid blocking.

    Args:
        domain: Domain to look up.

    Returns:
        WHOIS data as dictionary.
    """
    loop = asyncio.get_event_loop()

    def _lookup():
        try:
            import whois

            return whois.whois(domain)
        except Exception as e:
            logger.debug("WHOIS lookup error", domain=domain, error=str(e))
            raise

    result = await loop.run_in_executor(None, _lookup)
    return result


def _populate_from_whois(info: DomainInfo, whois_data: Any) -> None:
    """Populate DomainInfo from WHOIS response.

    Args:
        info: DomainInfo to populate.
        whois_data: WHOIS response object.
    """
    if not whois_data:
        return

    # Creation date
    creation = getattr(whois_data, "creation_date", None)
    if creation:
        if isinstance(creation, list):
            creation = creation[0]
        if isinstance(creation, datetime):
            info.created_date = creation.date()
        elif isinstance(creation, date):
            info.created_date = creation

    # Updated date
    updated = getattr(whois_data, "updated_date", None)
    if updated:
        if isinstance(updated, list):
            updated = updated[0]
        if isinstance(updated, datetime):
            info.updated_date = updated.date()
        elif isinstance(updated, date):
            info.updated_date = updated

    # Expiration date
    expiration = getattr(whois_data, "expiration_date", None)
    if expiration:
        if isinstance(expiration, list):
            expiration = expiration[0]
        if isinstance(expiration, datetime):
            info.expiration_date = expiration.date()
        elif isinstance(expiration, date):
            info.expiration_date = expiration

    # Registrar
    registrar = getattr(whois_data, "registrar", None)
    if registrar:
        if isinstance(registrar, list):
            registrar = registrar[0]
        info.registrar = str(registrar)

    # Registrant country
    country = getattr(whois_data, "country", None)
    if country:
        if isinstance(country, list):
            country = country[0]
        info.registrant_country = str(country)

    # Registrant organization
    org = getattr(whois_data, "org", None)
    if org:
        if isinstance(org, list):
            org = org[0]
        info.registrant_org = str(org)

    # Name servers
    ns = getattr(whois_data, "name_servers", None)
    if ns:
        if isinstance(ns, str):
            info.name_servers = [ns.lower()]
        elif isinstance(ns, list):
            info.name_servers = [str(n).lower() for n in ns]


async def get_domain_age_days(domain: str, timeout: int = 10) -> int | None:
    """Get the age of a domain in days.

    Args:
        domain: Domain name.
        timeout: Timeout for WHOIS lookup.

    Returns:
        Age in days, or None if unknown.
    """
    info = await get_domain_info(domain, timeout)
    return info.age_days


def is_suspicious_domain(
    info: DomainInfo,
    max_age_days: int = 30,
) -> bool:
    """Determine if a domain is suspicious based on various factors.

    Args:
        info: DomainInfo to evaluate.
        max_age_days: Threshold for "new" domains.

    Returns:
        True if the domain exhibits suspicious characteristics.
    """
    # New domains are suspicious
    if info.age_days is not None and info.age_days <= max_age_days:
        return True

    # Free hosting is suspicious for security-related content
    if info.is_free_hosting:
        return True

    # Suspicious TLDs
    if info.has_suspicious_tld:
        return True

    return False


def calculate_domain_risk_score(
    info: DomainInfo,
    max_age_days: int = 30,
) -> tuple[float, list[str]]:
    """Calculate a risk score for a domain.

    Args:
        info: DomainInfo to evaluate.
        max_age_days: Threshold for "new" domains.

    Returns:
        Tuple of (score 0-1, list of risk factors).
    """
    score = 0.0
    factors = []

    # Domain age factor
    if info.age_days is not None:
        if info.age_days <= 7:
            score += 0.4
            factors.append(f"Very new domain ({info.age_days} days old)")
        elif info.age_days <= max_age_days:
            score += 0.3
            factors.append(f"New domain ({info.age_days} days old)")
        elif info.age_days <= 90:
            score += 0.1
            factors.append(f"Relatively new domain ({info.age_days} days old)")
    else:
        # Unknown age is slightly suspicious
        score += 0.1
        factors.append("Domain age unknown")

    # Free hosting factor
    if info.is_free_hosting:
        score += 0.25
        factors.append("Free hosting platform")

    # Suspicious TLD factor
    if info.has_suspicious_tld:
        score += 0.2
        factors.append(f"Suspicious TLD ({get_tld(info.domain)})")

    # Privacy protection (often used by malicious domains)
    if info.registrant_org and "privacy" in info.registrant_org.lower():
        score += 0.1
        factors.append("WHOIS privacy protection")

    # Known spam registrars
    spam_registrars = ["namecheap", "dynadot", "namesilo", "porkbun"]
    if info.registrar:
        registrar_lower = info.registrar.lower()
        if any(r in registrar_lower for r in spam_registrars):
            score += 0.05
            factors.append(f"Budget registrar: {info.registrar}")

    # Cap at 1.0
    score = min(score, 1.0)

    return score, factors


async def get_dns_records(domain: str) -> dict[str, list[str]] | None:
    """Get DNS records for a domain.

    Args:
        domain: Domain to look up.

    Returns:
        Dictionary of record types to values, or None on error.
    """
    records: dict[str, list[str]] = {}

    try:
        loop = asyncio.get_event_loop()

        # A records
        try:
            a_records = await loop.run_in_executor(
                None, lambda: socket.gethostbyname_ex(domain)
            )
            records["A"] = a_records[2]
        except socket.gaierror:
            pass

        # Add more DNS lookups as needed (MX, TXT, etc.)
        # For now, just A records to keep it simple

    except Exception as e:
        logger.warning("DNS lookup failed", domain=domain, error=str(e))
        return None

    return records if records else None


def get_base_domain(domain: str) -> str:
    """Extract the base (registrable) domain from a full domain.

    For example:
    - "sub.example.com" -> "example.com"
    - "foo.bar.blogspot.com" -> "blogspot.com" (or the subdomain depending on use)

    This is a simplified version - for production, use tldextract.

    Args:
        domain: Full domain name.

    Returns:
        Base domain.
    """
    # Simple approach: take last two parts
    # This doesn't handle all edge cases (co.uk, etc.)
    parts = domain.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return domain


def domains_match(domain1: str, domain2: str) -> bool:
    """Check if two domains are effectively the same.

    Handles www prefix differences.

    Args:
        domain1: First domain.
        domain2: Second domain.

    Returns:
        True if the domains match.
    """
    d1 = domain1.lower()
    d2 = domain2.lower()

    # Remove www prefix
    if d1.startswith("www."):
        d1 = d1[4:]
    if d2.startswith("www."):
        d2 = d2[4:]

    return d1 == d2
