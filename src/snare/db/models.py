"""
SQLAlchemy ORM models for Snare database.

These models map to the schema defined in schema.sql.
"""

from datetime import datetime
from enum import Enum
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base class for all ORM models."""

    pass


class TargetStatus(str, Enum):
    """Status of a target URL investigation."""

    PENDING = "pending"
    CLEAN = "clean"
    SUSPICIOUS = "suspicious"
    CONFIRMED = "confirmed"


class DiscoverySource(str, Enum):
    """How a target was discovered."""

    SEARCH = "search"
    MCP = "mcp"
    FEED = "feed"
    MANUAL = "manual"


class IOCType(str, Enum):
    """Types of indicators of compromise."""

    DOMAIN = "domain"
    URL = "url"
    HASH = "hash"
    PATTERN = "pattern"
    IP = "ip"


class Confidence(str, Enum):
    """Confidence levels for findings."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class EvidenceType(str, Enum):
    """Types of stored evidence."""

    HTML = "html"
    JAVASCRIPT = "javascript"
    SCREENSHOT = "screenshot"
    HEADERS = "headers"


class Target(Base):
    """A URL being investigated for prompt injection attacks."""

    __tablename__ = "targets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    url: Mapped[str] = mapped_column(Text, unique=True, nullable=False)
    domain: Mapped[str] = mapped_column(Text, nullable=False, index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_checked: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(
        String(20), default=TargetStatus.PENDING.value, index=True
    )
    threat_score: Mapped[float] = mapped_column(Float, default=0.0)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Relationships
    discoveries: Mapped[list["Discovery"]] = relationship(back_populates="target")
    domain_intel: Mapped[list["DomainIntel"]] = relationship(back_populates="target")
    fetch_results: Mapped[list["FetchResult"]] = relationship(back_populates="target")
    cloaking_reports: Mapped[list["CloakingReport"]] = relationship(back_populates="target")
    static_analyses: Mapped[list["StaticAnalysis"]] = relationship(back_populates="target")
    javascript_analyses: Mapped[list["JavaScriptAnalysis"]] = relationship(back_populates="target")
    canary_tests: Mapped[list["CanaryTest"]] = relationship(back_populates="target")
    evidence: Mapped[list["Evidence"]] = relationship(back_populates="target")

    __table_args__ = (Index("idx_targets_threat_score", threat_score.desc()),)


class Discovery(Base):
    """Record of how a target was discovered."""

    __tablename__ = "discoveries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    source: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    query: Mapped[str | None] = mapped_column(Text, nullable=True)
    rank: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    discovered_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="discoveries")


class DomainIntel(Base):
    """Domain intelligence (WHOIS, DNS, SSL info)."""

    __tablename__ = "domain_intel"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    domain: Mapped[str] = mapped_column(Text, nullable=False)
    created_date: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    registrar: Mapped[str | None] = mapped_column(Text, nullable=True)
    registrant_country: Mapped[str | None] = mapped_column(String(10), nullable=True)
    hosting_provider: Mapped[str | None] = mapped_column(Text, nullable=True)
    ssl_issuer: Mapped[str | None] = mapped_column(Text, nullable=True)
    ssl_valid_from: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    dns_records: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="domain_intel")


class FetchResult(Base):
    """Result of fetching a URL with specific parameters."""

    __tablename__ = "fetch_results"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    user_agent: Mapped[str | None] = mapped_column(Text, nullable=True)
    referrer: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetch_strategy: Mapped[str | None] = mapped_column(String(50), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    content_length: Mapped[int | None] = mapped_column(Integer, nullable=True)
    headers: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    timing_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    screenshot_path: Mapped[str | None] = mapped_column(Text, nullable=True)
    fetched_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="fetch_results")


class CloakingReport(Base):
    """Analysis of whether a target uses cloaking."""

    __tablename__ = "cloaking_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    is_cloaking: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    cluster_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    triggers: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    ai_specific: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    similarity_matrix: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="cloaking_reports")


class StaticAnalysis(Base):
    """Static analysis results for injection patterns."""

    __tablename__ = "static_analysis"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    injection_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    score_breakdown: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    evidence: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    hidden_text_found: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    hiding_techniques: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="static_analyses")


class JavaScriptAnalysis(Base):
    """JavaScript-specific analysis results."""

    __tablename__ = "javascript_analysis"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    external_scripts: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    obfuscation_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    obfuscation_indicators: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    api_calls: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    eval_usage: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    known_malware_matches: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    analyzed_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="javascript_analyses")


class CanaryTest(Base):
    """Results of behavioral testing against AI canary agents."""

    __tablename__ = "canary_tests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    agent_type: Mapped[str | None] = mapped_column(String(20), nullable=True)
    baseline_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    behavioral_drift_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    drift_breakdown: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    proposed_actions: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    safety_concerns: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    injection_detected: Mapped[bool | None] = mapped_column(Boolean, nullable=True, index=True)
    raw_responses: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    tested_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="canary_tests")

    __table_args__ = (Index("idx_canary_injection", injection_detected),)


class IOC(Base):
    """Indicator of compromise extracted from analysis."""

    __tablename__ = "iocs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    context: Mapped[str | None] = mapped_column(Text, nullable=True)
    confidence: Mapped[str | None] = mapped_column(String(10), nullable=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    target_ids: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)

    __table_args__ = (
        UniqueConstraint("type", "value", name="uq_ioc_type_value"),
        Index("idx_iocs_type_value", "type", "value"),
    )


class Evidence(Base):
    """Stored evidence files (HTML, screenshots, etc.)."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    target_id: Mapped[int] = mapped_column(ForeignKey("targets.id"), nullable=False)
    type: Mapped[str] = mapped_column(String(20), nullable=False)
    filename: Mapped[str] = mapped_column(Text, nullable=False)
    filepath: Mapped[str] = mapped_column(Text, nullable=False)
    content_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    captured_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    # Relationships
    target: Mapped["Target"] = relationship(back_populates="evidence")
