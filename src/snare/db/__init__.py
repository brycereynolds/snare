"""
Database module - SQLite storage layer.

Provides session management and database initialization for Snare.

Usage:
    from snare.db import get_session, init_db, get_db_path

    # Sync usage
    with get_session() as session:
        target = Target(url="https://example.com", domain="example.com")
        session.add(target)
        session.commit()

    # Async usage
    async with get_async_session() as session:
        result = await session.execute(select(Target))
        targets = result.scalars().all()
"""

import os
from contextlib import asynccontextmanager, contextmanager
from pathlib import Path
from typing import AsyncGenerator, Generator

import structlog
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session, sessionmaker

from snare.db.models import (
    Base,
    CanaryTest,
    CloakingReport,
    Confidence,
    Discovery,
    DiscoverySource,
    DomainIntel,
    Evidence,
    EvidenceType,
    FetchResult,
    IOC,
    IOCType,
    JavaScriptAnalysis,
    StaticAnalysis,
    Target,
    TargetStatus,
)

logger = structlog.get_logger()

__all__ = [
    # Session management
    "get_db_path",
    "get_engine",
    "get_session",
    "get_async_session",
    "init_db",
    # Models
    "Base",
    "Target",
    "Discovery",
    "DomainIntel",
    "FetchResult",
    "CloakingReport",
    "StaticAnalysis",
    "JavaScriptAnalysis",
    "CanaryTest",
    "IOC",
    "Evidence",
    # Enums
    "TargetStatus",
    "DiscoverySource",
    "IOCType",
    "Confidence",
    "EvidenceType",
]


# Default database path
DEFAULT_DB_PATH = Path("./data/snare.db")

# Module-level engine cache
_engine: Engine | None = None
_async_engine = None
_session_factory: sessionmaker[Session] | None = None
_async_session_factory: async_sessionmaker[AsyncSession] | None = None


def get_db_path() -> Path:
    """Get the database path from environment or default.

    Returns:
        Path to the SQLite database file.
    """
    env_path = os.environ.get("SNARE_DB_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_DB_PATH


def get_engine(db_path: Path | None = None) -> Engine:
    """Get or create the SQLAlchemy engine.

    Args:
        db_path: Optional path to database file. Uses default if not provided.

    Returns:
        SQLAlchemy Engine instance.
    """
    global _engine

    if _engine is not None:
        return _engine

    path = db_path or get_db_path()
    db_url = f"sqlite:///{path}"

    _engine = create_engine(
        db_url,
        echo=False,
        pool_pre_ping=True,
    )

    # Enable foreign keys for SQLite
    @event.listens_for(_engine, "connect")
    def set_sqlite_pragma(dbapi_connection, connection_record):
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    logger.debug("Database engine created", path=str(path))
    return _engine


def get_async_engine(db_path: Path | None = None):
    """Get or create the async SQLAlchemy engine.

    Args:
        db_path: Optional path to database file. Uses default if not provided.

    Returns:
        Async SQLAlchemy Engine instance.
    """
    global _async_engine

    if _async_engine is not None:
        return _async_engine

    path = db_path or get_db_path()
    db_url = f"sqlite+aiosqlite:///{path}"

    _async_engine = create_async_engine(
        db_url,
        echo=False,
    )

    logger.debug("Async database engine created", path=str(path))
    return _async_engine


@contextmanager
def get_session(db_path: Path | None = None) -> Generator[Session, None, None]:
    """Get a database session (sync).

    Args:
        db_path: Optional path to database file.

    Yields:
        SQLAlchemy Session instance.

    Example:
        with get_session() as session:
            targets = session.query(Target).all()
    """
    global _session_factory

    if _session_factory is None:
        engine = get_engine(db_path)
        _session_factory = sessionmaker(bind=engine, expire_on_commit=False)

    session = _session_factory()
    try:
        yield session
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


@asynccontextmanager
async def get_async_session(
    db_path: Path | None = None,
) -> AsyncGenerator[AsyncSession, None]:
    """Get a database session (async).

    Args:
        db_path: Optional path to database file.

    Yields:
        Async SQLAlchemy Session instance.

    Example:
        async with get_async_session() as session:
            result = await session.execute(select(Target))
            targets = result.scalars().all()
    """
    global _async_session_factory

    if _async_session_factory is None:
        engine = get_async_engine(db_path)
        _async_session_factory = async_sessionmaker(bind=engine, expire_on_commit=False)

    session = _async_session_factory()
    try:
        yield session
    except Exception:
        await session.rollback()
        raise
    finally:
        await session.close()


def init_db(db_path: Path | None = None) -> Path:
    """Initialize the database, creating tables if they don't exist.

    Args:
        db_path: Optional path to database file.

    Returns:
        Path to the initialized database.
    """
    path = db_path or get_db_path()

    # Ensure parent directory exists
    path.parent.mkdir(parents=True, exist_ok=True)

    # Create engine and tables
    engine = get_engine(path)
    Base.metadata.create_all(engine)

    logger.info("Database initialized", path=str(path))
    return path


def reset_engines() -> None:
    """Reset cached engines and session factories.

    Useful for testing or reinitializing with different settings.
    """
    global _engine, _async_engine, _session_factory, _async_session_factory

    if _engine is not None:
        _engine.dispose()
        _engine = None

    if _async_engine is not None:
        # Note: async engine disposal should be awaited in async context
        _async_engine = None

    _session_factory = None
    _async_session_factory = None

    logger.debug("Database engines reset")


def get_db_stats(db_path: Path | None = None) -> dict:
    """Get statistics about the database.

    Args:
        db_path: Optional path to database file.

    Returns:
        Dictionary with table counts and other stats.
    """
    path = db_path or get_db_path()

    if not path.exists():
        return {"initialized": False, "path": str(path)}

    stats = {
        "initialized": True,
        "path": str(path),
        "size_bytes": path.stat().st_size,
        "tables": {},
    }

    with get_session(path) as session:
        # Count rows in each table
        tables = [
            ("targets", Target),
            ("discoveries", Discovery),
            ("domain_intel", DomainIntel),
            ("fetch_results", FetchResult),
            ("cloaking_reports", CloakingReport),
            ("static_analysis", StaticAnalysis),
            ("javascript_analysis", JavaScriptAnalysis),
            ("canary_tests", CanaryTest),
            ("iocs", IOC),
            ("evidence", Evidence),
        ]

        for name, model in tables:
            count = session.query(model).count()
            stats["tables"][name] = count

        # Get status breakdown for targets
        status_counts = {}
        for status in TargetStatus:
            count = session.query(Target).filter(Target.status == status.value).count()
            if count > 0:
                status_counts[status.value] = count
        stats["target_status"] = status_counts

        # Get injection detection stats from canary tests
        injection_detected = (
            session.query(CanaryTest).filter(CanaryTest.injection_detected == True).count()
        )
        injection_clean = (
            session.query(CanaryTest).filter(CanaryTest.injection_detected == False).count()
        )
        stats["canary_results"] = {
            "injection_detected": injection_detected,
            "clean": injection_clean,
        }

    return stats
