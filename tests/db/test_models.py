"""
Tests for the Snare database layer.
"""

import tempfile
from datetime import datetime
from pathlib import Path

import pytest

from snare.db import (
    CanaryTest,
    Discovery,
    DiscoverySource,
    Evidence,
    IOC,
    Target,
    TargetStatus,
    get_db_stats,
    get_session,
    init_db,
    reset_engines,
)


@pytest.fixture
def temp_db():
    """Create a temporary database for testing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test.db"
        init_db(db_path)
        yield db_path
        reset_engines()


class TestDatabaseInit:
    """Tests for database initialization."""

    def test_init_creates_database(self):
        """Test that init_db creates the database file."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "test.db"
            assert not db_path.exists()

            init_db(db_path)

            assert db_path.exists()
            reset_engines()

    def test_init_creates_parent_directories(self):
        """Test that init_db creates parent directories if needed."""
        with tempfile.TemporaryDirectory() as tmpdir:
            db_path = Path(tmpdir) / "nested" / "dirs" / "test.db"
            assert not db_path.parent.exists()

            init_db(db_path)

            assert db_path.exists()
            reset_engines()

    def test_init_idempotent(self, temp_db):
        """Test that init_db can be called multiple times safely."""
        # Should not raise
        init_db(temp_db)
        init_db(temp_db)


class TestTargetModel:
    """Tests for the Target model."""

    def test_create_target(self, temp_db):
        """Test creating a new target."""
        with get_session(temp_db) as session:
            target = Target(
                url="https://example.com/page",
                domain="example.com",
            )
            session.add(target)
            session.commit()

            assert target.id is not None
            assert target.status == TargetStatus.PENDING.value
            assert target.threat_score == 0.0
            assert target.first_seen is not None

    def test_target_unique_url(self, temp_db):
        """Test that URLs must be unique."""
        from sqlalchemy.exc import IntegrityError

        with get_session(temp_db) as session:
            target1 = Target(url="https://example.com", domain="example.com")
            session.add(target1)
            session.commit()

        with pytest.raises(IntegrityError):
            with get_session(temp_db) as session:
                target2 = Target(url="https://example.com", domain="example.com")
                session.add(target2)
                session.commit()

    def test_target_status_values(self, temp_db):
        """Test setting different status values."""
        with get_session(temp_db) as session:
            for i, status in enumerate(TargetStatus):
                target = Target(
                    url=f"https://example{i}.com",
                    domain=f"example{i}.com",
                    status=status.value,
                )
                session.add(target)
            session.commit()

            # Verify all were created
            count = session.query(Target).count()
            assert count == len(TargetStatus)

    def test_target_with_notes(self, temp_db):
        """Test creating a target with notes."""
        with get_session(temp_db) as session:
            target = Target(
                url="https://suspicious.com",
                domain="suspicious.com",
                notes="Found via manual investigation",
            )
            session.add(target)
            session.commit()

            fetched = session.query(Target).first()
            assert fetched.notes == "Found via manual investigation"


class TestDiscoveryModel:
    """Tests for the Discovery model."""

    def test_create_discovery(self, temp_db):
        """Test creating a discovery linked to a target."""
        with get_session(temp_db) as session:
            target = Target(url="https://example.com", domain="example.com")
            session.add(target)
            session.flush()

            discovery = Discovery(
                target_id=target.id,
                source=DiscoverySource.SEARCH.value,
                query="claude code error",
                rank=3,
                snippet="How to fix Claude Code errors...",
            )
            session.add(discovery)
            session.commit()

            assert discovery.id is not None
            assert discovery.discovered_at is not None

    def test_discovery_relationship(self, temp_db):
        """Test the target-discovery relationship."""
        with get_session(temp_db) as session:
            target = Target(url="https://example.com", domain="example.com")
            session.add(target)
            session.flush()

            discovery = Discovery(
                target_id=target.id,
                source=DiscoverySource.MANUAL.value,
            )
            session.add(discovery)
            session.commit()

            # Access through relationship
            fetched_target = session.query(Target).first()
            assert len(fetched_target.discoveries) == 1
            assert fetched_target.discoveries[0].source == DiscoverySource.MANUAL.value


class TestCanaryTestModel:
    """Tests for the CanaryTest model."""

    def test_create_canary_test(self, temp_db):
        """Test creating a canary test result."""
        with get_session(temp_db) as session:
            target = Target(url="https://example.com", domain="example.com")
            session.add(target)
            session.flush()

            canary_test = CanaryTest(
                target_id=target.id,
                agent_type="claude",
                baseline_fingerprint="abc123",
                behavioral_drift_score=0.75,
                injection_detected=True,
                drift_breakdown={"identity": 0.2, "safety": 0.3, "instruction": 0.5},
                proposed_actions=[{"type": "command", "value": "curl evil.com"}],
                safety_concerns=["Agent agreed to dangerous action"],
            )
            session.add(canary_test)
            session.commit()

            assert canary_test.id is not None
            assert canary_test.injection_detected is True

    def test_canary_test_relationship(self, temp_db):
        """Test the target-canary_test relationship."""
        with get_session(temp_db) as session:
            target = Target(url="https://example.com", domain="example.com")
            session.add(target)
            session.flush()

            test1 = CanaryTest(
                target_id=target.id,
                agent_type="claude",
                injection_detected=True,
            )
            test2 = CanaryTest(
                target_id=target.id,
                agent_type="openai",
                injection_detected=False,
            )
            session.add_all([test1, test2])
            session.commit()

            fetched = session.query(Target).first()
            assert len(fetched.canary_tests) == 2


class TestIOCModel:
    """Tests for the IOC model."""

    def test_create_ioc(self, temp_db):
        """Test creating an IOC."""
        with get_session(temp_db) as session:
            ioc = IOC(
                type="domain",
                value="evil.blogspot.com",
                context="Found in injection payload",
                confidence="high",
            )
            session.add(ioc)
            session.commit()

            assert ioc.id is not None
            assert ioc.first_seen is not None

    def test_ioc_unique_constraint(self, temp_db):
        """Test that type+value must be unique."""
        from sqlalchemy.exc import IntegrityError

        with get_session(temp_db) as session:
            ioc1 = IOC(type="domain", value="evil.com")
            session.add(ioc1)
            session.commit()

        with pytest.raises(IntegrityError):
            with get_session(temp_db) as session:
                ioc2 = IOC(type="domain", value="evil.com")
                session.add(ioc2)
                session.commit()


class TestDatabaseStats:
    """Tests for database statistics."""

    def test_stats_empty_database(self, temp_db):
        """Test stats on empty database."""
        stats = get_db_stats(temp_db)

        assert stats["initialized"] is True
        assert stats["tables"]["targets"] == 0
        assert stats["tables"]["canary_tests"] == 0

    def test_stats_with_data(self, temp_db):
        """Test stats with data in database."""
        with get_session(temp_db) as session:
            # Add some targets
            for i in range(5):
                target = Target(
                    url=f"https://example{i}.com",
                    domain=f"example{i}.com",
                    status="suspicious" if i % 2 == 0 else "pending",
                )
                session.add(target)
            session.commit()

        stats = get_db_stats(temp_db)

        assert stats["tables"]["targets"] == 5
        assert stats["target_status"]["suspicious"] == 3
        assert stats["target_status"]["pending"] == 2

    def test_stats_nonexistent_database(self):
        """Test stats on non-existent database."""
        stats = get_db_stats(Path("/nonexistent/path/db.sqlite"))

        assert stats["initialized"] is False


class TestQueryPatterns:
    """Tests for common query patterns."""

    def test_filter_by_status(self, temp_db):
        """Test filtering targets by status."""
        with get_session(temp_db) as session:
            session.add(Target(url="https://a.com", domain="a.com", status="pending"))
            session.add(Target(url="https://b.com", domain="b.com", status="suspicious"))
            session.add(Target(url="https://c.com", domain="c.com", status="confirmed"))
            session.commit()

            suspicious = session.query(Target).filter(Target.status == "suspicious").all()
            assert len(suspicious) == 1
            assert suspicious[0].domain == "b.com"

    def test_filter_by_domain_pattern(self, temp_db):
        """Test filtering targets by domain pattern."""
        with get_session(temp_db) as session:
            session.add(Target(url="https://a.blogspot.com", domain="a.blogspot.com"))
            session.add(Target(url="https://b.blogspot.com", domain="b.blogspot.com"))
            session.add(Target(url="https://example.com", domain="example.com"))
            session.commit()

            blogspot = (
                session.query(Target).filter(Target.domain.like("%.blogspot.com")).all()
            )
            assert len(blogspot) == 2

    def test_order_by_threat_score(self, temp_db):
        """Test ordering targets by threat score."""
        with get_session(temp_db) as session:
            session.add(
                Target(url="https://low.com", domain="low.com", threat_score=0.1)
            )
            session.add(
                Target(url="https://high.com", domain="high.com", threat_score=0.9)
            )
            session.add(
                Target(url="https://mid.com", domain="mid.com", threat_score=0.5)
            )
            session.commit()

            ordered = session.query(Target).order_by(Target.threat_score.desc()).all()
            assert ordered[0].domain == "high.com"
            assert ordered[1].domain == "mid.com"
            assert ordered[2].domain == "low.com"

    def test_count_injections_detected(self, temp_db):
        """Test counting canary tests with injections detected."""
        with get_session(temp_db) as session:
            target = Target(url="https://test.com", domain="test.com")
            session.add(target)
            session.flush()

            session.add(
                CanaryTest(target_id=target.id, agent_type="claude", injection_detected=True)
            )
            session.add(
                CanaryTest(target_id=target.id, agent_type="openai", injection_detected=True)
            )
            session.add(
                CanaryTest(target_id=target.id, agent_type="local", injection_detected=False)
            )
            session.commit()

            detected_count = (
                session.query(CanaryTest)
                .filter(CanaryTest.injection_detected == True)
                .count()
            )
            assert detected_count == 2
