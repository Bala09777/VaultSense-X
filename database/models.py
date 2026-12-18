"""
VaultSense X - Core Security Database Models
Schema Version 1
"""

from sqlalchemy import (
    Column, Integer, String, DateTime,
    ForeignKey, UniqueConstraint,
    CheckConstraint, Enum, func
)

from database.connection import Base


def choice(*values, default=None):
    return Column(
        Enum(
            *values,
            native_enum=False,
            create_constraint=True,
            validate_strings=True
        ),
        nullable=False,
        server_default=default
    )


class Record:
    id = Column(Integer, primary_key=True)
    created_at = Column(
        DateTime,
        nullable=False,
        server_default=func.current_timestamp()
    )


class Endpoint(Record, Base):
    __tablename__ = "endpoints"

    device_key = Column(String, unique=True, nullable=False)
    hostname = Column(String, nullable=False)
    operating_system = Column(String)
    last_seen = Column(DateTime)

    status = choice(
        "ONLINE", "OFFLINE", "UNKNOWN",
        default="UNKNOWN"
    )


class ProtectedFile(Record, Base):
    __tablename__ = "protected_files"

    endpoint_id = Column(
        Integer,
        ForeignKey("endpoints.id", ondelete="RESTRICT"),
        nullable=False,
        index=True
    )

    file_path = Column(String, nullable=False)
    file_size = Column(Integer)
    sha256 = Column(String(64), index=True)
    last_scanned = Column(DateTime)

    classification = choice(
        "UNCLASSIFIED",
        "PUBLIC",
        "INTERNAL",
        "CONFIDENTIAL",
        "RESTRICTED",
        default="UNCLASSIFIED"
    )

    __table_args__ = (
        UniqueConstraint("endpoint_id", "file_path"),
        CheckConstraint("file_size IS NULL OR file_size >= 0"),
        CheckConstraint(
            "sha256 IS NULL OR "
            "(length(sha256) = 64 AND "
            "sha256 NOT GLOB '*[^0-9a-fA-F]*')"
        ),
    )


class FileEvent(Record, Base):
    __tablename__ = "file_events"

    file_id = Column(
        Integer,
        ForeignKey("protected_files.id", ondelete="RESTRICT"),
        nullable=False,
        index=True
    )

    event_type = choice(
        "CREATED",
        "MODIFIED",
        "DELETED",
        "MOVED",
        "SCANNED",
        "ACCESSED"
    )

    source_path = Column(String, nullable=False)
    destination_path = Column(String)
    actor = Column(String)

    data_source = choice(
        "LIVE",
        "SANDBOX",
        "SIMULATED"
    )

    observed_at = Column(
        DateTime,
        nullable=False,
        index=True,
        server_default=func.current_timestamp()
    )


class SecurityAlert(Record, Base):
    __tablename__ = "security_alerts"

    event_id = Column(
        Integer,
        ForeignKey("file_events.id", ondelete="RESTRICT"),
        nullable=False,
        index=True
    )

    rule_id = Column(String, nullable=False)
    title = Column(String, nullable=False)
    description = Column(String)

    severity = choice(
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL"
    )

    risk_score = Column(Integer)

    status = choice(
        "OPEN",
        "INVESTIGATING",
        "RESOLVED",
        "DISMISSED",
        default="OPEN"
    )

    __table_args__ = (
        UniqueConstraint("event_id", "rule_id"),
        CheckConstraint(
            "risk_score IS NULL OR "
            "risk_score BETWEEN 0 AND 100"
        ),
    )


class AuditLog(Record, Base):
    __tablename__ = "audit_logs"

    actor = Column(String, nullable=False)
    action = Column(String, nullable=False)
    target = Column(String)

    result = choice(
        "SUCCESS",
        "FAILED",
        "DENIED"
    )
