
from datetime import datetime, timezone



from sqlalchemy import (
    Column,
    Integer,
    String,
    Text,
    DateTime,
    Float,
    Boolean,
    ForeignKey,
    JSON,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from backend.database.database import Base


def utc_now():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False)
    role = Column(String(20), default="staff", nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)


class Verdict(Base):
    __tablename__ = "verdicts"

    id = Column(Integer, primary_key=True, index=True)
    url = Column(Text, nullable=False)
    domain = Column(String(255), index=True)
    verdict = Column(String(20), nullable=False)
    phishing_probability = Column(Float, nullable=False)
    explanations = Column(JSON, nullable=False)
    scanned_at = Column(DateTime(timezone=True), default=utc_now)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True)
    model_version = Column(String(50), nullable=True)

    user = relationship("User")


class DomainList(Base):
    __tablename__ = "domain_lists"

    id = Column(Integer, primary_key=True, index=True)
    domain = Column(String(255), nullable=False, index=True)
    list_type = Column(String(20), nullable=False)
    added_at = Column(DateTime(timezone=True), default=utc_now)
    added_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    __table_args__ = (
        UniqueConstraint("domain", "list_type", name="uq_domain_list_type"),
    )


class FalsePositiveReport(Base):
    __tablename__ = "false_positive_reports"

    id = Column(Integer, primary_key=True, index=True)
    verdict_id = Column(Integer, ForeignKey("verdicts.id"), nullable=False)
    reported_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    reason = Column(Text, nullable=False)
    status = Column(String(20), default="pending", nullable=False)
    reported_at = Column(DateTime(timezone=True), default=utc_now)

    verdict = relationship("Verdict")
    reporter = relationship("User")


class ModelVersion(Base):
    __tablename__ = "model_versions"

    id = Column(Integer, primary_key=True, index=True)
    version = Column(String(50), unique=True, nullable=False)
    algorithm = Column(String(100), nullable=False)
    accuracy = Column(Float)
    precision = Column(Float)
    recall = Column(Float)
    f1_score = Column(Float)
    metrics = Column(JSON)
    is_active = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), default=utc_now)
