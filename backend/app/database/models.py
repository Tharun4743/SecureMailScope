"""ORM models representing SecureMailScope security assessment entities."""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database.connection import Base


def _uuid() -> str:
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("role IN ('Admin', 'Analyst', 'Viewer')", name="ck_users_role"),
    )

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    full_name: Mapped[str] = mapped_column(String(160), nullable=False)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(String(32), nullable=False, default="Analyst", index=True)
    is_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    token_version: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    otp_code_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    otp_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    otp_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reset_token_hash: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    reset_token_expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)


class Domain(Base):
    __tablename__ = "domains"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    domain_name: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    created_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    last_scanned_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    latest_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    total_scans: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow)

    scans: Mapped[List["ScanRecord"]] = relationship("ScanRecord", back_populates="domain", cascade="all, delete-orphan")


class ScanRecord(Base):
    __tablename__ = "scan_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    domain_id: Mapped[str] = mapped_column(String(36), ForeignKey("domains.id", ondelete="CASCADE"), nullable=False, index=True)
    initiated_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="PENDING")
    overall_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    risk_level: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    dkim_selectors: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    modules_status: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    limitations: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow, index=True)

    domain: Mapped["Domain"] = relationship("Domain", back_populates="scans")
    assessments: Mapped[List["AssessmentResult"]] = relationship("AssessmentResult", back_populates="scan", cascade="all, delete-orphan")
    findings: Mapped[List["SecurityFinding"]] = relationship("SecurityFinding", back_populates="scan", cascade="all, delete-orphan")
    evidences: Mapped[List["EvidenceRecord"]] = relationship("EvidenceRecord", back_populates="scan", cascade="all, delete-orphan")
    ai_recommendations: Mapped[List["AIRecommendation"]] = relationship("AIRecommendation", back_populates="scan", cascade="all, delete-orphan")
    certificates: Mapped[List["CertificateRecord"]] = relationship("CertificateRecord", back_populates="scan", cascade="all, delete-orphan")
    reports: Mapped[List["ReportRecord"]] = relationship("ReportRecord", back_populates="scan", cascade="all, delete-orphan")


class AssessmentResult(Base):
    __tablename__ = "assessment_results"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), nullable=False, index=True)
    module_name: Mapped[str] = mapped_column(String(64), nullable=False)
    category_weight: Mapped[float] = mapped_column(Float, nullable=False)
    raw_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    weighted_score: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    check_status: Mapped[str] = mapped_column(String(24), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    metadata_json: Mapped[Dict[str, Any]] = mapped_column("metadata", JSON, nullable=False, default=dict)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    scan: Mapped["ScanRecord"] = relationship("ScanRecord", back_populates="assessments")
    findings: Mapped[List["SecurityFinding"]] = relationship("SecurityFinding", back_populates="assessment")


class SecurityFinding(Base):
    __tablename__ = "security_findings"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), nullable=False, index=True)
    assessment_result_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("assessment_results.id", ondelete="SET NULL"), nullable=True)
    module_name: Mapped[str] = mapped_column(String(64), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(96), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    expected_config: Mapped[str] = mapped_column(Text, nullable=False)
    technical_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_remediation: Mapped[str] = mapped_column(Text, nullable=False)
    deduction: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    assessed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    scan: Mapped["ScanRecord"] = relationship("ScanRecord", back_populates="findings")
    assessment: Mapped[Optional["AssessmentResult"]] = relationship("AssessmentResult", back_populates="findings")
    evidences: Mapped[List["EvidenceRecord"]] = relationship("EvidenceRecord", back_populates="finding", cascade="all, delete-orphan")


class EvidenceRecord(Base):
    __tablename__ = "evidence_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("security_findings.id", ondelete="CASCADE"), nullable=True, index=True)
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str] = mapped_column(String(255), nullable=False)
    observed_value: Mapped[str] = mapped_column(Text, nullable=False)
    raw_payload: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    scan: Mapped["ScanRecord"] = relationship("ScanRecord", back_populates="evidences")
    finding: Mapped[Optional["SecurityFinding"]] = relationship("SecurityFinding", back_populates="evidences")


class AIRecommendation(Base):
    __tablename__ = "ai_recommendations"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), nullable=False, index=True)
    finding_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("security_findings.id", ondelete="SET NULL"), nullable=True)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    is_fallback: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    executive_summary: Mapped[str] = mapped_column(Text, nullable=False)
    priority_rank: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    risk_priority: Mapped[str] = mapped_column(String(32), nullable=False)
    vulnerability_explanation: Mapped[str] = mapped_column(Text, nullable=False)
    security_impact: Mapped[str] = mapped_column(Text, nullable=False)
    recommended_fix: Mapped[str] = mapped_column(Text, nullable=False)
    config_guidance: Mapped[str] = mapped_column(Text, nullable=False)
    historical_comparison: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    referenced_finding_ids: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    scan: Mapped["ScanRecord"] = relationship("ScanRecord", back_populates="ai_recommendations")


class CertificateRecord(Base):
    __tablename__ = "certificates"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), nullable=True, index=True)
    domain_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("domains.id", ondelete="SET NULL"), nullable=True)
    uploaded_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    subject: Mapped[str] = mapped_column(Text, nullable=False)
    issuer: Mapped[str] = mapped_column(Text, nullable=False)
    serial_number: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    san_list: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    key_algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    key_size: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    ecc_curve: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    signature_algorithm: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    hash_algorithm: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    not_before: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    not_after: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    is_expired: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    is_self_signed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    chain_valid: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    hostname_match: Mapped[Optional[bool]] = mapped_column(Boolean, nullable=True)
    weak_crypto_flags: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    fingerprint_sha256: Mapped[Optional[str]] = mapped_column(String(128), nullable=True, index=True)
    raw_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    scan: Mapped[Optional["ScanRecord"]] = relationship("ScanRecord", back_populates="certificates")


class ReportRecord(Base):
    __tablename__ = "report_records"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=_uuid)
    scan_id: Mapped[str] = mapped_column(String(36), ForeignKey("scan_records.id", ondelete="CASCADE"), nullable=False, index=True)
    generated_by: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    report_format: Mapped[str] = mapped_column(String(16), nullable=False)
    file_name: Mapped[str] = mapped_column(String(255), nullable=False)
    checksum_sha256: Mapped[str] = mapped_column(String(128), nullable=False)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=_utcnow)

    scan: Mapped["ScanRecord"] = relationship("ScanRecord", back_populates="reports")
