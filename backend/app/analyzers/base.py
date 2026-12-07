"""Shared data structures returned by deterministic security analyzers."""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from app.schemas.common import CheckStatus, Severity


@dataclass
class EvidenceDraft:
    evidence_type: str
    source: str
    observed_value: str
    raw_payload: Dict[str, Any] = field(default_factory=dict)


@dataclass
class FindingDraft:
    module_name: str
    rule_id: str
    title: str
    severity: Severity
    status: CheckStatus
    expected_config: str
    technical_explanation: str
    recommended_remediation: str
    deduction: float = 0.0
    evidences: List[EvidenceDraft] = field(default_factory=list)


@dataclass
class CertificateDraft:
    source_type: str
    subject: str
    issuer: str
    serial_number: Optional[str] = None
    san_list: List[str] = field(default_factory=list)
    key_algorithm: str = "Unknown"
    key_size: Optional[int] = None
    ecc_curve: Optional[str] = None
    signature_algorithm: Optional[str] = None
    hash_algorithm: Optional[str] = None
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    is_expired: bool = False
    is_self_signed: bool = False
    chain_valid: Optional[bool] = None
    hostname_match: Optional[bool] = None
    weak_crypto_flags: List[str] = field(default_factory=list)
    fingerprint_sha256: Optional[str] = None
    raw_metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ModuleAssessmentDraft:
    module_name: str
    check_status: CheckStatus
    summary: str
    raw_score: Optional[float]
    findings: List[FindingDraft] = field(default_factory=list)
    certificates: List[CertificateDraft] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    limitations: List[str] = field(default_factory=list)
