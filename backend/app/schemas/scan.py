"""Schemas for domain scanning, findings, evidence, dashboard, and history."""

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.common import CheckStatus, ScanStatus, Severity


class ScanCreateRequest(BaseModel):
    domain: str = Field(..., min_length=3, max_length=255, description="Email domain to assess")
    dkim_selectors: List[str] = Field(
        default_factory=list,
        max_length=20,
        description="Optional custom DKIM selectors to probe",
    )
    authorized_confirmation: bool = Field(
        default=True,
        description="Confirmation that scanning the target domain is authorized",
    )
    run_ai_analysis: bool = Field(
        default=True,
        description="Whether to run AI interpretation automatically after deterministic scan",
    )


class EvidenceOut(BaseModel):
    id: str
    evidence_type: str
    source: str
    observed_value: str
    raw_payload: Dict[str, Any] = Field(default_factory=dict)
    collected_at: datetime


class FindingOut(BaseModel):
    id: str
    scan_id: str
    module_name: str
    rule_id: str
    title: str
    severity: Severity
    status: CheckStatus
    expected_config: str
    technical_explanation: str
    recommended_remediation: str
    deduction: float
    assessed_at: datetime
    evidences: List[EvidenceOut] = Field(default_factory=list)


class AssessmentResultOut(BaseModel):
    id: str
    module_name: str
    category_weight: float
    raw_score: Optional[float] = None
    weighted_score: Optional[float] = None
    check_status: CheckStatus
    summary: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    assessed_at: datetime


class CertificateSummaryOut(BaseModel):
    id: str
    source_type: str
    subject: str
    issuer: str
    serial_number: Optional[str] = None
    san_list: List[str] = Field(default_factory=list)
    key_algorithm: str
    key_size: Optional[int] = None
    ecc_curve: Optional[str] = None
    signature_algorithm: Optional[str] = None
    hash_algorithm: Optional[str] = None
    not_before: Optional[datetime] = None
    not_after: Optional[datetime] = None
    is_expired: bool
    is_self_signed: bool
    chain_valid: Optional[bool] = None
    hostname_match: Optional[bool] = None
    weak_crypto_flags: List[str] = Field(default_factory=list)
    fingerprint_sha256: Optional[str] = None
    raw_metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime


class ScanSummaryOut(BaseModel):
    id: str
    domain: str
    status: ScanStatus
    overall_score: Optional[float] = None
    risk_level: Optional[str] = None
    dkim_selectors: List[str] = Field(default_factory=list)
    modules_status: Dict[str, str] = Field(default_factory=dict)
    limitations: List[str] = Field(default_factory=list)
    error_message: Optional[str] = None
    started_at: datetime
    completed_at: Optional[datetime] = None
    created_at: datetime


class ScanDetailOut(ScanSummaryOut):
    assessments: List[AssessmentResultOut] = Field(default_factory=list)
    findings: List[FindingOut] = Field(default_factory=list)
    certificates: List[CertificateSummaryOut] = Field(default_factory=list)
    finding_counts: Dict[str, int] = Field(default_factory=dict)
    scoring_methodology: Dict[str, Any] = Field(default_factory=dict)
    compliance_matrix: List[Dict[str, Any]] = Field(default_factory=list)
    risk_explainability: Dict[str, Any] = Field(default_factory=dict)
    pcap_sessions: List[Dict[str, Any]] = Field(default_factory=list)


class DomainResultsOut(BaseModel):
    domain: str
    total_scans: int
    latest_score: Optional[float] = None
    last_scanned_at: Optional[datetime] = None
    latest_scan: Optional[ScanDetailOut] = None
    history: List[ScanSummaryOut] = Field(default_factory=list)


class SeverityDistributionItem(BaseModel):
    severity: str
    count: int


class CategoryBreakdownItem(BaseModel):
    module: str
    average_score: Optional[float] = None
    tested_count: int = 0
    weight_percent: float


class TrendPoint(BaseModel):
    date: str
    domain: str
    score: float
    scan_id: str


class DashboardOut(BaseModel):
    overall_posture_score: Optional[float] = None
    total_domains_assessed: int
    total_scans_completed: int
    vulnerability_distribution: List[SeverityDistributionItem]
    critical_and_high_findings: List[FindingOut]
    recent_assessments: List[ScanSummaryOut]
    category_breakdown: List[CategoryBreakdownItem]
    historical_trends: List[TrendPoint]


class HistoryItemOut(BaseModel):
    scan_id: str
    domain: str
    status: str
    overall_score: Optional[float] = None
    previous_score: Optional[float] = None
    score_delta: Optional[float] = None
    risk_level: Optional[str] = None
    finding_counts: Dict[str, int] = Field(default_factory=dict)
    vulnerability_delta: Optional[int] = None
    started_at: datetime
    completed_at: Optional[datetime] = None


class HistoryOut(BaseModel):
    total: int
    items: List[HistoryItemOut]
