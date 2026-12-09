"""ORM-to-Pydantic serialization helpers for API responses."""

from typing import Dict

from app.database.models import CertificateRecord, ScanRecord, SecurityFinding
from app.engines.scoring_engine import DOCUMENTED_SCORING_RULES
from app.schemas.common import CheckStatus, ScanStatus, Severity
from app.schemas.scan import (
    AssessmentResultOut,
    CertificateSummaryOut,
    EvidenceOut,
    FindingOut,
    ScanDetailOut,
    ScanSummaryOut,
)


def serialize_finding(f: SecurityFinding) -> FindingOut:
    return FindingOut(
        id=f.id,
        scan_id=f.scan_id,
        module_name=f.module_name,
        rule_id=f.rule_id,
        title=f.title,
        severity=Severity(f.severity),
        status=CheckStatus(f.status),
        expected_config=f.expected_config,
        technical_explanation=f.technical_explanation,
        recommended_remediation=f.recommended_remediation,
        deduction=f.deduction,
        assessed_at=f.assessed_at,
        evidences=[
            EvidenceOut(
                id=e.id,
                evidence_type=e.evidence_type,
                source=e.source,
                observed_value=e.observed_value,
                raw_payload=e.raw_payload or {},
                collected_at=e.collected_at,
            )
            for e in f.evidences
        ],
    )


def serialize_certificate(c: CertificateRecord) -> CertificateSummaryOut:
    return CertificateSummaryOut(
        id=c.id,
        source_type=c.source_type,
        subject=c.subject,
        issuer=c.issuer,
        serial_number=c.serial_number,
        san_list=c.san_list or [],
        key_algorithm=c.key_algorithm,
        key_size=c.key_size,
        ecc_curve=c.ecc_curve,
        signature_algorithm=c.signature_algorithm,
        hash_algorithm=c.hash_algorithm,
        not_before=c.not_before,
        not_after=c.not_after,
        is_expired=c.is_expired,
        is_self_signed=c.is_self_signed,
        chain_valid=c.chain_valid,
        hostname_match=c.hostname_match,
        weak_crypto_flags=c.weak_crypto_flags or [],
        fingerprint_sha256=c.fingerprint_sha256,
        raw_metadata=c.raw_metadata or {},
        created_at=c.created_at,
    )


def compute_finding_counts(scan: ScanRecord) -> Dict[str, int]:
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in scan.findings:
        if f.status in ("FAIL", "WARNING"):
            counts[f.severity] = counts.get(f.severity, 0) + 1
        elif f.severity == "Informational":
            counts["Informational"] += 1
    return counts


def serialize_scan_summary(scan: ScanRecord) -> ScanSummaryOut:
    return ScanSummaryOut(
        id=scan.id,
        domain=scan.domain.domain_name,
        status=ScanStatus(scan.status),
        overall_score=scan.overall_score,
        risk_level=scan.risk_level,
        dkim_selectors=scan.dkim_selectors or [],
        modules_status=scan.modules_status or {},
        limitations=scan.limitations or [],
        error_message=scan.error_message,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        created_at=scan.created_at,
    )


def serialize_scan_detail(scan: ScanRecord) -> ScanDetailOut:
    methodology = {}
    compliance_matrix = []
    risk_explainability = {}
    pcap_sessions = []
    assessments_out = []
    for a in scan.assessments:
        meta = dict(a.metadata_json or {})
        if "scoring_methodology" in meta and meta["scoring_methodology"]:
            methodology = meta.pop("scoring_methodology")
        if "compliance_matrix" in meta and meta["compliance_matrix"]:
            compliance_matrix = meta.pop("compliance_matrix")
        if "risk_explainability" in meta and meta["risk_explainability"]:
            risk_explainability = meta.pop("risk_explainability")
        if "pcap_sessions" in meta and meta["pcap_sessions"]:
            pcap_sessions = meta.pop("pcap_sessions")
        assessments_out.append(
            AssessmentResultOut(
                id=a.id,
                module_name=a.module_name,
                category_weight=a.category_weight,
                raw_score=a.raw_score,
                weighted_score=a.weighted_score,
                check_status=CheckStatus(a.check_status),
                summary=a.summary,
                metadata=meta,
                assessed_at=a.assessed_at,
            )
        )

    if not methodology:
        methodology = {"rules": DOCUMENTED_SCORING_RULES}

    return ScanDetailOut(
        **serialize_scan_summary(scan).model_dump(),
        assessments=assessments_out,
        findings=[serialize_finding(f) for f in scan.findings],
        certificates=[serialize_certificate(c) for c in scan.certificates],
        finding_counts=compute_finding_counts(scan),
        scoring_methodology=methodology,
        compliance_matrix=compliance_matrix,
        risk_explainability=risk_explainability,
        pcap_sessions=pcap_sessions,
    )
