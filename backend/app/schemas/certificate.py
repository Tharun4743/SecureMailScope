"""Schemas for certificate, S/MIME, OpenPGP, and .eml inspection."""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.schemas.common import CheckStatus, Severity
from app.schemas.scan import CertificateSummaryOut


class ArtifactFindingOut(BaseModel):
    rule_id: str
    title: str
    severity: Severity
    status: CheckStatus
    observed_evidence: str
    expected_config: str
    technical_explanation: str
    recommended_remediation: str


class CertificateAnalyzeResponse(BaseModel):
    artifact_type: str
    filename: Optional[str] = None
    status: CheckStatus
    summary: str
    certificates: List[CertificateSummaryOut] = Field(default_factory=list)
    findings: List[ArtifactFindingOut] = Field(default_factory=list)
    eml_security_headers: Optional[Dict[str, Any]] = None
    privacy_notice: str = (
        "Private keys and email message bodies are never requested, retained, or decrypted."
    )
