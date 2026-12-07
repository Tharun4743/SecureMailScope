"""Evidence normalization and traceability verification engine."""

from typing import Dict, List

from app.analyzers.base import EvidenceDraft, FindingDraft
from app.schemas.common import CheckStatus


class EvidenceEngine:
    """Ensures every finding carries normalized, auditable evidence records."""

    def normalize_findings(self, findings: List[FindingDraft]) -> List[FindingDraft]:
        for finding in findings:
            if not finding.evidences and finding.status in (CheckStatus.FAIL, CheckStatus.WARNING):
                finding.evidences.append(
                    EvidenceDraft(
                        evidence_type="rule_evaluation",
                        source=finding.module_name,
                        observed_value=finding.technical_explanation,
                        raw_payload={"rule_id": finding.rule_id},
                    )
                )
        return findings

    def summarize_counts(self, findings: List[FindingDraft]) -> Dict[str, int]:
        counts = {
            "Critical": 0,
            "High": 0,
            "Medium": 0,
            "Low": 0,
            "Informational": 0,
        }
        for f in findings:
            if f.status in (CheckStatus.FAIL, CheckStatus.WARNING):
                counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
            elif f.severity.value == "Informational":
                counts["Informational"] += 1
        return counts
