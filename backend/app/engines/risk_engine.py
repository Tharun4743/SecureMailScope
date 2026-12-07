"""Risk prioritization and posture classification engine."""

from typing import Dict, List

from app.analyzers.base import FindingDraft
from app.schemas.common import CheckStatus, Severity

SEVERITY_ORDER: Dict[str, int] = {
    Severity.CRITICAL.value: 0,
    Severity.HIGH.value: 1,
    Severity.MEDIUM.value: 2,
    Severity.LOW.value: 3,
    Severity.INFORMATIONAL.value: 4,
}


class RiskEngine:
    """Classifies overall domain risk level and prioritizes deterministic findings."""

    def classify_risk(
        self,
        overall_score: float,
        findings: List[FindingDraft],
        coverage_percent: float,
    ) -> str:
        if coverage_percent < 40.0:
            return "Incomplete"

        critical_count = sum(
            1 for f in findings if f.severity == Severity.CRITICAL and f.status == CheckStatus.FAIL
        )
        high_count = sum(
            1 for f in findings if f.severity == Severity.HIGH and f.status == CheckStatus.FAIL
        )

        if critical_count > 0 or overall_score < 45.0:
            return "Critical Risk"
        if high_count >= 2 or overall_score < 65.0:
            return "High Risk"
        if high_count == 1 or overall_score < 80.0:
            return "Moderate Risk"
        if overall_score < 92.0:
            return "Low Risk"
        return "Strong Posture"

    def prioritize_findings(self, findings: List[FindingDraft]) -> List[FindingDraft]:
        """Sort findings by actionable failure first, severity descending, then deduction descending."""
        return sorted(
            findings,
            key=lambda f: (
                0 if f.status == CheckStatus.FAIL else 1 if f.status == CheckStatus.WARNING else 2,
                SEVERITY_ORDER.get(f.severity.value, 9),
                -f.deduction,
            ),
        )
