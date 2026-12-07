"""Tests for Module E (AI Advisor + Grounding + Fallback) and Module F (Scoring)."""

from app.ai.advisor import AISecurityAdvisor
from app.ai.ollama_client import OllamaClient, OllamaUnavailableError
from app.analyzers.base import ModuleAssessmentDraft
from app.database.models import Domain, ScanRecord, SecurityFinding
from app.engines.scoring_engine import ScoringEngine
from app.schemas.common import CheckStatus, ModuleName, Severity


def test_scoring_weights_and_untested_normalization():
    engine = ScoringEngine()
    modules = {
        ModuleName.SPF.value: ModuleAssessmentDraft("SPF", CheckStatus.PASS, "ok", 100.0),
        ModuleName.DKIM.value: ModuleAssessmentDraft("DKIM", CheckStatus.NOT_TESTED, "untested", None),
        ModuleName.DMARC.value: ModuleAssessmentDraft("DMARC", CheckStatus.FAIL, "bad", 20.0),
        ModuleName.TLS.value: ModuleAssessmentDraft("TLS", CheckStatus.NOT_TESTED, "blocked", None),
        ModuleName.CERTIFICATES.value: ModuleAssessmentDraft("Certificates", CheckStatus.NOT_TESTED, "none", None),
        ModuleName.CRYPTO.value: ModuleAssessmentDraft("Cryptographic", CheckStatus.NOT_TESTED, "none", None),
    }
    result = engine.compute_scores(modules)
    # Only SPF (0.15 * 100 = 15) and DMARC (0.20 * 20 = 4) were tested -> 19 / 0.35 = 54.29
    assert result["coverage_percent"] == 35.0
    assert result["overall_score"] == 54.29
    assert "DKIM" in result["untested_categories"]
    assert "TLS" in result["untested_categories"]


def test_ai_advisor_offline_fallback(db_session):
    dom = Domain(domain_name="example.com")
    db_session.add(dom)
    db_session.flush()
    scan = ScanRecord(domain_id=dom.id, status="COMPLETED", overall_score=42.0, risk_level="High Risk")
    db_session.add(scan)
    db_session.flush()
    finding = SecurityFinding(
        scan_id=scan.id,
        module_name="DMARC",
        rule_id="DMARC_MISSING",
        title="Missing DMARC Record",
        severity=Severity.CRITICAL.value,
        status=CheckStatus.FAIL.value,
        expected_config="v=DMARC1; p=reject",
        technical_explanation="No _dmarc TXT found.",
        recommended_remediation="Publish DMARC record.",
        deduction=85.0,
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(scan)

    class OfflineOllama(OllamaClient):
        def is_available(self) -> bool:
            return False

    advisor = AISecurityAdvisor(ollama_client=OfflineOllama())
    out = advisor.generate_advice(scan=scan, domain_name="example.com", findings=scan.findings)
    assert out["is_fallback"] is True
    assert out["ollama_available"] is False
    assert len(out["recommendations"]) == 1
    assert out["recommendations"][0]["finding_id"] == finding.id


def test_ai_advisor_filters_hallucinated_finding_ids(db_session):
    dom = Domain(domain_name="example.com")
    db_session.add(dom)
    db_session.flush()
    scan = ScanRecord(domain_id=dom.id, status="COMPLETED", overall_score=60.0, risk_level="Moderate Risk")
    db_session.add(scan)
    db_session.flush()
    finding = SecurityFinding(
        scan_id=scan.id,
        module_name="SPF",
        rule_id="SPF_SOFTFAIL_ALL",
        title="SPF SoftFail",
        severity=Severity.LOW.value,
        status=CheckStatus.WARNING.value,
        expected_config="-all",
        technical_explanation="Uses ~all",
        recommended_remediation="Use -all",
        deduction=10.0,
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(scan)

    class MockOllama(OllamaClient):
        def is_available(self) -> bool:
            return True

        def generate_structured_json(self, model_name, system_prompt, user_prompt):
            return {
                "executive_summary": "Grounded summary for example.com.",
                "historical_comparison": None,
                "recommendations": [
                    {
                        "finding_id": "FAKE-INVENTED-ID",
                        "priority_rank": 1,
                        "risk_priority": "Critical",
                        "vulnerability_explanation": "Hallucinated CVE-2099-9999",
                        "security_impact": "Fake",
                        "recommended_fix": "Fake",
                        "config_guidance": "Fake",
                        "referenced_finding_ids": ["FAKE-INVENTED-ID"],
                    },
                    {
                        "finding_id": finding.id,
                        "priority_rank": 2,
                        "risk_priority": "Low",
                        "vulnerability_explanation": "Verified ~all qualifier.",
                        "security_impact": "Softfail permits spoofing acceptance.",
                        "recommended_fix": "Move to -all.",
                        "config_guidance": "v=spf1 ... -all",
                        "referenced_finding_ids": [finding.id],
                    },
                ],
            }

    advisor = AISecurityAdvisor(ollama_client=MockOllama())
    out = advisor.generate_advice(scan=scan, domain_name="example.com", findings=scan.findings)
    assert out["is_fallback"] is False
    assert len(out["recommendations"]) == 1
    assert out["recommendations"][0]["finding_id"] == finding.id


def test_ai_advisor_falls_back_on_ollama_error(db_session):
    dom = Domain(domain_name="example.com")
    db_session.add(dom)
    db_session.flush()
    scan = ScanRecord(domain_id=dom.id, status="COMPLETED", overall_score=90.0, risk_level="Low Risk")
    db_session.add(scan)
    db_session.flush()
    finding = SecurityFinding(
        scan_id=scan.id,
        module_name="SPF",
        rule_id="SPF_VALID_STRICT",
        title="Valid Strict SPF",
        severity=Severity.INFORMATIONAL.value,
        status=CheckStatus.PASS.value,
        expected_config="-all",
        technical_explanation="SPF verified.",
        recommended_remediation="Maintain config.",
        deduction=0.0,
    )
    db_session.add(finding)
    db_session.commit()
    db_session.refresh(scan)

    class ErrorOllama(OllamaClient):
        def is_available(self) -> bool:
            return True

        def generate_structured_json(self, model_name, system_prompt, user_prompt):
            raise OllamaUnavailableError("connection reset")

    advisor = AISecurityAdvisor(ollama_client=ErrorOllama())
    out = advisor.generate_advice(scan=scan, domain_name="example.com", findings=scan.findings)
    assert out["is_fallback"] is True
