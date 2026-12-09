"""Module E: Evidence-Grounded AI Security Intelligence Engine with Deterministic Fallback."""

import logging
from typing import Any, Dict, List, Optional

from app.ai.ollama_client import OllamaClient, OllamaUnavailableError
from app.ai.prompts import SYSTEM_PROMPT, build_analysis_prompt
from app.config import get_settings
from app.database.models import AIRecommendation, ScanRecord, SecurityFinding
from app.engines.risk_engine import SEVERITY_ORDER
from app.schemas.common import CheckStatus

logger = logging.getLogger(__name__)

_CONFIG_SNIPPETS: Dict[str, str] = {
    "SPF_MISSING": 'TXT @ "v=spf1 include:_spf.yourprovider.com -all"',
    "SPF_PERMISSIVE_PLUS_ALL": 'Replace "+all" with "-all": TXT @ "v=spf1 ... -all"',
    "SPF_SOFTFAIL_ALL": 'Tighten "~all" to "-all" once all outbound IPs appear in DMARC RUA reports.',
    "SPF_MULTIPLE_RECORDS": "Merge all sending rules into one TXT record starting with v=spf1.",
    "SPF_LOOKUP_LIMIT_EXCEEDED": "Flatten nested include: domains or replace static provider ranges with ip4:/ip6: CIDRs (<=10 lookups).",
    "DKIM_WEAK_RSA_1024": "Generate 2048-bit RSA (or Ed25519) key pair and publish at <new_selector>._domainkey.<domain>.",
    "DKIM_DEPRECATED_SHA1_RESTRICTION": 'Update TXT record tag to "h=sha256" and configure MTA rsa-sha256 signing.',
    "DMARC_MISSING": 'TXT _dmarc "v=DMARC1; p=none; adkim=s; aspf=s; rua=mailto:dmarc@<domain>"',
    "DMARC_MONITORING_ONLY": 'Upgrade TXT _dmarc from "p=none" to "p=quarantine; pct=100" then "p=reject; pct=100".',
    "DMARC_RELAXED_ALIGNMENT": 'TXT _dmarc.<domain> "v=DMARC1; p=reject; adkim=s; aspf=s; pct=100; rua=mailto:dmarc@<domain>"',
    "SMTP_NO_STARTTLS": "Postfix /etc/postfix/main.cf: smtpd_tls_security_level = may; smtpd_tls_protocols = >=TLSv1.2",
    "SMTP_WEAK_CIPHER": "Postfix main.cf: smtpd_tls_mandatory_ciphers = high; tls_high_cipherlist = ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
    "MTA_STS_MISSING": 'TXT _mta-sts.<domain> "v=STSv1; id=20260101T000000" + https://mta-sts.<domain>/.well-known/mta-sts.txt (mode: enforce)',
    "MTA_STS_TESTING_MODE": 'Update https://mta-sts.<domain>/.well-known/mta-sts.txt from "mode: testing" to "mode: enforce" and bump TXT id.',
    "TLS_RPT_MISSING": 'TXT _smtp._tls.<domain> "v=TLSRPTv1; rua=mailto:tlsrpt@<domain>"',
    "CERT_EXPIRED": "Renew X.509 certificate via ACME/CA and reload SMTP service.",
    "CERT_SELF_SIGNED": "Deploy certificate chained to a publicly trusted root CA (e.g., Let's Encrypt / DigiCert).",
}


class AISecurityAdvisor:
    """Generates strictly evidence-referenced risk prioritizations via Ollama or deterministic fallback."""

    def __init__(self, ollama_client: Optional[OllamaClient] = None) -> None:
        self.settings = get_settings()
        self.ollama = ollama_client or OllamaClient()

    def generate_advice(
        self,
        scan: ScanRecord,
        domain_name: str,
        findings: List[SecurityFinding],
        previous_scan: Optional[ScanRecord] = None,
        model_override: Optional[str] = None,
    ) -> Dict[str, Any]:
        model_name = model_override or self.settings.ollama_model
        actionable = [
            f for f in findings if f.status in (CheckStatus.FAIL.value, CheckStatus.WARNING.value)
        ]
        actionable.sort(
            key=lambda f: (
                0 if f.status == CheckStatus.FAIL.value else 1,
                SEVERITY_ORDER.get(f.severity, 9),
                -f.deduction,
            )
        )

        # Build compact grounded input for Ollama
        valid_ids = {f.id for f in findings}
        findings_input = []
        for f in actionable[:15]:
            obs = "; ".join(ev.observed_value for ev in f.evidences[:2]) if f.evidences else f.technical_explanation
            findings_input.append(
                {
                    "finding_id": f.id,
                    "module": f.module_name,
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "status": f.status,
                    "observed_evidence": obs[:400],
                    "expected_config": f.expected_config,
                }
            )

        historical_ctx = None
        if previous_scan and previous_scan.overall_score is not None and scan.overall_score is not None:
            delta = round(scan.overall_score - previous_scan.overall_score, 2)
            historical_ctx = {
                "previous_scan_id": previous_scan.id,
                "previous_score": previous_scan.overall_score,
                "current_score": scan.overall_score,
                "score_delta": delta,
                "previous_findings_count": len(
                    [pf for pf in previous_scan.findings if pf.status in ("FAIL", "WARNING")]
                ),
                "current_findings_count": len(actionable),
            }

        ollama_available = False
        if findings_input and self.ollama.is_available():
            ollama_available = True
            try:
                user_prompt = build_analysis_prompt(
                    domain=domain_name,
                    overall_score=scan.overall_score or 0.0,
                    risk_level=scan.risk_level or "Unknown",
                    findings_payload=findings_input,
                    historical_context=historical_ctx,
                )
                ai_json = self.ollama.generate_structured_json(
                    model_name=model_name,
                    system_prompt=SYSTEM_PROMPT,
                    user_prompt=user_prompt,
                )
                validated = self._validate_and_ground_ai_output(
                    ai_json=ai_json,
                    valid_ids=valid_ids,
                    findings_by_id={f.id: f for f in findings},
                    domain_name=domain_name,
                    scan=scan,
                    historical_ctx=historical_ctx,
                )
                if validated:
                    validated["model_name"] = model_name
                    validated["ollama_available"] = True
                    validated["is_fallback"] = False
                    return validated
            except OllamaUnavailableError as exc:
                logger.info("Falling back to deterministic advisor (%s).", exc)
            except Exception as exc:
                logger.warning("Unexpected AI advisor parsing error (%s); using deterministic fallback.", exc)

        fallback = self._deterministic_fallback(
            domain_name=domain_name,
            scan=scan,
            actionable=actionable,
            all_findings=findings,
            historical_ctx=historical_ctx,
        )
        fallback["model_name"] = f"{model_name} (deterministic-fallback)"
        fallback["ollama_available"] = ollama_available
        fallback["is_fallback"] = True
        return fallback

    def _validate_and_ground_ai_output(
        self,
        ai_json: Dict[str, Any],
        valid_ids: set[str],
        findings_by_id: Dict[str, SecurityFinding],
        domain_name: str,
        scan: ScanRecord,
        historical_ctx: Optional[Dict[str, Any]],
    ) -> Optional[Dict[str, Any]]:
        exec_summary = str(ai_json.get("executive_summary", "")).strip()
        raw_recs = ai_json.get("recommendations", [])
        if not exec_summary or not isinstance(raw_recs, list) or not raw_recs:
            return None

        grounded_recs: List[Dict[str, Any]] = []
        for idx, rec in enumerate(raw_recs, start=1):
            if not isinstance(rec, dict):
                continue
            fid = str(rec.get("finding_id", "")).strip()
            ref_ids = [str(r).strip() for r in rec.get("referenced_finding_ids", []) if str(r).strip() in valid_ids]
            if fid in valid_ids and fid not in ref_ids:
                ref_ids.insert(0, fid)
            if not ref_ids:
                # Reject ungrounded recommendations with fabricated finding IDs
                continue
            primary_finding = findings_by_id.get(ref_ids[0])
            raw_rank = rec.get("priority_rank", idx)
            try:
                rank_val = max(1, int(raw_rank))
            except (TypeError, ValueError):
                rank_val = idx
            raw_prio = str(rec.get("risk_priority") or "").strip().title()
            if raw_prio not in {"Critical", "High", "Medium", "Low", "Informational"}:
                raw_prio = primary_finding.severity if primary_finding else "Medium"
            grounded_recs.append(
                {
                    "finding_id": ref_ids[0],
                    "priority_rank": rank_val,
                    "risk_priority": raw_prio,
                    "vulnerability_explanation": str(
                        rec.get("vulnerability_explanation")
                        or (primary_finding.technical_explanation if primary_finding else "")
                    ),
                    "security_impact": str(
                        rec.get("security_impact")
                        or "Increases exposure to email spoofing, downgrade attacks, or weak cryptography."
                    ),
                    "recommended_fix": str(
                        rec.get("recommended_fix")
                        or (primary_finding.recommended_remediation if primary_finding else "")
                    ),
                    "config_guidance": str(
                        rec.get("config_guidance")
                        or (primary_finding.expected_config if primary_finding else "")
                    ),
                    "referenced_finding_ids": ref_ids,
                }
            )

        if not grounded_recs:
            return None

        hist_text = ai_json.get("historical_comparison")
        if historical_ctx and not hist_text:
            delta = historical_ctx["score_delta"]
            sign = "+" if delta >= 0 else ""
            hist_text = (
                f"Score changed by {sign}{delta} points compared to previous scan "
                f"({historical_ctx['previous_score']} -> {historical_ctx['current_score']})."
            )

        return {
            "executive_summary": exec_summary,
            "historical_comparison": str(hist_text) if hist_text else None,
            "recommendations": grounded_recs,
        }

    def _deterministic_fallback(
        self,
        domain_name: str,
        scan: ScanRecord,
        actionable: List[SecurityFinding],
        all_findings: List[SecurityFinding],
        historical_ctx: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        score = scan.overall_score if scan.overall_score is not None else 0.0
        risk = scan.risk_level or "Unknown"
        crit_high = [f for f in actionable if f.severity in ("Critical", "High")]

        if not actionable:
            exec_summary = (
                f"Deterministic assessment for '{domain_name}' achieved a posture score of {score}/100 ({risk}) "
                f"across {len(all_findings)} verified check(s) with zero failing or warning findings."
            )
            recs = []
            if all_findings:
                top = all_findings[0]
                recs.append(
                    {
                        "finding_id": top.id,
                        "priority_rank": 1,
                        "risk_priority": "Informational",
                        "vulnerability_explanation": top.technical_explanation,
                        "security_impact": "No active control failures detected in tested modules.",
                        "recommended_fix": top.recommended_remediation,
                        "config_guidance": top.expected_config,
                        "referenced_finding_ids": [top.id],
                    }
                )
        else:
            top_titles = "; ".join(f"{f.title} [{f.severity}]" for f in actionable[:3])
            exec_summary = (
                f"'{domain_name}' scored {score}/100 ({risk}) with {len(actionable)} actionable finding(s) "
                f"({len(crit_high)} Critical/High). Top verified risks: {top_titles}."
            )
            recs = []
            for rank, f in enumerate(actionable, start=1):
                impact = self._impact_for_finding(f)
                guidance = _CONFIG_SNIPPETS.get(f.rule_id, f.expected_config).replace("<domain>", domain_name)
                recs.append(
                    {
                        "finding_id": f.id,
                        "priority_rank": rank,
                        "risk_priority": f.severity,
                        "vulnerability_explanation": f.technical_explanation,
                        "security_impact": impact,
                        "recommended_fix": f.recommended_remediation,
                        "config_guidance": guidance,
                        "referenced_finding_ids": [f.id],
                    }
                )

        hist_str = None
        if historical_ctx:
            delta = historical_ctx["score_delta"]
            direction = "improved" if delta > 0 else "regressed" if delta < 0 else "remained unchanged"
            hist_str = (
                f"Security posture {direction} by {delta:+.1f} points since prior scan "
                f"({historical_ctx['previous_score']} -> {historical_ctx['current_score']}); "
                f"actionable findings moved from {historical_ctx['previous_findings_count']} to "
                f"{historical_ctx['current_findings_count']}."
            )

        return {
            "executive_summary": exec_summary,
            "historical_comparison": hist_str,
            "recommendations": recs,
        }

    @staticmethod
    def _impact_for_finding(f: SecurityFinding) -> str:
        mod = f.module_name
        if mod in ("SPF", "DKIM", "DMARC"):
            return (
                "Weakens sender authenticity and header-From alignment, elevating phishing and domain impersonation risk."
            )
        if mod == "TLS":
            return (
                "Exposes hop-by-hop SMTP traffic to passive eavesdropping, cipher downgrade, or active STARTTLS stripping."
            )
        if mod in ("Certificates", "Cryptographic"):
            return (
                "Undermines trust validation or cryptographic collision/factoring resistance across email keys and TLS sessions."
            )
        return "Reduces overall email cryptographic assurance."

    def persist_recommendations(
        self,
        db_session: Any,
        scan: ScanRecord,
        advisor_result: Dict[str, Any],
    ) -> List[AIRecommendation]:
        # Replace any prior AI recommendations for clean refresh
        db_session.query(AIRecommendation).filter(AIRecommendation.scan_id == scan.id).delete()
        created: List[AIRecommendation] = []
        for rec in advisor_result.get("recommendations", []):
            row = AIRecommendation(
                scan_id=scan.id,
                finding_id=rec.get("finding_id"),
                model_name=advisor_result["model_name"],
                is_fallback=bool(advisor_result["is_fallback"]),
                executive_summary=advisor_result["executive_summary"],
                priority_rank=int(rec["priority_rank"]),
                risk_priority=rec["risk_priority"],
                vulnerability_explanation=rec["vulnerability_explanation"],
                security_impact=rec["security_impact"],
                recommended_fix=rec["recommended_fix"],
                config_guidance=rec["config_guidance"],
                historical_comparison=advisor_result.get("historical_comparison"),
                referenced_finding_ids=rec.get("referenced_finding_ids", []),
            )
            db_session.add(row)
            created.append(row)
        db_session.flush()
        return created
