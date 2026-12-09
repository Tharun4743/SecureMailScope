"""Domain Assessment Orchestrator coordinating analyzers, scoring, persistence, and AI."""

import logging
from datetime import datetime, timezone
from typing import Dict, List, Optional

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.ai.advisor import AISecurityAdvisor
from app.analyzers.base import ModuleAssessmentDraft
from app.analyzers.certificate_analyzer import CertificateAnalyzer
from app.analyzers.crypto_analyzer import CryptoAssessmentEngine
from app.analyzers.dkim_analyzer import DKIMAnalyzer
from app.analyzers.dmarc_analyzer import DMARCAnalyzer
from app.analyzers.dns_analyzer import DNSAnalyzer
from app.analyzers.pcap_analyzer import PcapAnalyzer
from app.analyzers.spf_analyzer import SPFAnalyzer
from app.analyzers.tls_analyzer import TLSAnalyzer
from app.database.connection import SessionLocal
from app.database.models import (
    AssessmentResult,
    CertificateRecord,
    Domain,
    EvidenceRecord,
    ScanRecord,
    SecurityFinding,
)
from app.engines.compliance_engine import ComplianceEngine
from app.engines.evidence_engine import EvidenceEngine
from app.engines.explainable_ml import ExplainableRiskEngine
from app.engines.risk_engine import RiskEngine
from app.engines.scoring_engine import ScoringEngine
from app.schemas.common import CheckStatus, ModuleName, ScanStatus
from app.utils.validators import DomainValidationError, normalize_and_validate_domain

logger = logging.getLogger(__name__)


class ScanService:
    """Executes deterministic email cryptographic assessments and persists telemetry."""

    def __init__(self, dns_analyzer: Optional[DNSAnalyzer] = None) -> None:
        self.dns = dns_analyzer or DNSAnalyzer()
        self.spf = SPFAnalyzer(self.dns)
        self.dkim = DKIMAnalyzer(self.dns)
        self.dmarc = DMARCAnalyzer(self.dns)
        self.tls = TLSAnalyzer(self.dns)
        self.cert_analyzer = CertificateAnalyzer()
        self.crypto = CryptoAssessmentEngine()
        self.pcap_analyzer = PcapAnalyzer()
        self.compliance_engine = ComplianceEngine()
        self.explainable_risk = ExplainableRiskEngine()
        self.evidence_engine = EvidenceEngine()
        self.scoring_engine = ScoringEngine()
        self.risk_engine = RiskEngine()
        self.advisor = AISecurityAdvisor()

    def create_scan_record(
        self,
        db: Session,
        domain_name: str,
        dkim_selectors: List[str],
        user_id: Optional[str] = None,
        initial_status: str = ScanStatus.RUNNING.value,
    ) -> ScanRecord:
        domain = db.query(Domain).filter(Domain.domain_name == domain_name).first()
        if not domain:
            try:
                domain = Domain(domain_name=domain_name, created_by=user_id, total_scans=0)
                db.add(domain)
                db.flush()
            except IntegrityError:
                db.rollback()
                domain = db.query(Domain).filter(Domain.domain_name == domain_name).first()
                if not domain:
                    raise

        scan = ScanRecord(
            domain_id=domain.id,
            initiated_by=user_id,
            status=initial_status,
            dkim_selectors=dkim_selectors,
            modules_status={
                ModuleName.SPF.value: "PENDING",
                ModuleName.DKIM.value: "PENDING",
                ModuleName.DMARC.value: "PENDING",
                ModuleName.TLS.value: "PENDING",
                ModuleName.CERTIFICATES.value: "PENDING",
                ModuleName.CRYPTO.value: "PENDING",
            },
            limitations=[],
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan

    def execute_scan_in_background(self, scan_id: str, run_ai_analysis: bool = True) -> None:
        """Background task entry point opening its own DB session."""
        db = SessionLocal()
        try:
            self.run_scan(db=db, scan_id=scan_id, run_ai_analysis=run_ai_analysis)
        except Exception as exc:
            logger.error("Background scan %s terminated with error: %s", scan_id, exc)
            try:
                db.rollback()
                scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
                if scan and scan.status in (ScanStatus.PENDING.value, ScanStatus.RUNNING.value):
                    scan.status = ScanStatus.FAILED.value
                    scan.error_message = str(exc)[:1000]
                    scan.completed_at = datetime.now(timezone.utc)
                    db.commit()
            except Exception:
                db.rollback()
        finally:
            db.close()

    def _set_module_state(self, db: Session, scan: ScanRecord, module_name: str, state: str) -> None:
        updated = dict(scan.modules_status or {})
        updated[module_name] = state
        scan.modules_status = updated
        db.add(scan)
        db.commit()

    def run_scan(self, db: Session, scan_id: str, run_ai_analysis: bool = True) -> ScanRecord:
        scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
        if not scan:
            raise ValueError(f"Scan '{scan_id}' not found.")
        domain_obj = db.query(Domain).filter(Domain.id == scan.domain_id).first()
        if not domain_obj:
            raise ValueError(f"Domain for scan '{scan_id}' not found.")

        domain_name = domain_obj.domain_name
        if scan.status == ScanStatus.PENDING.value:
            scan.status = ScanStatus.RUNNING.value
            db.commit()
        previous_scan = (
            db.query(ScanRecord)
            .filter(
                ScanRecord.domain_id == domain_obj.id,
                ScanRecord.id != scan.id,
                ScanRecord.status == ScanStatus.COMPLETED.value,
            )
            .order_by(ScanRecord.created_at.desc())
            .first()
        )

        try:
            modules: Dict[str, ModuleAssessmentDraft] = {}
            all_limitations: List[str] = []

            # 1. SPF
            self._set_module_state(db, scan, ModuleName.SPF.value, "RUNNING")
            spf_res = self.spf.analyze(domain_name)
            modules[ModuleName.SPF.value] = spf_res
            all_limitations.extend(spf_res.limitations)
            self._set_module_state(db, scan, ModuleName.SPF.value, spf_res.check_status.value)

            # 2. DKIM
            self._set_module_state(db, scan, ModuleName.DKIM.value, "RUNNING")
            dkim_res = self.dkim.analyze(domain_name, user_selectors=scan.dkim_selectors)
            modules[ModuleName.DKIM.value] = dkim_res
            all_limitations.extend(dkim_res.limitations)
            self._set_module_state(db, scan, ModuleName.DKIM.value, dkim_res.check_status.value)

            # 3. DMARC
            self._set_module_state(db, scan, ModuleName.DMARC.value, "RUNNING")
            dmarc_res = self.dmarc.analyze(domain_name)
            modules[ModuleName.DMARC.value] = dmarc_res
            all_limitations.extend(dmarc_res.limitations)
            self._set_module_state(db, scan, ModuleName.DMARC.value, dmarc_res.check_status.value)

            # 4. TLS + MTA-STS + TLS-RPT + Peer Cert extraction
            self._set_module_state(db, scan, ModuleName.TLS.value, "RUNNING")
            tls_res, cert_drafts, cert_findings, tls_unreach = self.tls.analyze(domain_name)
            modules[ModuleName.TLS.value] = tls_res
            all_limitations.extend(tls_res.limitations)
            self._set_module_state(db, scan, ModuleName.TLS.value, tls_res.check_status.value)

            # 5. Certificates consolidation
            self._set_module_state(db, scan, ModuleName.CERTIFICATES.value, "RUNNING")
            cert_res = self.cert_analyzer.consolidate_scan_certificates(
                cert_drafts=cert_drafts,
                cert_findings=cert_findings,
                tls_unreachable_reason=tls_unreach,
            )
            modules[ModuleName.CERTIFICATES.value] = cert_res
            all_limitations.extend(cert_res.limitations)
            self._set_module_state(db, scan, ModuleName.CERTIFICATES.value, cert_res.check_status.value)

            # 6. Cryptographic Assessment Engine (Module D)
            self._set_module_state(db, scan, ModuleName.CRYPTO.value, "RUNNING")
            crypto_res = self.crypto.evaluate(
                domain=domain_name,
                dkim_meta=dkim_res.metadata,
                tls_meta=tls_res.metadata,
                certificates=cert_drafts,
            )
            modules[ModuleName.CRYPTO.value] = crypto_res
            all_limitations.extend(crypto_res.limitations)
            self._set_module_state(db, scan, ModuleName.CRYPTO.value, crypto_res.check_status.value)

            # Scoring, Compliance, Explainable Risk Attribution, and Persistence
            return self._finalize_and_persist_scan(
                db=db,
                scan=scan,
                domain_obj=domain_obj,
                domain_name=domain_name,
                previous_scan=previous_scan,
                modules=modules,
                cert_drafts=cert_drafts,
                all_limitations=all_limitations,
                run_ai_analysis=run_ai_analysis,
            )
        except Exception as exc:
            logger.exception("Scan execution failed for %s: %s", domain_name, exc)
            db.rollback()
            scan = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
            if scan:
                scan.status = ScanStatus.FAILED.value
                scan.error_message = str(exc)
                scan.completed_at = datetime.now(timezone.utc)
                db.commit()
                db.refresh(scan)
            raise

    def run_pcap_scan(
        self,
        db: Session,
        raw_bytes: bytes,
        filename: str,
        target_domain: Optional[str] = None,
        user_id: Optional[str] = None,
        run_ai_analysis: bool = True,
    ) -> ScanRecord:
        """Passively reconstruct and score SMTP/IMAP/POP3 traffic from a capture file."""
        pcap_res = self.pcap_analyzer.analyze(raw_bytes=raw_bytes, filename=filename)

        resolved_name: Optional[str] = target_domain
        if not resolved_name and pcap_res["target_label"] != filename:
            try:
                resolved_name = normalize_and_validate_domain(pcap_res["target_label"])
            except DomainValidationError:
                resolved_name = None
        if not resolved_name:
            slug = "".join(ch if ch.isalnum() else "-" for ch in filename.lower()).strip("-")[:36] or "capture"
            resolved_name = f"{slug}.pcap.capture"

        scan = self.create_scan_record(
            db=db,
            domain_name=resolved_name,
            dkim_selectors=[],
            user_id=user_id,
        )
        domain_obj = db.query(Domain).filter(Domain.id == scan.domain_id).first()
        previous_scan = (
            db.query(ScanRecord)
            .filter(
                ScanRecord.domain_id == scan.domain_id,
                ScanRecord.id != scan.id,
                ScanRecord.status == ScanStatus.COMPLETED.value,
            )
            .order_by(ScanRecord.created_at.desc())
            .first()
        )

        try:
            tls_mod: ModuleAssessmentDraft = pcap_res["tls_module"]
            cert_mod: ModuleAssessmentDraft = pcap_res["cert_module"]
            cert_drafts = pcap_res["certificates"]

            untested_dns_mods = {}
            for auth_mod in (ModuleName.SPF.value, ModuleName.DKIM.value, ModuleName.DMARC.value):
                untested_dns_mods[auth_mod] = ModuleAssessmentDraft(
                    module_name=auth_mod,
                    check_status=CheckStatus.NOT_TESTED,
                    summary="Skipped in passive PCAP capture mode (use Domain Scanner for live DNS checks).",
                    raw_score=None,
                    findings=[],
                )
                self._set_module_state(db, scan, auth_mod, CheckStatus.NOT_TESTED.value)

            self._set_module_state(db, scan, ModuleName.TLS.value, tls_mod.check_status.value)
            self._set_module_state(db, scan, ModuleName.CERTIFICATES.value, cert_mod.check_status.value)

            self._set_module_state(db, scan, ModuleName.CRYPTO.value, "RUNNING")
            crypto_mod = self.crypto.evaluate(
                domain=resolved_name,
                dkim_meta={"discovered_keys": []},
                tls_meta=tls_mod.metadata,
                certificates=cert_drafts,
            )
            self._set_module_state(db, scan, ModuleName.CRYPTO.value, crypto_mod.check_status.value)

            modules = {
                **untested_dns_mods,
                ModuleName.TLS.value: tls_mod,
                ModuleName.CERTIFICATES.value: cert_mod,
                ModuleName.CRYPTO.value: crypto_mod,
            }
            return self._finalize_and_persist_scan(
                db=db,
                scan=scan,
                domain_obj=domain_obj,
                domain_name=resolved_name,
                previous_scan=previous_scan,
                modules=modules,
                cert_drafts=cert_drafts,
                all_limitations=list(pcap_res["limitations"]) + list(crypto_mod.limitations),
                run_ai_analysis=run_ai_analysis,
            )
        except Exception as exc:
            logger.exception("PCAP scan execution failed for %s: %s", filename, exc)
            db.rollback()
            failed = db.query(ScanRecord).filter(ScanRecord.id == scan.id).first()
            if failed:
                failed.status = ScanStatus.FAILED.value
                failed.error_message = str(exc)
                failed.completed_at = datetime.now(timezone.utc)
                db.commit()
                db.refresh(failed)
            raise

    def _finalize_and_persist_scan(
        self,
        db: Session,
        scan: ScanRecord,
        domain_obj: Domain,
        domain_name: str,
        previous_scan: Optional[ScanRecord],
        modules: Dict[str, ModuleAssessmentDraft],
        cert_drafts: list,
        all_limitations: List[str],
        run_ai_analysis: bool,
    ) -> ScanRecord:
        score_summary = self.scoring_engine.compute_scores(modules)
        all_findings = []
        for mod in modules.values():
            all_findings.extend(mod.findings)
        self.evidence_engine.normalize_findings(all_findings)
        ordered_findings = self.risk_engine.prioritize_findings(all_findings)

        risk_level = self.risk_engine.classify_risk(
            overall_score=score_summary["overall_score"],
            findings=ordered_findings,
            coverage_percent=score_summary["coverage_percent"],
        )
        compliance_matrix = self.compliance_engine.evaluate(modules=modules, findings=ordered_findings)
        risk_explainability = self.explainable_risk.explain(
            findings=ordered_findings,
            overall_score=score_summary["overall_score"],
            coverage_percent=score_summary["coverage_percent"],
        )

        assessment_map: Dict[str, AssessmentResult] = {}
        for mod_name, mod_draft in modules.items():
            weight = score_summary["category_weights"].get(mod_name, 0.0)
            weighted_val = score_summary["module_weighted_scores"].get(mod_name)
            extra_meta = {}
            if mod_name == ModuleName.CRYPTO.value:
                extra_meta = {
                    "scoring_methodology": score_summary["methodology"],
                    "compliance_matrix": compliance_matrix,
                    "risk_explainability": risk_explainability,
                }
            ar = AssessmentResult(
                scan_id=scan.id,
                module_name=mod_name,
                category_weight=weight,
                raw_score=mod_draft.raw_score,
                weighted_score=weighted_val,
                check_status=mod_draft.check_status.value,
                summary=mod_draft.summary,
                metadata_json={**mod_draft.metadata, **extra_meta},
            )
            db.add(ar)
            db.flush()
            assessment_map[mod_name] = ar

        for fd in ordered_findings:
            ar_obj = assessment_map.get(fd.module_name)
            sf = SecurityFinding(
                scan_id=scan.id,
                assessment_result_id=ar_obj.id if ar_obj else None,
                module_name=fd.module_name,
                rule_id=fd.rule_id[:96],
                title=fd.title[:250],
                severity=fd.severity.value,
                status=fd.status.value,
                expected_config=fd.expected_config,
                technical_explanation=fd.technical_explanation,
                recommended_remediation=fd.recommended_remediation,
                deduction=fd.deduction,
            )
            db.add(sf)
            db.flush()
            for ev in fd.evidences:
                db.add(
                    EvidenceRecord(
                        scan_id=scan.id,
                        finding_id=sf.id,
                        evidence_type=ev.evidence_type[:64],
                        source=ev.source[:250],
                        observed_value=ev.observed_value,
                        raw_payload=ev.raw_payload,
                    )
                )

        for cd in cert_drafts:
            db.add(
                CertificateRecord(
                    scan_id=scan.id,
                    domain_id=domain_obj.id,
                    uploaded_by=scan.initiated_by,
                    source_type=cd.source_type,
                    subject=cd.subject,
                    issuer=cd.issuer,
                    serial_number=cd.serial_number,
                    san_list=cd.san_list,
                    key_algorithm=cd.key_algorithm,
                    key_size=cd.key_size,
                    ecc_curve=cd.ecc_curve,
                    signature_algorithm=cd.signature_algorithm,
                    hash_algorithm=cd.hash_algorithm,
                    not_before=cd.not_before,
                    not_after=cd.not_after,
                    is_expired=cd.is_expired,
                    is_self_signed=cd.is_self_signed,
                    chain_valid=cd.chain_valid,
                    hostname_match=cd.hostname_match,
                    weak_crypto_flags=cd.weak_crypto_flags,
                    fingerprint_sha256=cd.fingerprint_sha256,
                    raw_metadata=cd.raw_metadata,
                )
            )

        now = datetime.now(timezone.utc)
        scan.status = ScanStatus.COMPLETED.value
        scan.overall_score = score_summary["overall_score"]
        scan.risk_level = risk_level
        scan.limitations = list(dict.fromkeys(all_limitations))
        scan.completed_at = now

        db.query(Domain).filter(Domain.id == domain_obj.id).update(
            {
                "last_scanned_at": now,
                "latest_score": scan.overall_score,
                "total_scans": Domain.total_scans + 1,
            },
            synchronize_session=False,
        )

        db.commit()
        db.refresh(scan)

        if run_ai_analysis:
            try:
                advice = self.advisor.generate_advice(
                    scan=scan,
                    domain_name=domain_name,
                    findings=scan.findings,
                    previous_scan=previous_scan,
                )
                self.advisor.persist_recommendations(db, scan, advice)
                db.commit()
                db.refresh(scan)
            except Exception as ai_exc:
                logger.warning("Post-scan AI advice persistence failed for %s: %s", scan.id, ai_exc)
                db.rollback()
                db.refresh(scan)

        return scan
