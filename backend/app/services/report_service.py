"""Reporting Service: ReportLab PDF, structured JSON, and CSV exports."""

import csv
import hashlib
import io
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Tuple

_XML_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.database.models import ReportRecord, ScanRecord
from app.services.serializers import serialize_scan_detail


class ReportService:
    """Generates downloadable PDF, JSON, and CSV assessment reports backed by DB records."""

    def build_json_payload(self, scan: ScanRecord) -> Dict[str, Any]:
        detail = serialize_scan_detail(scan)
        return {
            "report_generated_at": datetime.now(timezone.utc).isoformat(),
            "domain": scan.domain.domain_name,
            "scan_id": scan.id,
            "status": scan.status,
            "assessed_at": (scan.completed_at or scan.started_at).isoformat(),
            "overall_score": scan.overall_score,
            "risk_level": scan.risk_level,
            "dkim_selectors_probed": scan.dkim_selectors,
            "compliance_matrix": detail.compliance_matrix,
            "risk_explainability": detail.risk_explainability,
            "pcap_sessions": detail.pcap_sessions,
            "module_scores": [
                {
                    "module_name": a.module_name,
                    "weight_percent": round(a.category_weight * 100, 1),
                    "raw_score": a.raw_score,
                    "weighted_score": a.weighted_score,
                    "status": a.check_status,
                    "summary": a.summary,
                    "metadata": a.metadata_json,
                }
                for a in scan.assessments
            ],
            "findings": [
                {
                    "id": f.id,
                    "module_name": f.module_name,
                    "rule_id": f.rule_id,
                    "title": f.title,
                    "severity": f.severity,
                    "status": f.status,
                    "expected_config": f.expected_config,
                    "technical_explanation": f.technical_explanation,
                    "recommended_remediation": f.recommended_remediation,
                    "assessed_at": f.assessed_at.isoformat(),
                    "evidence": [
                        {
                            "type": e.evidence_type,
                            "source": e.source,
                            "observed_value": e.observed_value,
                        }
                        for e in f.evidences
                    ],
                }
                for f in scan.findings
            ],
            "certificates": [
                {
                    "source_type": c.source_type,
                    "subject": c.subject,
                    "issuer": c.issuer,
                    "key_algorithm": c.key_algorithm,
                    "key_size": c.key_size,
                    "ecc_curve": c.ecc_curve,
                    "signature_algorithm": c.signature_algorithm,
                    "is_expired": c.is_expired,
                    "is_self_signed": c.is_self_signed,
                    "chain_valid": c.chain_valid,
                    "hostname_match": c.hostname_match,
                    "weak_crypto_flags": c.weak_crypto_flags,
                    "fingerprint_sha256": c.fingerprint_sha256,
                }
                for c in scan.certificates
            ],
            "ai_recommendations": [
                {
                    "priority_rank": r.priority_rank,
                    "risk_priority": r.risk_priority,
                    "model_name": r.model_name,
                    "is_fallback": r.is_fallback,
                    "executive_summary": r.executive_summary,
                    "vulnerability_explanation": r.vulnerability_explanation,
                    "security_impact": r.security_impact,
                    "recommended_fix": r.recommended_fix,
                    "config_guidance": r.config_guidance,
                    "referenced_finding_ids": r.referenced_finding_ids,
                }
                for r in sorted(scan.ai_recommendations, key=lambda x: x.priority_rank)
            ],
            "limitations": scan.limitations,
        }

    def generate_json_bytes(self, scan: ScanRecord) -> Tuple[bytes, str]:
        payload = self.build_json_payload(scan)
        raw = json.dumps(payload, indent=2).encode("utf-8")
        fname = f"securemailscope_{scan.domain.domain_name}_{scan.id[:8]}.json"
        return raw, fname

    def generate_csv_bytes(self, scan: ScanRecord) -> Tuple[bytes, str]:
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "Domain",
                "Scan ID",
                "Module",
                "Rule ID",
                "Title",
                "Severity",
                "Status",
                "Observed Evidence",
                "Expected Config",
                "Remediation",
                "Assessed At",
            ]
        )
        for f in scan.findings:
            ev_text = " | ".join(e.observed_value for e in f.evidences) if f.evidences else ""
            writer.writerow(
                [
                    self._csv_safe(scan.domain.domain_name),
                    self._csv_safe(scan.id),
                    self._csv_safe(f.module_name),
                    self._csv_safe(f.rule_id),
                    self._csv_safe(f.title),
                    self._csv_safe(f.severity),
                    self._csv_safe(f.status),
                    self._csv_safe(ev_text),
                    self._csv_safe(f.expected_config),
                    self._csv_safe(f.recommended_remediation),
                    self._csv_safe(f.assessed_at.isoformat()),
                ]
            )
        fname = f"securemailscope_{scan.domain.domain_name}_{scan.id[:8]}.csv"
        return buf.getvalue().encode("utf-8"), fname

    def generate_pdf_bytes(self, scan: ScanRecord) -> Tuple[bytes, str]:
        buf = io.BytesIO()
        doc = SimpleDocTemplate(
            buf,
            pagesize=letter,
            leftMargin=0.6 * inch,
            rightMargin=0.6 * inch,
            topMargin=0.6 * inch,
            bottomMargin=0.6 * inch,
            title=f"SecureMailScope Security Report - {scan.domain.domain_name}",
        )
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "SMSTitle",
            parent=styles["Heading1"],
            fontSize=18,
            textColor=colors.HexColor("#18181B"),
            spaceAfter=6,
        )
        h2_style = ParagraphStyle(
            "SMSH2",
            parent=styles["Heading2"],
            fontSize=12.5,
            textColor=colors.HexColor("#27272A"),
            spaceBefore=12,
            spaceAfter=6,
        )
        body_style = ParagraphStyle(
            "SMSBody",
            parent=styles["BodyText"],
            fontSize=9.2,
            leading=13,
            textColor=colors.HexColor("#18181B"),
        )
        small_style = ParagraphStyle(
            "SMSSmall",
            parent=styles["BodyText"],
            fontSize=8.2,
            leading=11,
            textColor=colors.HexColor("#3F3F46"),
            wordWrap="CJK",
        )

        story = []
        assessed_str = (scan.completed_at or scan.started_at).strftime("%Y-%m-%d %H:%M:%S UTC")

        story.append(Paragraph("SecureMailScope — Email Cryptographic Security Posture Report", title_style))
        story.append(
            Paragraph(
                f"<b>Target Domain:</b> {self._esc(scan.domain.domain_name)} &nbsp;&nbsp;|&nbsp;&nbsp; "
                f"<b>Assessment Date:</b> {assessed_str} &nbsp;&nbsp;|&nbsp;&nbsp; "
                f"<b>Scan ID:</b> {scan.id}",
                body_style,
            )
        )
        story.append(
            Paragraph(
                f"<b>Overall Security Score:</b> {scan.overall_score if scan.overall_score is not None else 'N/A'} / 100 "
                f"&nbsp;&nbsp;|&nbsp;&nbsp; <b>Risk Classification:</b> {self._esc(scan.risk_level or 'Unknown')}",
                body_style,
            )
        )
        story.append(Spacer(1, 10))

        # Module Scores Table
        story.append(Paragraph("1. Module-Level Security Scores", h2_style))
        mod_rows = [["Module", "Weight", "Status", "Score", "Summary"]]
        for a in scan.assessments:
            w_str = f"{int(a.category_weight * 100)}%" if a.category_weight > 0 else "Rolled into Crypto"
            s_str = f"{a.raw_score:.1f}/100" if a.raw_score is not None else "N/A"
            mod_rows.append(
                [
                    Paragraph(self._esc(a.module_name), small_style),
                    Paragraph(w_str, small_style),
                    Paragraph(self._esc(a.check_status), small_style),
                    Paragraph(s_str, small_style),
                    Paragraph(self._esc(a.summary), small_style),
                ]
            )
        mod_table = Table(mod_rows, colWidths=[1.1 * inch, 0.9 * inch, 0.9 * inch, 0.8 * inch, 3.6 * inch])
        mod_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18181B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, 0), 9),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E4E4E7")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ]
            )
        )
        story.append(mod_table)

        # Findings & Evidence
        story.append(Paragraph("2. Deterministic Findings & Observed Evidence", h2_style))
        for idx, f in enumerate(scan.findings, start=1):
            ev_str = "; ".join(f"[{e.source}] {e.observed_value}" for e in f.evidences) or "No raw payload attached"
            block = (
                f"<b>{idx}. [{self._esc(f.severity)} | {self._esc(f.status)}] {self._esc(f.module_name)} — {self._esc(f.title)}</b><br/>"
                f"<b>Observed Evidence:</b> {self._esc(ev_str[:500])}<br/>"
                f"<b>Expected Configuration:</b> {self._esc(f.expected_config)}<br/>"
                f"<b>Explanation:</b> {self._esc(f.technical_explanation)}<br/>"
                f"<b>Remediation:</b> {self._esc(f.recommended_remediation)}"
            )
            story.append(Paragraph(block, small_style))
            story.append(Spacer(1, 6))

        # AI Recommendations
        story.append(Paragraph("3. AI Security Advisor & Prioritized Remediations", h2_style))
        recs = sorted(scan.ai_recommendations, key=lambda r: r.priority_rank)
        if recs:
            mode_note = (
                f"Deterministic Fallback Rules ({recs[0].model_name})"
                if recs[0].is_fallback
                else f"Ollama Local LLM ({recs[0].model_name})"
            )
            story.append(Paragraph(f"<b>Engine Mode:</b> {self._esc(mode_note)}", small_style))
            story.append(Paragraph(f"<b>Executive Summary:</b> {self._esc(recs[0].executive_summary)}", body_style))
            if recs[0].historical_comparison:
                story.append(
                    Paragraph(f"<b>Historical Comparison:</b> {self._esc(recs[0].historical_comparison)}", small_style)
                )
            story.append(Spacer(1, 6))
            for r in recs:
                story.append(
                    Paragraph(
                        f"<b>Priority #{r.priority_rank} ({self._esc(r.risk_priority)}):</b> {self._esc(r.recommended_fix)}<br/>"
                        f"<b>Impact:</b> {self._esc(r.security_impact)}<br/>"
                        f"<b>Configuration Guidance:</b> {self._esc(r.config_guidance)}",
                        small_style,
                    )
                )
                story.append(Spacer(1, 5))
        else:
            story.append(Paragraph("AI recommendations have not been generated for this scan yet.", small_style))

        # Limitations
        detail = serialize_scan_detail(scan)
        if detail.compliance_matrix:
            story.append(Paragraph("4. NIST SP 800-52 & RFC Compliance Matrix", h2_style))
            comp_rows = [["Standard", "Requirement", "Status"]]
            for cm in detail.compliance_matrix:
                comp_rows.append(
                    [
                        Paragraph(self._esc(cm.get("standard", "")), small_style),
                        Paragraph(self._esc(cm.get("requirement", "")), small_style),
                        Paragraph(self._esc(cm.get("status", "")), small_style),
                    ]
                )
            comp_table = Table(comp_rows, colWidths=[1.8 * inch, 4.5 * inch, 1.0 * inch])
            comp_table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#18181B")),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E4E4E7")),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ]
                )
            )
            story.append(comp_table)
            story.append(Spacer(1, 8))

        if detail.risk_explainability and detail.risk_explainability.get("feature_attributions"):
            story.append(Paragraph("5. Explainable Risk Attribution Summary", h2_style))
            story.append(Paragraph(self._esc(detail.risk_explainability.get("explanation_summary", "")), small_style))
            story.append(Spacer(1, 6))

        story.append(Paragraph("6. Assessment Limitations & Scope Notes", h2_style))
        lims = scan.limitations or ["Standard DNS and SMTP STARTTLS network scope applied."]
        for lim in lims:
            story.append(Paragraph(f"&bull; {self._esc(lim)}", small_style))

        doc.build(story)
        fname = f"securemailscope_{scan.domain.domain_name}_{scan.id[:8]}.pdf"
        return buf.getvalue(), fname

    @staticmethod
    def _csv_safe(val: Any) -> str:
        text = str(val or "")
        stripped = text.lstrip()
        if text[:1] in ("=", "+", "-", "@", "\t", "\r") or stripped[:1] in ("=", "+", "-", "@"):
            return "'" + text
        return text

    @staticmethod
    def _esc(text: Any) -> str:
        cleaned = _XML_CTRL_RE.sub("", str(text or ""))
        return (
            cleaned
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )

    def record_export(
        self,
        db_session: Any,
        scan_id: str,
        report_format: str,
        file_name: str,
        payload_bytes: bytes,
        generated_by: str | None = None,
    ) -> ReportRecord:
        checksum = hashlib.sha256(payload_bytes).hexdigest()
        rec = ReportRecord(
            scan_id=scan_id,
            generated_by=generated_by,
            report_format=report_format,
            file_name=file_name,
            checksum_sha256=checksum,
            file_size_bytes=len(payload_bytes),
        )
        db_session.add(rec)
        db_session.commit()
        return rec
