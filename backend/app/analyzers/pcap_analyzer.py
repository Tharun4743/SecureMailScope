"""Passive PCAP / PCAPNG Forensic Analyzer for SMTP, IMAP, and POP3 Cryptographic Sessions."""

from __future__ import annotations

from typing import Any, Dict, List

from cryptography import x509

from app.analyzers.base import CertificateDraft, EvidenceDraft, FindingDraft, ModuleAssessmentDraft
from app.analyzers.certificate_analyzer import inspect_x509_certificate
from app.analyzers.tls_analyzer import classify_cipher_suite
from app.schemas.common import CertificateSourceType, CheckStatus, ModuleName, Severity
from app.utils.pcap_parser import (
    IMPLICIT_TLS_PORTS,
    ReconstructedMailSession,
    reconstruct_mail_sessions,
)


class PcapAnalyzer:
    """Evaluates reconstructed passive network mail sessions for TLS, downgrade, and cert strength."""

    def analyze(self, raw_bytes: bytes, filename: str) -> Dict[str, Any]:
        sessions: List[ReconstructedMailSession] = reconstruct_mail_sessions(raw_bytes)
        if not sessions:
            raise ValueError(
                "No SMTP (25/465/587), IMAP (143/993), or POP3 (110/995) TCP flows found in the capture file."
            )

        tls_findings: List[FindingDraft] = []
        cert_findings: List[FindingDraft] = []
        cert_drafts: List[CertificateDraft] = []
        limitations: List[str] = [
            f"Passive capture '{filename}' reconstructed from TCP/TLS payloads only; live DNS SPF/DKIM/DMARC records were not probed."
        ]

        MAX_ANALYZED_SESSIONS = 250
        analyzed_sessions = sessions[:MAX_ANALYZED_SESSIONS]
        if len(sessions) > MAX_ANALYZED_SESSIONS:
            limitations.append(
                f"Capture contained {len(sessions)} mail flows; inspected the first {MAX_ANALYZED_SESSIONS} streams to bound forensic processing."
            )

        tls_deduction = 0.0
        cert_deduction = 0.0
        probe_results_for_crypto: List[Dict[str, Any]] = []
        session_summaries: List[Dict[str, Any]] = []
        target_host_label = filename

        for sess in analyzed_sessions:
            endpoint_label = (sess.sni_hostname or f"{sess.server_ip}:{sess.server_port}")[:200]
            if target_host_label == filename and sess.sni_hostname:
                target_host_label = sess.sni_hostname

            if sess.downgrade_indicator:
                tls_deduction += 35.0
                tls_findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="PCAP_STARTTLS_DOWNGRADE",
                        title=f"{sess.protocol} STARTTLS Stripping / Cleartext Downgrade Indicator ({endpoint_label})"[:250],
                        severity=Severity.CRITICAL,
                        status=CheckStatus.FAIL,
                        expected_config="Unmodified STARTTLS/TLSv1.2+ handshake without plaintext fallback (RFC 8314 / RFC 8996).",
                        technical_explanation=sess.downgrade_indicator,
                        recommended_remediation=(
                            "Enforce mandatory TLS submission/access ports (465/993/995), publish strict MTA-STS + DANE, "
                            "and disable TLS < 1.2 on mail relays."
                        ),
                        deduction=35.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="pcap_tcp_stream",
                                source=endpoint_label,
                                observed_value=f"{sess.protocol} {sess.client_ip}:{sess.client_port} -> {sess.server_ip}:{sess.server_port} | {sess.downgrade_indicator}",
                                raw_payload={"preamble": sess.preamble_snippets},
                            )
                        ],
                    )
                )

            if sess.plaintext_auth_detected:
                tls_deduction += 40.0
                tls_findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="PCAP_PLAINTEXT_AUTH",
                        title=f"Unencrypted {sess.protocol} Authentication Credentials Observed ({endpoint_label})"[:250],
                        severity=Severity.CRITICAL,
                        status=CheckStatus.FAIL,
                        expected_config="Authentication strictly inside TLS >= 1.2 encrypted tunnel.",
                        technical_explanation=(
                            f"Client authenticated over cleartext {sess.protocol} before any TLS upgrade on port {sess.server_port}."
                        ),
                        recommended_remediation="Disable plaintext authentication prior to STARTTLS and enforce implicit TLS.",
                        deduction=40.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="pcap_cleartext_auth",
                                source=endpoint_label,
                                observed_value=" | ".join(sess.preamble_snippets) or f"Cleartext {sess.protocol} auth",
                                raw_payload={"port": sess.server_port},
                            )
                        ],
                    )
                )

            if sess.tls_detected:
                ver = sess.negotiated_tls_version
                cipher = sess.negotiated_cipher
                bits = sess.cipher_bits or 0
                if ver in ("SSLv3", "TLSv1.0", "TLSv1.1"):
                    tls_deduction += 35.0
                    tls_findings.append(
                        FindingDraft(
                            module_name=ModuleName.TLS.value,
                            rule_id="PCAP_DEPRECATED_TLS_VERSION",
                            title=f"Deprecated {ver} Negotiated in Captured {sess.protocol} Session ({endpoint_label})"[:250],
                            severity=Severity.HIGH,
                            status=CheckStatus.FAIL,
                            expected_config="TLSv1.2 or TLSv1.3 exclusively (RFC 8996 / NIST SP 800-52 Rev. 2).",
                            technical_explanation=f"ServerHello selected deprecated protocol version {ver} with cipher {cipher or 'unknown'}.",
                            recommended_remediation="Disable SSLv3, TLSv1.0, and TLSv1.1 in MTA/MDA TLS configuration.",
                            deduction=35.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="pcap_tls_handshake",
                                    source=endpoint_label,
                                    observed_value=f"Negotiated {ver} | Cipher: {cipher}",
                                    raw_payload={"offered": sess.offered_tls_versions, "negotiated": ver, "cipher": cipher},
                                )
                            ],
                        )
                    )

                if cipher:
                    weak, reasons = classify_cipher_suite(cipher, bits, ver)
                    if weak:
                        tls_deduction += 25.0
                        tls_findings.append(
                            FindingDraft(
                                module_name=ModuleName.TLS.value,
                                rule_id="PCAP_WEAK_CIPHER",
                                title=f"Weak Cipher Suite Negotiated in Capture ({cipher})"[:250],
                                severity=Severity.HIGH,
                                status=CheckStatus.FAIL,
                                expected_config="AEAD cipher with Ephemeral Key Exchange (ECDHE/DHE + AES-GCM/ChaCha20).",
                                technical_explanation=f"Captured handshake negotiated '{cipher}': {'; '.join(reasons)}.",
                                recommended_remediation="Configure high-priority ECDHE-AEAD ciphers and disable RC4/3DES/CBC/RSA-KEX.",
                                deduction=25.0,
                                evidences=[
                                    EvidenceDraft(
                                        evidence_type="pcap_tls_cipher",
                                        source=endpoint_label,
                                        observed_value=f"{cipher} ({bits}-bit)",
                                        raw_payload={"reasons": reasons},
                                    )
                                ],
                            )
                        )

                probe_results_for_crypto.append(
                    {
                        "mx_host": endpoint_label,
                        "starttls_supported": True,
                        "tls_version": ver,
                        "cipher_name": cipher,
                        "cipher_bits": bits,
                        "legacy_tls_supported": [ver] if ver in ("SSLv3", "TLSv1.0", "TLSv1.1") else [],
                    }
                )

            # Parse extracted TLS Certificates from the handshake stream (leaf only gets SNI hostname check)
            for cert_idx, der_cert in enumerate(sess.certificates_der):
                try:
                    parsed_cert = x509.load_der_x509_certificate(der_cert)
                    cd, c_findings = inspect_x509_certificate(
                        cert=parsed_cert,
                        source_type=CertificateSourceType.SMTP_TLS.value,
                        target_hostname=sess.sni_hostname if cert_idx == 0 else None,
                        chain_valid=None,
                    )
                    if cert_idx > 0:
                        c_findings = [f for f in c_findings if f.rule_id != "CERT_SELF_SIGNED"]
                    cd.raw_metadata = {
                        **cd.raw_metadata,
                        "capture_source": "passive_pcap",
                        "mail_protocol": sess.protocol,
                        "port": sess.server_port,
                        "chain_position": cert_idx,
                    }
                    cert_drafts.append(cd)
                    cert_findings.extend(c_findings)
                    cert_deduction += sum(f.deduction for f in c_findings)
                except Exception:
                    continue

            session_summaries.append(
                {
                    "session_id": sess.session_id,
                    "protocol": sess.protocol,
                    "client": f"{sess.client_ip}:{sess.client_port}",
                    "server": f"{sess.server_ip}:{sess.server_port}",
                    "sni_hostname": sess.sni_hostname,
                    "packet_count": sess.packet_count,
                    "tls_mode": (
                        "Implicit TLS"
                        if sess.server_port in IMPLICIT_TLS_PORTS and sess.tls_detected
                        else "Implicit TLS Port (No Handshake Captured)"
                        if sess.server_port in IMPLICIT_TLS_PORTS
                        else "STARTTLS"
                        if sess.starttls_succeeded
                        else "Plaintext / Downgraded"
                    ),
                    "downgrade_suspected": bool(sess.downgrade_indicator),
                    "plaintext_auth": sess.plaintext_auth_detected,
                    "tls_version": sess.negotiated_tls_version,
                    "cipher_suite": sess.negotiated_cipher,
                    "cipher_bits": sess.cipher_bits,
                    "certificates_found": len(sess.certificates_der),
                }
            )

        if not tls_findings:
            tls_findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="PCAP_TLS_STRONG",
                    title="Captured Mail Sessions Enforce Strong TLS Handshakes",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="TLSv1.2/TLSv1.3 with AEAD/PFS cipher suites and zero cleartext leakage.",
                    technical_explanation=f"Analyzed {len(sessions)} captured mail flow(s) with valid TLS negotiation and no downgrade signs.",
                    recommended_remediation="Maintain current TLS baseline and enable MTA-STS/DANE if not yet active.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="pcap_session_summary",
                            source=filename,
                            observed_value=f"{len(sessions)} mail session(s) verified cleanly",
                            raw_payload={"sessions": session_summaries},
                        )
                    ],
                )
            )

        tls_score = max(0.0, round(100.0 - min(100.0, tls_deduction), 2))
        tls_status = (
            CheckStatus.FAIL
            if any(f.status == CheckStatus.FAIL for f in tls_findings)
            else CheckStatus.WARNING
            if any(f.status == CheckStatus.WARNING for f in tls_findings)
            else CheckStatus.PASS
        )

        tls_mod = ModuleAssessmentDraft(
            module_name=ModuleName.TLS.value,
            check_status=tls_status,
            summary=f"Passively reconstructed {len(sessions)} email stream(s) from '{filename}'.",
            raw_score=tls_score,
            findings=tls_findings,
            metadata={"pcap_sessions": session_summaries, "probe_results": probe_results_for_crypto},
            limitations=limitations,
        )

        if cert_drafts:
            cert_score = max(0.0, round(100.0 - min(100.0, cert_deduction), 2))
            cert_status = (
                CheckStatus.FAIL
                if any(f.status == CheckStatus.FAIL for f in cert_findings)
                else CheckStatus.WARNING
                if any(f.status == CheckStatus.WARNING for f in cert_findings)
                else CheckStatus.PASS
            )
            cert_mod = ModuleAssessmentDraft(
                module_name=ModuleName.CERTIFICATES.value,
                check_status=cert_status,
                summary=f"Extracted and inspected {len(cert_drafts)} X.509 certificate(s) from PCAP TLS handshakes.",
                raw_score=cert_score,
                findings=cert_findings,
                metadata={"certificate_count": len(cert_drafts)},
            )
        else:
            cert_mod = ModuleAssessmentDraft(
                module_name=ModuleName.CERTIFICATES.value,
                check_status=CheckStatus.NOT_TESTED,
                summary="No TLS Certificate handshake messages observed in the capture file.",
                raw_score=None,
                findings=[
                    FindingDraft(
                        module_name=ModuleName.CERTIFICATES.value,
                        rule_id="PCAP_NO_CERT_EXTRACTED",
                        title="No TLS Certificate Payload Found in Capture",
                        severity=Severity.INFORMATIONAL,
                        status=CheckStatus.NOT_TESTED,
                        expected_config="TLS Server Certificate message (0x0b) or TLSv1.2 full handshake.",
                        technical_explanation="Capture contained no plaintext X.509 Certificate handshake payload (TLSv1.3 encrypts certificate messages or handshake used session resumption).",
                        recommended_remediation="Capture a fresh TLS 1.2 handshake or inspect the endpoint certificate directly via Domain Scanner.",
                        deduction=0.0,
                    )
                ],
                limitations=["No unencrypted X.509 Certificate handshake messages extracted from capture."],
            )

        return {
            "target_label": target_host_label,
            "sessions": session_summaries,
            "tls_module": tls_mod,
            "cert_module": cert_mod,
            "certificates": cert_drafts,
            "limitations": limitations,
        }
