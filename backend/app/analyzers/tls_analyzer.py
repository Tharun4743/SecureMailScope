"""Module B1: Real SMTP STARTTLS, TLS Version, Cipher Suite & DANE Analyzer."""

import hashlib
import socket
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple

import certifi
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.analyzers.base import CertificateDraft, EvidenceDraft, FindingDraft, ModuleAssessmentDraft
from app.analyzers.certificate_analyzer import inspect_x509_certificate
from app.analyzers.dns_analyzer import DNSAnalyzer
from app.analyzers.mta_sts_analyzer import MTASTSAnalyzer
from app.config import get_settings
from app.schemas.common import CertificateSourceType, CheckStatus, ModuleName, Severity
from app.utils.network_guard import SSRFBlockedError, resolve_safe_ips

WEAK_CIPHER_TOKENS = ("RC4", "DES", "3DES", "MD5", "NULL", "EXP", "EXPORT", "ADH", "AECDH", "ANON")
_TLS13_SUITES = {
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
}
_MAX_SMTP_REPLY_BYTES = 65536
_MAX_SMTP_REPLY_LINES = 256
HOP_BY_HOP_NOTICE = (
    "STARTTLS provides hop-by-hop SMTP transport encryption only and does not guarantee "
    "end-to-end email encryption (use S/MIME or OpenPGP for end-to-end confidentiality)."
)


def classify_cipher_suite(
    cipher_name: str,
    bits: Optional[int],
    tls_version: Optional[str] = None,
) -> Tuple[bool, List[str]]:
    """Return (is_weak, list_of_reasons) for a negotiated OpenSSL or IANA TLS cipher suite."""
    upper = cipher_name.upper()
    reasons: List[str] = []

    is_tls13 = (tls_version == "TLSv1.3") or (upper in _TLS13_SUITES)

    for tok in WEAK_CIPHER_TOKENS:
        if tok in upper:
            reasons.append(f"Uses weak/broken primitive '{tok}'")

    if bits is not None and 0 < bits < 128:
        reasons.append(f"Effective symmetric strength {bits}-bit < 128-bit minimum")

    # Non-PFS TLS 1.2 RSA/DH static key exchange (handles both OpenSSL & IANA TLS_* naming)
    if not is_tls13 and "ECDHE" not in upper and "DHE" not in upper:
        reasons.append("Lacks Perfect Forward Secrecy (no ECDHE/DHE key exchange)")

    # Non-AEAD / CBC mode in TLS <= 1.2
    is_aead = (
        is_tls13
        or "GCM" in upper
        or "CHACHA20" in upper
        or "CCM" in upper
        or "POLY1305" in upper
    )
    if not is_aead:
        if "SHA" in upper and "SHA256" not in upper and "SHA384" not in upper and "SHA512" not in upper:
            reasons.append("Uses legacy CBC + SHA-1 MAC instead of AEAD")
        elif "CBC" in upper or "SHA256" in upper or "SHA384" in upper:
            reasons.append("Uses non-AEAD CBC cipher mode instead of GCM/ChaCha20")

    return len(reasons) > 0, reasons


def _read_smtp_reply(sock: socket.socket, timeout_sec: Optional[float] = None) -> Tuple[int, str]:
    """Read multi-line SMTP response ending with '<code> <text>' under strict size & deadline bounds."""
    lines: List[str] = []
    buffer = b""
    total_read = 0
    budget = timeout_sec if timeout_sec is not None else (sock.gettimeout() or 8.0)
    deadline = time.monotonic() + float(budget)

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("SMTP reply exceeded total wall-clock deadline.")
        sock.settimeout(remaining)
        chunk = sock.recv(4096)
        if not chunk:
            break
        total_read += len(chunk)
        if total_read > _MAX_SMTP_REPLY_BYTES:
            raise ConnectionError("SMTP server reply exceeded 64 KiB safety limit.")
        buffer += chunk
        while b"\n" in buffer:
            raw_line, buffer = buffer.split(b"\n", 1)
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r")
            lines.append(line)
            if len(lines) > _MAX_SMTP_REPLY_LINES:
                raise ConnectionError("SMTP multi-line reply exceeded maximum line limit.")
            if len(line) >= 4 and line[:3].isdigit() and line[3] == " ":
                return int(line[:3]), "\n".join(lines)
            if len(line) == 3 and line.isdigit():
                return int(line), "\n".join(lines)
    raise ConnectionError("SMTP server closed connection without a complete terminating status code.")


class TLSAnalyzer:
    """Real SMTP STARTTLS, cipher suite, certificate chain, DANE, and MTA-STS analyzer."""

    def __init__(self, dns_analyzer: DNSAnalyzer) -> None:
        self.dns = dns_analyzer
        self.mta_sts = MTASTSAnalyzer(dns_analyzer)
        self.settings = get_settings()

    def _probe_smtp_starttls(self, mx_host: str) -> Dict[str, Any]:
        """Connect to MX host on TCP/25, run EHLO + STARTTLS, and capture TLS + cert details."""
        result: Dict[str, Any] = {
            "mx_host": mx_host,
            "resolved_ip": None,
            "connected": False,
            "starttls_supported": False,
            "tls_version": None,
            "cipher_name": None,
            "cipher_bits": None,
            "legacy_tls_supported": [],
            "chain_valid": None,
            "chain_error": None,
            "cert_der": None,
            "ehlo_lines": [],
            "error": None,
        }

        ips = resolve_safe_ips(mx_host, port=25)
        connected_ip: Optional[str] = None
        last_conn_err: Optional[Exception] = None
        sock: Optional[socket.socket] = None

        for candidate_ip in ips:
            cand_sock = socket.socket(
                socket.AF_INET6 if ":" in candidate_ip else socket.AF_INET,
                socket.SOCK_STREAM,
            )
            cand_sock.settimeout(self.settings.smtp_timeout_seconds)
            try:
                cand_sock.connect((candidate_ip, 25))
                sock = cand_sock
                connected_ip = candidate_ip
                break
            except (TimeoutError, socket.timeout, OSError) as exc:
                last_conn_err = exc
                try:
                    cand_sock.close()
                except Exception:
                    pass

        if sock is None or connected_ip is None:
            raise last_conn_err or OSError(f"Unable to connect to {mx_host} on TCP/25.")

        target_ip = connected_ip
        result["resolved_ip"] = target_ip
        tls_negotiated_fallback = False

        try:
            result["connected"] = True
            code, banner = _read_smtp_reply(sock, self.settings.smtp_timeout_seconds)
            if code != 220:
                result["error"] = f"Unexpected SMTP banner ({code}): {banner}"
                return result

            sock.sendall(b"EHLO securemailscope.local\r\n")
            ehlo_code, ehlo_resp = _read_smtp_reply(sock, self.settings.smtp_timeout_seconds)
            if ehlo_code != 250:
                result["error"] = f"EHLO rejected ({ehlo_code}): {ehlo_resp}"
                return result

            ehlo_lines = [ln[4:].strip() if len(ln) > 4 else ln for ln in ehlo_resp.splitlines()]
            result["ehlo_lines"] = ehlo_lines
            has_starttls = any("STARTTLS" in ln.upper().split() for ln in ehlo_lines)
            result["starttls_supported"] = has_starttls
            if not has_starttls:
                return result

            sock.sendall(b"STARTTLS\r\n")
            tls_code, tls_resp = _read_smtp_reply(sock, self.settings.smtp_timeout_seconds)
            if tls_code != 220:
                result["error"] = f"STARTTLS command rejected ({tls_code}): {tls_resp}"
                return result

            # Perform unverified wrap first so we ALWAYS inspect cert even when expired/self-signed
            inspect_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            inspect_ctx.check_hostname = False
            inspect_ctx.verify_mode = ssl.CERT_NONE
            inspect_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            try:
                with inspect_ctx.wrap_socket(sock, server_hostname=mx_host) as tls_sock:
                    result["tls_version"] = tls_sock.version()
                    cipher_tuple = tls_sock.cipher()
                    if cipher_tuple:
                        result["cipher_name"] = cipher_tuple[0]
                        result["cipher_bits"] = cipher_tuple[2]
                    result["cert_der"] = tls_sock.getpeercert(binary_form=True)
                    try:
                        tls_sock.sendall(b"QUIT\r\n")
                    except Exception:
                        pass
            except ssl.SSLError:
                tls_negotiated_fallback = True
        finally:
            try:
                sock.close()
            except Exception:
                pass

        # Fallback probe allowing TLS 1.0/1.1 if strict TLS 1.2+ handshake failed
        if tls_negotiated_fallback:
            fb_sock = socket.socket(
                socket.AF_INET6 if ":" in target_ip else socket.AF_INET,
                socket.SOCK_STREAM,
            )
            fb_sock.settimeout(self.settings.smtp_timeout_seconds)
            try:
                fb_sock.connect((target_ip, 25))
                if _read_smtp_reply(fb_sock, self.settings.smtp_timeout_seconds)[0] == 220:
                    fb_sock.sendall(b"EHLO securemailscope.local\r\n")
                    if _read_smtp_reply(fb_sock, self.settings.smtp_timeout_seconds)[0] == 250:
                        fb_sock.sendall(b"STARTTLS\r\n")
                        if _read_smtp_reply(fb_sock, self.settings.smtp_timeout_seconds)[0] == 220:
                            fb_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                            fb_ctx.check_hostname = False
                            fb_ctx.verify_mode = ssl.CERT_NONE
                            fb_ctx.set_ciphers("ALL:@SECLEVEL=0")
                            fb_ctx.minimum_version = ssl.TLSVersion.TLSv1
                            with fb_ctx.wrap_socket(fb_sock, server_hostname=mx_host) as tsock:
                                result["tls_version"] = tsock.version()
                                cipher_tuple = tsock.cipher()
                                if cipher_tuple:
                                    result["cipher_name"] = cipher_tuple[0]
                                    result["cipher_bits"] = cipher_tuple[2]
                                result["cert_der"] = tsock.getpeercert(binary_form=True)
            finally:
                try:
                    fb_sock.close()
                except Exception:
                    pass

        # Second lightweight STARTTLS check with strict CA verification via certifi
        if result["starttls_supported"] and result["cert_der"]:
            result["chain_valid"], result["chain_error"] = self._verify_chain_over_smtp(target_ip, mx_host)
            result["legacy_tls_supported"] = self._probe_legacy_tls(target_ip, mx_host)

        return result

    def _verify_chain_over_smtp(self, target_ip: str, mx_host: str) -> Tuple[bool, Optional[str]]:
        sock = socket.socket(
            socket.AF_INET6 if ":" in target_ip else socket.AF_INET,
            socket.SOCK_STREAM,
        )
        sock.settimeout(self.settings.smtp_timeout_seconds)
        try:
            sock.connect((target_ip, 25))
            code, _ = _read_smtp_reply(sock, self.settings.smtp_timeout_seconds)
            if code != 220:
                return False, f"SMTP banner {code}"
            sock.sendall(b"EHLO securemailscope.local\r\n")
            ehlo_code, _ = _read_smtp_reply(sock, self.settings.smtp_timeout_seconds)
            if ehlo_code != 250:
                return False, f"SMTP EHLO {ehlo_code}"
            sock.sendall(b"STARTTLS\r\n")
            tls_code, _ = _read_smtp_reply(sock, self.settings.smtp_timeout_seconds)
            if tls_code != 220:
                return False, f"STARTTLS {tls_code}"
            verify_ctx = ssl.create_default_context(cafile=certifi.where())
            # Verify CA chain separately from hostname (hostname match is reported cleanly by inspect_x509_certificate)
            verify_ctx.check_hostname = False
            verify_ctx.verify_mode = ssl.CERT_REQUIRED
            with verify_ctx.wrap_socket(sock, server_hostname=mx_host):
                return True, None
        except ssl.SSLCertVerificationError as exc:
            return False, str(exc)
        except Exception as exc:
            return False, str(exc)
        finally:
            try:
                sock.close()
            except Exception:
                pass

    def _probe_legacy_tls(self, target_ip: str, mx_host: str) -> List[str]:
        """Attempt TLS 1.0 / 1.1 STARTTLS handshakes when OpenSSL permits SECLEVEL=0."""
        accepted: List[str] = []
        versions = [
            ("TLSv1", ssl.TLSVersion.TLSv1),
            ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
        ]
        for label, ver in versions:
            sock = socket.socket(
                socket.AF_INET6 if ":" in target_ip else socket.AF_INET,
                socket.SOCK_STREAM,
            )
            sock.settimeout(min(2.5, self.settings.smtp_timeout_seconds))
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                ctx.set_ciphers("ALL:@SECLEVEL=0")
                ctx.minimum_version = ver
                ctx.maximum_version = ver

                sock.connect((target_ip, 25))
                code, _ = _read_smtp_reply(sock, 2.5)
                if code != 220:
                    continue
                sock.sendall(b"EHLO securemailscope.local\r\n")
                if _read_smtp_reply(sock, 2.5)[0] != 250:
                    continue
                sock.sendall(b"STARTTLS\r\n")
                tcode, _ = _read_smtp_reply(sock, 2.5)
                if tcode != 220:
                    continue
                with ctx.wrap_socket(sock, server_hostname=mx_host) as tsock:
                    accepted.append(tsock.version() or label)
            except Exception:
                continue
            finally:
                try:
                    sock.close()
                except Exception:
                    pass
        return accepted

    def analyze(self, domain: str) -> Tuple[ModuleAssessmentDraft, List[CertificateDraft], List[FindingDraft], Optional[str]]:
        mx_res = self.dns.query_mx(domain)
        findings: List[FindingDraft] = []
        cert_drafts: List[CertificateDraft] = []
        cert_findings: List[FindingDraft] = []
        limitations: List[str] = [HOP_BY_HOP_NOTICE]

        if mx_res.status in ("TIMEOUT", "ERROR"):
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="MX_DNS_ERROR",
                    title="MX Record Resolution Failed",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.UNKNOWN,
                    expected_config=f"Valid MX DNS records for '{domain}'.",
                    technical_explanation=mx_res.error or "MX lookup failed.",
                    recommended_remediation="Verify authoritative DNS resolution and retry.",
                    deduction=0.0,
                )
            )
            return (
                ModuleAssessmentDraft(
                    module_name=ModuleName.TLS.value,
                    check_status=CheckStatus.UNKNOWN,
                    summary=f"TLS assessment inconclusive: {mx_res.error}",
                    raw_score=None,
                    findings=findings,
                    limitations=limitations + [mx_res.error or "MX lookup failed."],
                ),
                cert_drafts,
                cert_findings,
                mx_res.error,
            )

        is_null_mx = bool(mx_res.mx_records) and all(pref == 0 and host == "" for pref, host in mx_res.mx_records)
        if is_null_mx:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="MX_NULL_NO_INBOUND_MAIL",
                    title="Domain Publishes RFC 7505 Null MX (No Inbound Mail)",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.NOT_TESTED,
                    expected_config="Null MX '0 .' intentionally disables inbound SMTP delivery.",
                    technical_explanation=f"Domain '{domain}' publishes an RFC 7505 Null MX record ('0 .'), explicitly declining inbound email.",
                    recommended_remediation="Confirm this domain is not expected to receive inbound mail; ensure SPF/DMARC remain restrictive.",
                    deduction=0.0,
                )
            )
            return (
                ModuleAssessmentDraft(
                    module_name=ModuleName.TLS.value,
                    check_status=CheckStatus.NOT_TESTED,
                    summary="RFC 7505 Null MX ('0 .') published; domain does not accept inbound email.",
                    raw_score=None,
                    findings=findings,
                    limitations=limitations + ["Domain publishes RFC 7505 Null MX ('0 .'); SMTP probe skipped."],
                ),
                cert_drafts,
                cert_findings,
                "Domain publishes RFC 7505 Null MX ('0 .').",
            )

        mx_hosts = [host for _, host in mx_res.mx_records if host]
        if not mx_hosts:
            # RFC 5321 fallback check to domain A/AAAA if no MX exists
            has_a, a_err = self.dns.query_exists_a_or_aaaa(domain)
            if has_a:
                mx_hosts = [domain]
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="MX_MISSING_IMPLICIT_FALLBACK",
                        title="No Explicit MX Records (Implicit A/AAAA Fallback)",
                        severity=Severity.LOW,
                        status=CheckStatus.WARNING,
                        expected_config=f"Explicit MX records published for '{domain}'.",
                        technical_explanation="Domain lacks MX records and relies on RFC 5321 implicit A/AAAA fallback.",
                        recommended_remediation="Publish explicit MX records (or a null MX '0 .' if domain does not receive mail).",
                        deduction=10.0,
                    )
                )
            elif a_err:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="MX_DNS_ERROR",
                        title="Mail Host A/AAAA Fallback Lookup Failed",
                        severity=Severity.INFORMATIONAL,
                        status=CheckStatus.UNKNOWN,
                        expected_config=f"Resolvable MX or A/AAAA records for '{domain}'.",
                        technical_explanation="Domain has no MX records and fallback A/AAAA resolution encountered DNS errors.",
                        recommended_remediation="Verify authoritative DNS resolution and retry.",
                        deduction=0.0,
                    )
                )
                return (
                    ModuleAssessmentDraft(
                        module_name=ModuleName.TLS.value,
                        check_status=CheckStatus.UNKNOWN,
                        summary="TLS assessment inconclusive due to DNS resolution failure during MX fallback check.",
                        raw_score=None,
                        findings=findings,
                        limitations=limitations + ["DNS error during MX fallback A/AAAA resolution."],
                    ),
                    cert_drafts,
                    cert_findings,
                    "Fallback A/AAAA lookup failed.",
                )
            else:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="MX_MISSING",
                        title="No MX or Mail Host Records Found",
                        severity=Severity.INFORMATIONAL,
                        status=CheckStatus.NOT_TESTED,
                        expected_config="Valid MX records pointing to mail exchangers.",
                        technical_explanation=f"Domain '{domain}' publishes no MX or A/AAAA mail targets.",
                        recommended_remediation="Publish MX records if the domain receives inbound email.",
                        deduction=0.0,
                    )
                )
                return (
                    ModuleAssessmentDraft(
                        module_name=ModuleName.TLS.value,
                        check_status=CheckStatus.NOT_TESTED,
                        summary="No MX targets discovered; SMTP TLS test skipped.",
                        raw_score=None,
                        findings=findings,
                        limitations=limitations + ["No MX targets discovered."],
                    ),
                    cert_drafts,
                    cert_findings,
                    "No MX records published.",
                )

        # Assess MTA-STS & TLS-RPT
        mta_findings, mta_meta, mta_deduction = self.mta_sts.analyze(domain, mx_hosts)
        findings.extend(mta_findings)

        # Probe up to top 2 MX hosts via real SMTP STARTTLS
        probe_results: List[Dict[str, Any]] = []
        dane_records: Dict[str, Any] = {}
        unreachable_errors: List[str] = []

        for mx_host in mx_hosts[:2]:
            tlsa_res = self.dns.query_tlsa(mx_host, port=25)
            dane_records[mx_host] = {
                "tlsa_records": tlsa_res.records,
                "dnssec_ad": tlsa_res.dnssec_ad,
            }

            try:
                probe = self._probe_smtp_starttls(mx_host)
            except SSRFBlockedError as exc:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="SMTP_SSRF_BLOCKED",
                        title=f"MX Host '{mx_host}' Blocked by SSRF Guard"[:250],
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="MX host resolving strictly to public IP addresses.",
                        technical_explanation=str(exc),
                        recommended_remediation="Remove internal/loopback IP addresses from public MX DNS records.",
                        deduction=40.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="ssrf_guard",
                                source=mx_host[:250],
                                observed_value=str(exc),
                            )
                        ],
                    )
                )
                continue
            except ssl.SSLError as exc:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="SMTP_TLS_HANDSHAKE_FAILED",
                        title=f"SMTP STARTTLS Handshake Failed on '{mx_host}'"[:250],
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="Valid TLS 1.2/1.3 STARTTLS handshake on port 25.",
                        technical_explanation=f"STARTTLS was offered by '{mx_host}', but TLS negotiation failed: {exc}",
                        recommended_remediation="Inspect MTA TLS ciphers, minimum protocol version, and server key configuration.",
                        deduction=40.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="smtp_tls_error",
                                source=mx_host[:250],
                                observed_value=str(exc),
                            )
                        ],
                    )
                )
                continue
            except (TimeoutError, socket.timeout, OSError, ValueError, UnicodeError) as exc:
                unreachable_errors.append(f"{mx_host}: {exc}")
                continue

            probe_results.append(
                {k: v for k, v in probe.items() if k != "cert_der"}
            )

            if not probe["connected"] or probe["error"]:
                unreachable_errors.append(f"{mx_host}: {probe.get('error') or 'Connection failed'}")
                continue

            if not probe["starttls_supported"]:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="SMTP_NO_STARTTLS",
                        title=f"MX Server '{mx_host}' Does Not Advertise STARTTLS",
                        severity=Severity.CRITICAL,
                        status=CheckStatus.FAIL,
                        expected_config="EHLO response advertising STARTTLS.",
                        technical_explanation=(
                            f"Mail exchanger '{mx_host}' ({probe['resolved_ip']}) does not support STARTTLS, "
                            "forcing inbound email transmission in plaintext."
                        ),
                        recommended_remediation="Enable STARTTLS with TLS 1.2/1.3 and a valid CA certificate on port 25.",
                        deduction=60.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="smtp_ehlo",
                                source=mx_host,
                                observed_value=", ".join(probe["ehlo_lines"]) or "(no extensions)",
                                raw_payload={"mx_host": mx_host, "ip": probe["resolved_ip"]},
                            )
                        ],
                    )
                )
                continue

            tls_ver = probe["tls_version"] or "Unknown"
            cipher_name = probe["cipher_name"] or "Unknown"
            cipher_bits = int(probe["cipher_bits"] or 0)
            is_weak_cipher, cipher_reasons = classify_cipher_suite(cipher_name, cipher_bits, tls_ver)

            if tls_ver in ("TLSv1", "TLSv1.0", "TLSv1.1"):
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="SMTP_DEPRECATED_TLS_NEGOTIATED",
                        title=f"MX '{mx_host}' Negotiated Deprecated {tls_ver}",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="TLSv1.2 or TLSv1.3.",
                        technical_explanation=f"SMTP STARTTLS negotiated obsolete {tls_ver}.",
                        recommended_remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2+ on the MTA.",
                        deduction=35.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="smtp_tls_handshake",
                                source=mx_host,
                                observed_value=f"{tls_ver} / {cipher_name} ({cipher_bits}-bit)",
                            )
                        ],
                    )
                )

            if probe["legacy_tls_supported"]:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="SMTP_LEGACY_TLS_ACCEPTED",
                        title=f"MX '{mx_host}' Still Accepts Deprecated {', '.join(probe['legacy_tls_supported'])}",
                        severity=Severity.MEDIUM,
                        status=CheckStatus.WARNING,
                        expected_config="Disable SSLv3, TLS 1.0, and TLS 1.1; support TLS 1.2 and TLS 1.3 only.",
                        technical_explanation=(
                            f"Active probing confirmed '{mx_host}' accepts deprecated protocol(s): "
                            f"{', '.join(probe['legacy_tls_supported'])}."
                        ),
                        recommended_remediation="Disable TLS 1.0 and TLS 1.1 in Postfix/Exchange/MTA TLS settings.",
                        deduction=15.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="smtp_legacy_tls_probe",
                                source=mx_host,
                                observed_value=", ".join(probe["legacy_tls_supported"]),
                            )
                        ],
                    )
                )

            if is_weak_cipher:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="SMTP_WEAK_CIPHER",
                        title=f"Weak Cipher Suite Negotiated on '{mx_host}' ({cipher_name})",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="AEAD + PFS cipher suites (TLS_AES_256_GCM_SHA384, ECDHE-*-GCM-SHA256, CHACHA20).",
                        technical_explanation=f"Cipher '{cipher_name}': {'; '.join(cipher_reasons)}.",
                        recommended_remediation="Configure strong AEAD/PFS cipher order and disable CBC/RC4/3DES/non-PFS suites.",
                        deduction=25.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="smtp_cipher",
                                source=mx_host,
                                observed_value=f"{tls_ver} | {cipher_name} ({cipher_bits}-bit)",
                                raw_payload={"reasons": cipher_reasons},
                            )
                        ],
                    )
                )
            else:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="SMTP_STARTTLS_VERIFIED",
                        title=f"MX '{mx_host}' Supports STARTTLS ({tls_ver} / {cipher_name})",
                        severity=Severity.INFORMATIONAL,
                        status=CheckStatus.PASS,
                        expected_config="STARTTLS with TLS 1.2/1.3 and strong AEAD+PFS cipher suite.",
                        technical_explanation=(
                            f"Verified live SMTP STARTTLS on '{mx_host}' ({probe['resolved_ip']}) negotiating "
                            f"{tls_ver} with {cipher_name} ({cipher_bits}-bit). {HOP_BY_HOP_NOTICE}"
                        ),
                        recommended_remediation="Ensure MTA-STS or DANE is enforced to prevent active STARTTLS downgrade.",
                        deduction=0.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="smtp_tls_handshake",
                                source=mx_host,
                                observed_value=f"{tls_ver} | {cipher_name} ({cipher_bits}-bit)",
                                raw_payload={"mx_host": mx_host, "ip": probe["resolved_ip"], "tls_version": tls_ver, "cipher": cipher_name},
                            )
                        ],
                    )
                )

            if probe["cert_der"]:
                try:
                    cert_obj = x509.load_der_x509_certificate(probe["cert_der"])
                    c_draft, c_findings = inspect_x509_certificate(
                        cert_obj,
                        source_type=CertificateSourceType.SMTP_TLS.value,
                        target_hostname=mx_host,
                        chain_valid=probe["chain_valid"],
                    )
                    c_draft.raw_metadata["chain_error"] = probe["chain_error"]
                    cert_drafts.append(c_draft)
                    cert_findings.extend(c_findings)
                except Exception as exc:
                    cert_findings.append(
                        FindingDraft(
                            module_name=ModuleName.CERTIFICATES.value,
                            rule_id="CERT_PARSE_ERROR",
                            title=f"Malformed Peer X.509 Certificate from '{mx_host}'"[:250],
                            severity=Severity.HIGH,
                            status=CheckStatus.FAIL,
                            expected_config="Valid ASN.1 DER X.509 certificate returned during TLS handshake.",
                            technical_explanation=f"Could not parse peer certificate bytes: {exc}",
                            recommended_remediation="Redeploy a valid DER-encoded X.509 certificate chain on the mail exchanger.",
                            deduction=40.0,
                        )
                    )

                # RFC 7672 DANE TLSA evaluation when TLSA records are published
                if tlsa_res.records:
                    cert_der = probe["cert_der"]
                    spki_der = None
                    try:
                        parsed_for_spki = x509.load_der_x509_certificate(cert_der)
                        spki_der = parsed_for_spki.public_key().public_bytes(
                            encoding=serialization.Encoding.DER,
                            format=serialization.PublicFormat.SubjectPublicKeyInfo,
                        )
                    except Exception:
                        spki_der = None

                    if not tlsa_res.dnssec_ad:
                        findings.append(
                            FindingDraft(
                                module_name=ModuleName.TLS.value,
                                rule_id="DANE_NO_DNSSEC",
                                title=f"DANE TLSA Published Without DNSSEC Validation on '{mx_host}'"[:250],
                                severity=Severity.MEDIUM,
                                status=CheckStatus.WARNING,
                                expected_config="DNSSEC-signed TLSA record with AD bit set (RFC 7672).",
                                technical_explanation="TLSA records exist but DNSSEC AD bit was not verified by resolver.",
                                recommended_remediation="Ensure DNSSEC signing is enabled on the MX parent zone.",
                                deduction=10.0,
                            )
                        )
                    elif spki_der is not None:
                        matched_any = False
                        for rec in tlsa_res.records:
                            parts = rec.split()
                            if len(parts) < 4:
                                continue
                            try:
                                usage, selector, mtype = int(parts[0]), int(parts[1]), int(parts[2])
                            except ValueError:
                                continue
                            hex_data = "".join(parts[3:]).lower()
                            if usage not in (2, 3):
                                continue
                            subject_bytes = cert_der if selector == 0 else (spki_der if selector == 1 else None)
                            if subject_bytes is None:
                                continue
                            if mtype == 0:
                                actual_hex = subject_bytes.hex().lower()
                            elif mtype == 1:
                                actual_hex = hashlib.sha256(subject_bytes).hexdigest().lower()
                            elif mtype == 2:
                                actual_hex = hashlib.sha512(subject_bytes).hexdigest().lower()
                            else:
                                continue
                            if actual_hex == hex_data:
                                matched_any = True
                                break
                        if matched_any:
                            findings.append(
                                FindingDraft(
                                    module_name=ModuleName.TLS.value,
                                    rule_id="DANE_TLSA_VERIFIED",
                                    title=f"DANE TLSA Verified for '{mx_host}'"[:250],
                                    severity=Severity.INFORMATIONAL,
                                    status=CheckStatus.PASS,
                                    expected_config="DNSSEC-validated TLSA digest matching live SMTP certificate/SPKI.",
                                    technical_explanation=f"Live STARTTLS certificate matched DNSSEC-validated TLSA record at _{25}._tcp.{mx_host}.",
                                    recommended_remediation="Update TLSA records cleanly during certificate rollovers (RFC 7671).",
                                    deduction=0.0,
                                )
                            )
                        else:
                            findings.append(
                                FindingDraft(
                                    module_name=ModuleName.TLS.value,
                                    rule_id="DANE_TLSA_MISMATCH",
                                    title=f"DANE TLSA Digest Mismatch on '{mx_host}'"[:250],
                                    severity=Severity.CRITICAL,
                                    status=CheckStatus.FAIL,
                                    expected_config="Live SMTP certificate or SPKI matching published TLSA records.",
                                    technical_explanation="Published DANE TLSA records did not match the presented SMTP leaf certificate/SPKI.",
                                    recommended_remediation="Synchronize _25._tcp TLSA DNS records with the active MX certificate immediately.",
                                    deduction=35.0,
                                )
                            )

        # If ALL MX probes failed due to port 25 timeout/refusal, report NOT TESTED cleanly
        smtp_unreachable_msg: Optional[str] = None
        if not probe_results and unreachable_errors:
            smtp_unreachable_msg = (
                "SMTP port 25 connection failed or timed out for all MX hosts "
                f"({'; '.join(unreachable_errors)}). Outbound port 25 may be restricted by the local ISP or firewall."
            )
            limitations.append(smtp_unreachable_msg)
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="SMTP_PORT25_UNREACHABLE",
                    title="Live SMTP Port 25 Probe Inconclusive / Unreachable",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.NOT_TESTED,
                    expected_config="Reachable TCP/25 SMTP STARTTLS endpoint on MX host(s).",
                    technical_explanation=smtp_unreachable_msg,
                    recommended_remediation="Run SecureMailScope from a host allowing outbound TCP/25 or verify firewall rules.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="smtp_network_error",
                            source=domain,
                            observed_value=smtp_unreachable_msg,
                            raw_payload={"errors": unreachable_errors},
                        )
                    ],
                )
            )
            mta_failed = any(f.status == CheckStatus.FAIL for f in mta_findings)
            return (
                ModuleAssessmentDraft(
                    module_name=ModuleName.TLS.value,
                    check_status=(
                        CheckStatus.FAIL
                        if mta_failed
                        else CheckStatus.WARNING
                        if mta_deduction > 0
                        else CheckStatus.NOT_TESTED
                    ),
                    summary=f"SMTP STARTTLS inconclusive ({unreachable_errors[0]}); MTA-STS/TLS-RPT evaluated via DNS/HTTPS.",
                    raw_score=None,
                    findings=findings,
                    limitations=limitations,
                    metadata={
                        "mx_hosts": mx_hosts,
                        "probe_results": probe_results,
                        "smtp_probed": False,
                        "mta_sts_tested": bool(mta_meta.get("mta_sts_tested")),
                        "mta_sts": mta_meta,
                        "dane": dane_records,
                    },
                ),
                cert_drafts,
                cert_findings,
                smtp_unreachable_msg,
            )

        total_deduction = sum(f.deduction for f in findings)
        raw_score = max(0.0, round(100.0 - total_deduction, 2))
        if any(f.status == CheckStatus.FAIL for f in findings):
            overall_status = CheckStatus.FAIL
        elif any(f.status == CheckStatus.WARNING for f in findings):
            overall_status = CheckStatus.WARNING
        else:
            overall_status = CheckStatus.PASS

        return (
            ModuleAssessmentDraft(
                module_name=ModuleName.TLS.value,
                check_status=overall_status,
                summary=f"Tested {len(probe_results)} MX host(s) via SMTP STARTTLS; MTA-STS & TLS-RPT assessed.",
                raw_score=raw_score,
                findings=findings,
                limitations=limitations,
                metadata={
                    "mx_hosts": mx_hosts,
                    "probe_results": probe_results,
                    "smtp_probed": bool(probe_results),
                    "mta_sts_tested": bool(mta_meta.get("mta_sts_tested")),
                    "mta_sts": mta_meta,
                    "dane": dane_records,
                    "hop_by_hop_notice": HOP_BY_HOP_NOTICE,
                },
            ),
            cert_drafts,
            cert_findings,
            None,
        )
