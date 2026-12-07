"""Module C: Real Digital Certificate, S/MIME, OpenPGP & .eml Artifact Analyzer."""

import hashlib
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs7

from app.analyzers.base import CertificateDraft, EvidenceDraft, FindingDraft, ModuleAssessmentDraft
from app.schemas.common import CertificateSourceType, CheckStatus, ModuleName, Severity
from app.utils.eml_parser import inspect_eml_safely
from app.utils.openpgp_parser import PrivateKeyRejectedError, inspect_openpgp_public_key

_PEM_CERT_RE = re.compile(
    b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
    re.DOTALL,
)

_PRIVATE_KEY_MARKERS = (
    b"BEGIN PRIVATE KEY",
    b"BEGIN RSA PRIVATE KEY",
    b"BEGIN EC PRIVATE KEY",
    b"BEGIN DSA PRIVATE KEY",
    b"BEGIN ENCRYPTED PRIVATE KEY",
    b"BEGIN OPENSSH PRIVATE KEY",
    b"PGP PRIVATE KEY BLOCK",
)


def _reject_if_private_key(raw_bytes: bytes) -> None:
    for marker in _PRIVATE_KEY_MARKERS:
        if marker in raw_bytes:
            raise PrivateKeyRejectedError(
                "Private key material detected and rejected. SecureMailScope never requests or accepts private keys."
            )


def _match_hostname(hostname: str, pattern: str) -> bool:
    host = hostname.lower().rstrip(".")
    pat = pattern.lower().rstrip(".")
    if not host or not pat or any(ch in pat for ch in ("?", "[", "]")):
        return False
    if pat.startswith("*."):
        base = pat[2:]
        if not base or "." not in base or "*" in base:
            return False
        if "." in host:
            left, rest = host.split(".", 1)
            return bool(left) and rest == base
        return False
    if "*" in pat:
        return False
    return host == pat


def inspect_x509_certificate(
    cert: x509.Certificate,
    source_type: str = CertificateSourceType.UPLOADED_X509.value,
    target_hostname: Optional[str] = None,
    chain_valid: Optional[bool] = None,
) -> Tuple[CertificateDraft, List[FindingDraft]]:
    """Inspect a single X.509 certificate and produce cryptographic findings."""
    now = datetime.now(timezone.utc)
    subject = cert.subject.rfc4514_string() or "(empty subject)"
    issuer = cert.issuer.rfc4514_string() or "(empty issuer)"
    serial_hex = format(cert.serial_number, "x").upper()
    fingerprint = cert.fingerprint(hashes.SHA256()).hex().upper()

    # Extract Subject Alternative Names
    san_list: List[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        for name in san_ext.value:
            san_list.append(str(name.value))
    except (x509.ExtensionNotFound, x509.DuplicateExtension, ValueError):
        pass

    # Key algorithm, size, and curve
    pub = cert.public_key()
    key_algo = "Unknown"
    key_size: Optional[int] = None
    ecc_curve: Optional[str] = None
    weak_flags: List[str] = []

    if isinstance(pub, rsa.RSAPublicKey):
        key_algo = "RSA"
        key_size = pub.key_size
        if key_size < 1024:
            weak_flags.append(f"Critically weak RSA key ({key_size}-bit < 2048-bit)")
        elif key_size < 2048:
            weak_flags.append(f"Insufficient RSA key strength ({key_size}-bit < 2048-bit)")
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_algo = "ECDSA"
        ecc_curve = pub.curve.name
        key_size = pub.curve.key_size
        if key_size < 224:
            weak_flags.append(f"Weak ECC curve '{ecc_curve}' ({key_size}-bit < 224-bit)")
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        key_algo = "Ed25519"
        ecc_curve = "Ed25519"
        key_size = 256
    elif isinstance(pub, ed448.Ed448PublicKey):
        key_algo = "Ed448"
        ecc_curve = "Ed448"
        key_size = 448
    elif isinstance(pub, dsa.DSAPublicKey):
        key_algo = "DSA"
        key_size = pub.key_size
        weak_flags.append("Deprecated DSA public key algorithm")

    # Signature & hash algorithms
    sig_oid_name = cert.signature_algorithm_oid._name if cert.signature_algorithm_oid else "unknown"
    sig_hash_name: Optional[str] = None
    try:
        if cert.signature_hash_algorithm is not None:
            sig_hash_name = cert.signature_hash_algorithm.name.upper()
    except Exception:
        sig_hash_name = None

    if sig_hash_name in ("MD5", "SHA1"):
        weak_flags.append(f"Deprecated certificate signature hash '{sig_hash_name}'")
    elif "sha1" in sig_oid_name.lower() or "md5" in sig_oid_name.lower():
        weak_flags.append(f"Deprecated certificate signature algorithm '{sig_oid_name}'")

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    is_expired = now > not_after
    not_yet_valid = now < not_before
    is_self_signed = cert.subject == cert.issuer

    days_remaining = int((not_after - now).total_seconds() // 86400)

    hostname_match: Optional[bool] = None
    if target_hostname:
        candidates = list(san_list)
        if not candidates:
            cn_attrs = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
            candidates = [str(attr.value) for attr in cn_attrs]
        hostname_match = any(_match_hostname(target_hostname, pat) for pat in candidates)

    if is_expired:
        weak_flags.append("Certificate has expired")
    if is_self_signed:
        weak_flags.append("Self-signed certificate (untrusted root)")
    if chain_valid is False:
        weak_flags.append("Certificate chain failed CA trust verification")
    if hostname_match is False:
        weak_flags.append(f"Hostname '{target_hostname}' does not match certificate SANs")

    draft = CertificateDraft(
        source_type=source_type,
        subject=subject,
        issuer=issuer,
        serial_number=serial_hex,
        san_list=san_list,
        key_algorithm=key_algo,
        key_size=key_size,
        ecc_curve=ecc_curve,
        signature_algorithm=sig_oid_name,
        hash_algorithm=sig_hash_name or sig_oid_name,
        not_before=not_before,
        not_after=not_after,
        is_expired=is_expired,
        is_self_signed=is_self_signed,
        chain_valid=chain_valid,
        hostname_match=hostname_match,
        weak_crypto_flags=weak_flags,
        fingerprint_sha256=fingerprint,
        raw_metadata={
            "days_remaining": days_remaining,
            "not_yet_valid": not_yet_valid,
            "version": cert.version.name,
        },
    )

    findings: List[FindingDraft] = []
    evidence = EvidenceDraft(
        evidence_type="x509_certificate",
        source=(target_hostname or subject)[:250],
        observed_value=(
            f"Subject={subject} | Issuer={issuer} | Key={key_algo} {key_size or ''}-bit "
            f"| Sig={sig_oid_name} | Valid={not_before.date()}..{not_after.date()}"
        ),
        raw_payload={
            "subject": subject,
            "issuer": issuer,
            "san_list": san_list,
            "key_algorithm": key_algo,
            "key_size": key_size,
            "ecc_curve": ecc_curve,
            "signature_algorithm": sig_oid_name,
            "hash_algorithm": sig_hash_name,
            "fingerprint_sha256": fingerprint,
        },
    )

    if is_expired:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_EXPIRED",
                title="Digital Certificate Has Expired",
                severity=Severity.CRITICAL,
                status=CheckStatus.FAIL,
                expected_config="Certificate within valid NotBefore..NotAfter window.",
                technical_explanation=f"Certificate '{subject}' expired on {not_after.isoformat()}.",
                recommended_remediation="Renew and deploy a valid CA-signed certificate immediately.",
                deduction=55.0,
                evidences=[evidence],
            )
        )
    elif not_yet_valid:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_NOT_YET_VALID",
                title="Certificate Validity Period Has Not Started",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                expected_config="NotBefore <= current UTC timestamp.",
                technical_explanation=f"Certificate is not valid until {not_before.isoformat()}.",
                recommended_remediation="Verify system clock or deploy the currently active certificate.",
                deduction=40.0,
                evidences=[evidence],
            )
        )
    elif days_remaining <= 30:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_EXPIRING_SOON",
                title=f"Certificate Expires in {days_remaining} Days",
                severity=Severity.MEDIUM,
                status=CheckStatus.WARNING,
                expected_config=">= 30 days remaining validity with automated renewal.",
                technical_explanation=f"Certificate expires on {not_after.isoformat()} ({days_remaining} days left).",
                recommended_remediation="Schedule automated certificate renewal (e.g., ACME) before expiration.",
                deduction=12.0,
                evidences=[evidence],
            )
        )

    if is_self_signed:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_SELF_SIGNED",
                title="Self-Signed Certificate Detected",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                expected_config="Certificate issued by a publicly trusted Certificate Authority (or enterprise PKI for internal S/MIME).",
                technical_explanation=f"Subject equals Issuer ('{subject}'); external MTAs cannot establish trust via public CAs.",
                recommended_remediation="Replace self-signed certificate with one issued by a trusted CA.",
                deduction=35.0,
                evidences=[evidence],
            )
        )
    elif chain_valid is False:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_CHAIN_INVALID",
                title="Certificate Chain Verification Failed",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                expected_config="Complete certificate chain terminating at a trusted root CA.",
                technical_explanation="Peer certificate failed trust verification against the system/Mozilla CA bundle (missing intermediate or untrusted root).",
                recommended_remediation="Configure the full certificate chain including intermediate CA certificates on the mail server.",
                deduction=35.0,
                evidences=[evidence],
            )
        )

    if hostname_match is False:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_HOSTNAME_MISMATCH",
                title=f"Certificate Hostname Mismatch for '{target_hostname}'",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                expected_config=f"SAN DNSName entry matching '{target_hostname}'.",
                technical_explanation=f"Certificate SANs {san_list or ['(none)']} do not match mail server hostname '{target_hostname}'.",
                recommended_remediation="Issue a certificate containing the exact MX hostname in its Subject Alternative Name extension.",
                deduction=35.0,
                evidences=[evidence],
            )
        )

    if key_algo == "RSA" and key_size is not None and key_size < 2048:
        sev = Severity.CRITICAL if key_size < 1024 else Severity.HIGH
        ded = 60.0 if key_size < 1024 else 40.0
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_WEAK_RSA_KEY",
                title=f"Weak {key_size}-bit RSA Certificate Public Key",
                severity=sev,
                status=CheckStatus.FAIL,
                expected_config="RSA >= 2048-bit (or ECDSA P-256/P-384).",
                technical_explanation=f"Certificate uses a {key_size}-bit RSA key, below NIST SP 800-57 2048-bit minimum.",
                recommended_remediation="Reissue certificate using an RSA 2048/3072-bit or ECDSA P-256/P-384 key.",
                deduction=ded,
                evidences=[evidence],
            )
        )
    elif key_algo == "ECDSA" and key_size is not None and key_size < 224:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_WEAK_ECC_CURVE",
                title=f"Weak ECC Curve '{ecc_curve}' ({key_size}-bit)",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                expected_config="NIST P-256 (secp256r1), P-384 (secp384r1), or Ed25519.",
                technical_explanation=f"ECC curve '{ecc_curve}' offers insufficient security margin.",
                recommended_remediation="Reissue certificate using secp256r1 (P-256) or secp384r1 (P-384).",
                deduction=40.0,
                evidences=[evidence],
            )
        )
    elif key_algo == "DSA":
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_DEPRECATED_DSA",
                title="Deprecated DSA Certificate Key Algorithm",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                expected_config="RSA >= 2048-bit or ECDSA P-256+.",
                technical_explanation="DSA certificates are deprecated across modern TLS and S/MIME standards.",
                recommended_remediation="Migrate to ECDSA P-256/P-384 or RSA >= 2048-bit.",
                deduction=40.0,
                evidences=[evidence],
            )
        )

    if sig_hash_name in ("MD5", "SHA1") or "sha1" in sig_oid_name.lower() or "md5" in sig_oid_name.lower():
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_DEPRECATED_SIGNATURE_HASH",
                title=f"Certificate Uses Deprecated Signature Hash ({sig_hash_name or sig_oid_name})",
                severity=Severity.HIGH,
                status=CheckStatus.FAIL,
                expected_config="SHA-256, SHA-384, or SHA-512 signature hash.",
                technical_explanation="MD5 and SHA-1 certificate signatures are vulnerable to collision attacks.",
                recommended_remediation="Reissue certificate signed with SHA-256 or stronger.",
                deduction=45.0,
                evidences=[evidence],
            )
        )

    if not findings:
        findings.append(
            FindingDraft(
                module_name=ModuleName.CERTIFICATES.value,
                rule_id="CERT_VALID_STRONG",
                title="Certificate Cryptographic Properties Verified",
                severity=Severity.INFORMATIONAL,
                status=CheckStatus.PASS,
                expected_config="Valid non-expired certificate with >=2048-bit RSA or >=256-bit ECC and SHA-256+ signature.",
                technical_explanation=(
                    f"Verified valid certificate ({key_algo} {key_size or ''}-bit, signature {sig_oid_name}, "
                    f"{days_remaining} days remaining)."
                ),
                recommended_remediation="Maintain automated renewal prior to certificate expiration.",
                deduction=0.0,
                evidences=[evidence],
            )
        )

    return draft, findings


def parse_x509_bytes(raw_bytes: bytes) -> List[x509.Certificate]:
    """Parse PEM, DER, Base64-encoded DER, or PKCS#7 certificate payloads."""
    import base64

    _reject_if_private_key(raw_bytes)
    certs: List[x509.Certificate] = []

    pem_blocks = _PEM_CERT_RE.findall(raw_bytes)
    if pem_blocks:
        for block in pem_blocks:
            certs.append(x509.load_pem_x509_certificate(block))
        return certs

    if b"BEGIN PKCS7" in raw_bytes:
        p7 = list(pkcs7.load_pem_pkcs7_certificates(raw_bytes))
        if not p7:
            raise ValueError("PKCS#7 bundle contains no X.509 certificates.")
        return p7

    try:
        return [x509.load_der_x509_certificate(raw_bytes)]
    except Exception:
        pass

    try:
        pkcs7_certs = pkcs7.load_der_pkcs7_certificates(raw_bytes)
        if pkcs7_certs:
            return list(pkcs7_certs)
    except Exception:
        pass

    # Fallback for headerless Base64 DER/PKCS#7 exports
    try:
        decoded = base64.b64decode(b"".join(raw_bytes.split()), validate=True)
        try:
            return [x509.load_der_x509_certificate(decoded)]
        except Exception:
            pkcs7_certs = pkcs7.load_der_pkcs7_certificates(decoded)
            if pkcs7_certs:
                return list(pkcs7_certs)
    except Exception:
        pass

    raise ValueError("Input could not be parsed as PEM, DER, or PKCS#7 X.509 certificate.")


class CertificateAnalyzer:
    """Analyzer for TLS certificates, uploaded X.509/S/MIME certificates, OpenPGP public keys, and .eml headers."""

    def analyze_uploaded_artifact(
        self,
        raw_bytes: bytes,
        filename: Optional[str] = None,
        target_hostname: Optional[str] = None,
    ) -> Dict[str, Any]:
        _reject_if_private_key(raw_bytes)
        ext = (filename or "").lower()

        # 1. .eml header + S/MIME signature extraction
        if ext.endswith(".eml") or (b"From:" in raw_bytes[:4096] and b"MIME-Version" in raw_bytes[:8192]):
            headers_summary, smime_blobs = inspect_eml_safely(raw_bytes)
            cert_drafts: List[CertificateDraft] = []
            findings: List[FindingDraft] = []

            for blob in smime_blobs:
                try:
                    for c in pkcs7.load_der_pkcs7_certificates(blob):
                        d, f = inspect_x509_certificate(
                            c,
                            source_type=CertificateSourceType.SMIME.value,
                            target_hostname=None,
                            chain_valid=None,
                        )
                        cert_drafts.append(d)
                        findings.extend(f)
                except Exception:
                    continue

            # Inspect TLS hops inside Received headers for weak TLS versions
            for hop in headers_summary.get("tls_hops", []):
                ver = str(hop.get("tls_version", "")).upper()
                if ver in ("SSLV2", "SSLV3", "TLSV1", "TLSV1.0", "TLSV1.1"):
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.CRYPTO.value,
                            rule_id="EML_WEAK_TLS_HOP",
                            title=f"Deprecated {ver} Observed in Email Received Header",
                            severity=Severity.HIGH,
                            status=CheckStatus.FAIL,
                            expected_config="TLSv1.2 or TLSv1.3 across all SMTP relay hops.",
                            technical_explanation=f"A Received header logged hop transit over deprecated {ver}.",
                            recommended_remediation="Upgrade relay MTA TLS configuration to TLS 1.2/1.3.",
                            deduction=25.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="eml_received_header",
                                    source=(filename or "uploaded.eml")[:250],
                                    observed_value=hop.get("raw_snippet", ver),
                                    raw_payload=hop,
                                )
                            ],
                        )
                    )

            for dkim_sig in headers_summary.get("dkim_signatures", []):
                algo = dkim_sig.get("a", "").lower()
                if algo.endswith("sha1"):
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.CRYPTO.value,
                            rule_id="EML_DKIM_SHA1",
                            title=f"Deprecated DKIM Signing Algorithm ({algo}) in .eml Header",
                            severity=Severity.HIGH,
                            status=CheckStatus.FAIL,
                            expected_config="rsa-sha256 or ed25519-sha256.",
                            technical_explanation=f"DKIM-Signature uses '{algo}' which relies on broken SHA-1.",
                            recommended_remediation="Configure outbound signer to use rsa-sha256 or ed25519-sha256.",
                            deduction=30.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="eml_dkim_header",
                                    source=filename or "uploaded.eml",
                                    observed_value=str(dkim_sig),
                                    raw_payload=dkim_sig,
                                )
                            ],
                        )
                    )

            if not findings:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.CERTIFICATES.value,
                        rule_id="EML_HEADERS_INSPECTED",
                        title=".eml Security Headers Inspected (Body Discarded)",
                        severity=Severity.INFORMATIONAL,
                        status=CheckStatus.PASS,
                        expected_config="Strong DKIM/TLS headers and valid S/MIME certificates when present.",
                        technical_explanation=(
                            f"Inspected {len(headers_summary.get('dkim_signatures', []))} DKIM header(s), "
                            f"{len(headers_summary.get('tls_hops', []))} TLS hop(s), and "
                            f"{len(cert_drafts)} S/MIME certificate(s)."
                        ),
                        recommended_remediation="Run full domain DNS & SMTP assessment on the sender domain if not yet scanned.",
                        deduction=0.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="eml_headers",
                                source=filename or "uploaded.eml",
                                observed_value=f"from_domain={headers_summary.get('from_domain')}",
                                raw_payload=headers_summary,
                            )
                        ],
                    )
                )

            status = (
                CheckStatus.FAIL
                if any(f.status == CheckStatus.FAIL for f in findings)
                else CheckStatus.WARNING
                if any(f.status == CheckStatus.WARNING for f in findings)
                else CheckStatus.PASS
            )
            return {
                "artifact_type": "eml",
                "status": status,
                "summary": f"Inspected .eml security headers ({len(cert_drafts)} S/MIME cert(s) extracted); body discarded.",
                "certificates": cert_drafts,
                "findings": findings,
                "eml_security_headers": headers_summary,
            }

        # 2. OpenPGP Public Key (.asc, .gpg, .pgp, .pub or armored header)
        if b"PGP PUBLIC KEY BLOCK" in raw_bytes or ext.endswith((".asc", ".gpg", ".pgp", ".pub")):
            try:
                pgp = inspect_openpgp_public_key(raw_bytes)
                cert_draft = CertificateDraft(
                    source_type=CertificateSourceType.OPENPGP.value,
                    subject=", ".join(pgp.user_ids) or f"OpenPGP Key {pgp.fingerprint[:16]}",
                    issuer="OpenPGP Self-Signed / Web of Trust",
                    serial_number=pgp.fingerprint,
                    san_list=pgp.user_ids,
                    key_algorithm=pgp.primary_algorithm,
                    key_size=pgp.primary_key_size,
                    ecc_curve=pgp.ecc_curve,
                    signature_algorithm=", ".join(pgp.signature_hashes) or "OpenPGP v4",
                    hash_algorithm=", ".join(pgp.signature_hashes) or None,
                    not_before=pgp.created_at,
                    not_after=pgp.expires_at,
                    is_expired=pgp.is_expired,
                    is_self_signed=True,
                    chain_valid=None,
                    hostname_match=None,
                    weak_crypto_flags=pgp.weak_crypto_flags,
                    fingerprint_sha256=hashlib.sha256(raw_bytes).hexdigest().upper(),
                    raw_metadata={
                        "pgp_fingerprint": pgp.fingerprint,
                        "subkeys": pgp.subkeys,
                        "signature_hashes": pgp.signature_hashes,
                    },
                )
                findings = []
                if pgp.weak_crypto_flags:
                    for flag in pgp.weak_crypto_flags:
                        findings.append(
                            FindingDraft(
                                module_name=ModuleName.CRYPTO.value,
                                rule_id="OPENPGP_WEAK_CRYPTO",
                                title="OpenPGP Public Key Cryptographic Weakness",
                                severity=Severity.HIGH,
                                status=CheckStatus.FAIL,
                                expected_config="Non-expired RSA >= 2048-bit or Ed25519/Curve25519 with SHA-256+ self-signatures.",
                                technical_explanation=flag,
                                recommended_remediation="Generate a new OpenPGP key using Ed25519/Curve25519 or RSA 3072/4096 with SHA-256+.",
                                deduction=35.0,
                                evidences=[
                                    EvidenceDraft(
                                        evidence_type="openpgp_public_key",
                                        source=filename or pgp.fingerprint,
                                        observed_value=f"{pgp.primary_algorithm} {pgp.primary_key_size}-bit ({pgp.ecc_curve or ''}) | {flag}",
                                        raw_payload=cert_draft.raw_metadata,
                                    )
                                ],
                            )
                        )
                else:
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.CRYPTO.value,
                            rule_id="OPENPGP_STRONG_KEY",
                            title="OpenPGP Public Key Meets Cryptographic Standards",
                            severity=Severity.INFORMATIONAL,
                            status=CheckStatus.PASS,
                            expected_config="RSA >= 2048-bit or Ed25519/ECDSA P-256+ with SHA-256+.",
                            technical_explanation=(
                                f"Verified OpenPGP public key ({pgp.primary_algorithm} {pgp.primary_key_size}-bit, "
                                f"fingerprint {pgp.fingerprint})."
                            ),
                            recommended_remediation="Ensure key expiration dates and subkey rotation policies remain active.",
                            deduction=0.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="openpgp_public_key",
                                    source=filename or pgp.fingerprint,
                                    observed_value=f"Fingerprint {pgp.fingerprint}",
                                    raw_payload=cert_draft.raw_metadata,
                                )
                            ],
                        )
                    )
                status = CheckStatus.FAIL if pgp.weak_crypto_flags else CheckStatus.PASS
                return {
                    "artifact_type": "openpgp",
                    "status": status,
                    "summary": f"Inspected OpenPGP key {pgp.fingerprint[:16]} ({pgp.primary_algorithm} {pgp.primary_key_size or ''}-bit).",
                    "certificates": [cert_draft],
                    "findings": findings,
                    "eml_security_headers": None,
                }
            except PrivateKeyRejectedError:
                raise
            except Exception as exc:
                raise ValueError(f"Invalid OpenPGP public key artifact: {exc}") from exc

        # 3. X.509 / S/MIME certificate parsing
        x509_certs = parse_x509_bytes(raw_bytes)
        source_type = (
            CertificateSourceType.SMIME.value
            if ext.endswith((".p7b", ".p7c", ".p7s")) or b"PKCS7" in raw_bytes
            else CertificateSourceType.UPLOADED_X509.value
        )
        drafts: List[CertificateDraft] = []
        findings_all: List[FindingDraft] = []
        for idx, cert_obj in enumerate(x509_certs):
            draft, f_list = inspect_x509_certificate(
                cert_obj,
                source_type=source_type,
                target_hostname=target_hostname if idx == 0 else None,
                chain_valid=None,
            )
            drafts.append(draft)
            findings_all.extend(f_list)

        status = (
            CheckStatus.FAIL
            if any(f.status == CheckStatus.FAIL for f in findings_all)
            else CheckStatus.WARNING
            if any(f.status == CheckStatus.WARNING for f in findings_all)
            else CheckStatus.PASS
        )
        return {
            "artifact_type": source_type,
            "status": status,
            "summary": f"Inspected {len(drafts)} X.509/S/MIME certificate(s).",
            "certificates": drafts,
            "findings": findings_all,
            "eml_security_headers": None,
        }

    def consolidate_scan_certificates(
        self,
        cert_drafts: List[CertificateDraft],
        cert_findings: List[FindingDraft],
        tls_unreachable_reason: Optional[str] = None,
    ) -> ModuleAssessmentDraft:
        """Build Module C assessment result for a domain scan."""
        if not cert_drafts:
            msg = (
                f"No SMTP peer certificate could be collected ({tls_unreachable_reason})."
                if tls_unreachable_reason
                else "No digital certificates collected during scan."
            )
            return ModuleAssessmentDraft(
                module_name=ModuleName.CERTIFICATES.value,
                check_status=CheckStatus.NOT_TESTED if tls_unreachable_reason else CheckStatus.UNKNOWN,
                summary=msg,
                raw_score=None,
                findings=[
                    FindingDraft(
                        module_name=ModuleName.CERTIFICATES.value,
                        rule_id="CERT_NOT_COLLECTED",
                        title="SMTP Peer Certificate Not Collected",
                        severity=Severity.INFORMATIONAL,
                        status=CheckStatus.NOT_TESTED if tls_unreachable_reason else CheckStatus.UNKNOWN,
                        expected_config="Collect peer X.509 certificate over SMTP STARTTLS handshake.",
                        technical_explanation=msg,
                        recommended_remediation="Upload the mail server X.509 certificate directly in the Certificate Analyzer or allow outbound port 25.",
                        deduction=0.0,
                    )
                ],
                limitations=[msg],
            )

        deduction = sum(f.deduction for f in cert_findings)
        raw_score = max(0.0, round(100.0 - deduction, 2))
        status = (
            CheckStatus.FAIL
            if any(f.status == CheckStatus.FAIL for f in cert_findings)
            else CheckStatus.WARNING
            if any(f.status == CheckStatus.WARNING for f in cert_findings)
            else CheckStatus.PASS
        )
        return ModuleAssessmentDraft(
            module_name=ModuleName.CERTIFICATES.value,
            check_status=status,
            summary=f"Analyzed {len(cert_drafts)} mail transport X.509 certificate(s).",
            raw_score=raw_score,
            findings=cert_findings,
            certificates=cert_drafts,
            metadata={"certificate_count": len(cert_drafts)},
        )
