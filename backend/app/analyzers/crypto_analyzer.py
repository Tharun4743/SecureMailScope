"""Module D: Cryptographic Assessment Engine (Primary Technical Contribution)."""

from typing import Any, Dict, List

from app.analyzers.base import CertificateDraft, EvidenceDraft, FindingDraft, ModuleAssessmentDraft
from app.schemas.common import CheckStatus, ModuleName, Severity

_TLS13_CIPHER_NAMES = {
    "TLS_AES_128_GCM_SHA256",
    "TLS_AES_256_GCM_SHA384",
    "TLS_CHACHA20_POLY1305_SHA256",
    "TLS_AES_128_CCM_SHA256",
    "TLS_AES_128_CCM_8_SHA256",
}


class CryptoAssessmentEngine:
    """
    Aggregates and evaluates cryptographic primitives across DKIM public keys,
    SMTP TLS versions & cipher suites, X.509/S/MIME/OpenPGP public keys, and PQC readiness.
    """

    def evaluate(
        self,
        domain: str,
        dkim_meta: Dict[str, Any],
        tls_meta: Dict[str, Any],
        certificates: List[CertificateDraft],
    ) -> ModuleAssessmentDraft:
        findings: List[FindingDraft] = []
        primitives_inventory: Dict[str, Any] = {
            "dkim_algorithms": [],
            "tls_protocols": [],
            "cipher_suites": [],
            "certificate_keys": [],
            "signature_hashes": [],
            "pqc_vulnerable_primitives": [],
        }

        # 1. DKIM cryptographic primitives
        discovered_keys = dkim_meta.get("discovered_keys", [])
        for dk in discovered_keys:
            if dk.get("revoked"):
                continue
            ktype = dk.get("key_type", "Unknown")
            ksize = dk.get("key_size")
            hashes = dk.get("hash_restrictions", [])
            primitives_inventory["dkim_algorithms"].append(
                {"selector": dk.get("selector"), "algorithm": ktype, "key_size": ksize, "hashes": hashes}
            )

            if ktype == "RSA" and ksize and ksize < 2048:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.CRYPTO.value,
                        rule_id="CRYPTO_DKIM_WEAK_RSA",
                        title=f"DKIM RSA Key Below 2048-Bit Security Baseline ({ksize}-bit)",
                        severity=Severity.CRITICAL if ksize < 1024 else Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="RSA >= 2048-bit or Ed25519.",
                        technical_explanation=f"DKIM selector '{dk.get('selector')}' uses {ksize}-bit RSA, yielding <112-bit symmetric security equivalent.",
                        recommended_remediation="Upgrade DKIM keys to RSA 2048/3072-bit or Ed25519.",
                        deduction=35.0 if ksize >= 1024 else 55.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="crypto_dkim_key",
                                source=dk.get("qname", domain),
                                observed_value=f"RSA {ksize}-bit",
                                raw_payload=dk,
                            )
                        ],
                    )
                )

            if "sha1" in hashes:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.CRYPTO.value,
                        rule_id="CRYPTO_DKIM_SHA1",
                        title=f"Deprecated SHA-1 Hash Enforced on DKIM Selector '{dk.get('selector')}'",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="SHA-256 (rsa-sha256 or ed25519-sha256).",
                        technical_explanation="SHA-1 suffers practical chosen-prefix collision attacks and is deprecated in RFC 8301.",
                        recommended_remediation="Set DKIM h=sha256 and rotate signer algorithm to rsa-sha256.",
                        deduction=30.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="crypto_hash",
                                source=dk.get("qname", domain),
                                observed_value=f"h={':'.join(hashes)}",
                            )
                        ],
                    )
                )

            if ktype in ("RSA", "ECDSA"):
                primitives_inventory["pqc_vulnerable_primitives"].append(
                    f"DKIM {dk.get('selector')} ({ktype}-{ksize})"
                )

        # 2. TLS cryptographic protocols and cipher suites
        for probe in tls_meta.get("probe_results", []):
            if not probe.get("starttls_supported"):
                continue
            ver = probe.get("tls_version")
            cipher = probe.get("cipher_name")
            bits = probe.get("cipher_bits")
            mx = probe.get("mx_host", domain)
            if ver:
                primitives_inventory["tls_protocols"].append({"mx": mx, "version": ver})
            if cipher:
                primitives_inventory["cipher_suites"].append({"mx": mx, "cipher": cipher, "bits": bits})

            if ver in ("TLSv1", "TLSv1.0", "TLSv1.1") or probe.get("legacy_tls_supported"):
                bad_vers = probe.get("legacy_tls_supported") or [ver]
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.CRYPTO.value,
                        rule_id="CRYPTO_OBSOLETE_TLS_PROTOCOL",
                        title=f"Obsolete TLS Protocol Version Supported on '{mx}' ({', '.join(bad_vers)})",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="TLS 1.2 (AEAD/PFS) and TLS 1.3 exclusively (RFC 8996).",
                        technical_explanation="RFC 8996 formally deprecates TLS 1.0 and TLS 1.1 due to BEAST/POODLE/downgrade risks.",
                        recommended_remediation="Restrict MTA TLS minimum version to TLSv1.2 and enable TLSv1.3.",
                        deduction=25.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="crypto_tls_version",
                                source=mx,
                                observed_value=", ".join(bad_vers),
                            )
                        ],
                    )
                )

            if cipher:
                upper = cipher.upper()
                is_tls13 = (ver == "TLSv1.3") or (upper in _TLS13_CIPHER_NAMES)
                if any(tok in upper for tok in ("RC4", "DES", "3DES", "MD5", "NULL", "EXP", "ADH", "AECDH", "ANON")) or (
                    bits is not None and 0 < bits < 128
                ):
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.CRYPTO.value,
                            rule_id="CRYPTO_WEAK_TLS_CIPHER",
                            title=f"Broken Symmetric/Legacy Cipher Negotiated ({cipher})"[:250],
                            severity=Severity.CRITICAL,
                            status=CheckStatus.FAIL,
                            expected_config="AES-GCM or ChaCha20-Poly1305 AEAD suites.",
                            technical_explanation=f"Cipher suite '{cipher}' relies on deprecated cryptography or insufficient bit strength.",
                            recommended_remediation="Disable all RC4/3DES/NULL/EXPORT/ANON suites immediately.",
                            deduction=45.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="crypto_tls_cipher",
                                    source=mx[:250],
                                    observed_value=f"{cipher} ({bits}-bit)",
                                )
                            ],
                        )
                    )
                elif not is_tls13 and "ECDHE" not in upper and "DHE" not in upper:
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.CRYPTO.value,
                            rule_id="CRYPTO_NO_PFS",
                            title=f"Non-PFS Key Exchange Negotiated ({cipher})"[:250],
                            severity=Severity.MEDIUM,
                            status=CheckStatus.WARNING,
                            expected_config="Ephemeral key exchange (ECDHE/DHE) providing Perfect Forward Secrecy.",
                            technical_explanation=(
                                f"Cipher '{cipher}' lacks ephemeral Diffie-Hellman key exchange; past captured TLS sessions "
                                "can be decrypted if the server private key is ever compromised."
                            ),
                            recommended_remediation="Prioritize ECDHE-ECDSA/ECDHE-RSA AES-GCM and TLS 1.3 cipher suites.",
                            deduction=15.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="crypto_tls_cipher",
                                    source=mx[:250],
                                    observed_value=cipher,
                                )
                            ],
                        )
                    )

        # 3. Certificate public-key & hash evaluation
        for cert in certificates:
            primitives_inventory["certificate_keys"].append(
                {
                    "subject": cert.subject,
                    "algorithm": cert.key_algorithm,
                    "key_size": cert.key_size,
                    "ecc_curve": cert.ecc_curve,
                }
            )
            if cert.hash_algorithm:
                primitives_inventory["signature_hashes"].append(cert.hash_algorithm)

            if cert.key_algorithm == "RSA" and cert.key_size and cert.key_size < 2048:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.CRYPTO.value,
                        rule_id="CRYPTO_CERT_WEAK_RSA",
                        title=f"Certificate Uses Weak {cert.key_size}-bit RSA Key",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="RSA >= 2048-bit or ECDSA P-256/P-384.",
                        technical_explanation=f"Certificate '{cert.subject}' contains an insufficiently sized {cert.key_size}-bit RSA key.",
                        recommended_remediation="Reissue certificate with >= 2048-bit RSA or ECDSA P-256/P-384.",
                        deduction=35.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="crypto_cert_key",
                                source=cert.subject[:250],
                                observed_value=f"RSA {cert.key_size}-bit",
                            )
                        ],
                    )
                )
            elif cert.key_algorithm == "DSA" or (
                cert.key_algorithm == "ECDSA" and cert.key_size is not None and cert.key_size < 224
            ):
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.CRYPTO.value,
                        rule_id="CRYPTO_CERT_WEAK_RSA",
                        title=f"Certificate Uses Deprecated/Weak {cert.key_algorithm} Key",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="RSA >= 2048-bit or ECDSA P-256/P-384.",
                        technical_explanation=f"Certificate '{cert.subject}' uses deprecated or undersized asymmetric cryptography.",
                        recommended_remediation="Reissue certificate with >= 2048-bit RSA or ECDSA P-256/P-384.",
                        deduction=35.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="crypto_cert_key",
                                source=cert.subject[:250],
                                observed_value=f"{cert.key_algorithm} {cert.key_size or ''}-bit",
                            )
                        ],
                    )
                )

            if cert.hash_algorithm and any(w in cert.hash_algorithm.upper() for w in ("MD5", "SHA1")):
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.CRYPTO.value,
                        rule_id="CRYPTO_CERT_WEAK_HASH",
                        title=f"Certificate Signed with Deprecated Hash ({cert.hash_algorithm})",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="SHA-256, SHA-384, or SHA-512.",
                        technical_explanation=f"Certificate '{cert.subject}' uses broken signature hash '{cert.hash_algorithm}'.",
                        recommended_remediation="Reissue certificate signed with SHA-256 or stronger.",
                        deduction=35.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="crypto_cert_hash",
                                source=cert.subject[:250],
                                observed_value=cert.hash_algorithm,
                            )
                        ],
                    )
                )

            if cert.key_algorithm in ("RSA", "ECDSA"):
                primitives_inventory["pqc_vulnerable_primitives"].append(
                    f"Cert ({cert.key_algorithm}-{cert.key_size or cert.ecc_curve})"
                )

        # 4. Post-quantum / HNDL readiness advisory (informational)
        if primitives_inventory["pqc_vulnerable_primitives"]:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.CRYPTO.value,
                    rule_id="CRYPTO_PQC_READINESS_ADVISORY",
                    title="Post-Quantum Cryptography (PQC) Migration Advisory",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="Plan roadmap toward NIST ML-KEM (TLS hybrid KEX) and ML-DSA as mail ecosystems standardize.",
                    technical_explanation=(
                        "Observed classical public-key primitives "
                        f"({', '.join(primitives_inventory['pqc_vulnerable_primitives'][:6])}) protect against classical "
                        "attackers today, but remain exposed to long-term Harvest-Now-Decrypt-Later (HNDL) quantum threats."
                    ),
                    recommended_remediation=(
                        "Track hybrid ML-KEM TLS 1.3 support in MTA software (OpenSSL 3.5+ / BoringSSL) and prioritize "
                        "S/MIME/OpenPGP post-quantum upgrades for sensitive long-lived email data."
                    ),
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="crypto_pqc_inventory",
                            source=domain,
                            observed_value=", ".join(primitives_inventory["pqc_vulnerable_primitives"][:6]),
                            raw_payload=primitives_inventory,
                        )
                    ],
                )
            )

        has_any_telemetry = bool(
            primitives_inventory["dkim_algorithms"]
            or primitives_inventory["tls_protocols"]
            or primitives_inventory["certificate_keys"]
        )
        if not has_any_telemetry:
            return ModuleAssessmentDraft(
                module_name=ModuleName.CRYPTO.value,
                check_status=CheckStatus.NOT_TESTED,
                summary="Insufficient cryptographic telemetry collected (no DKIM keys or SMTP TLS certs observed).",
                raw_score=None,
                findings=[
                    FindingDraft(
                        module_name=ModuleName.CRYPTO.value,
                        rule_id="CRYPTO_INSUFFICIENT_TELEMETRY",
                        title="Insufficient Cryptographic Telemetry for Evaluation",
                        severity=Severity.INFORMATIONAL,
                        status=CheckStatus.NOT_TESTED,
                        expected_config="At least one active DKIM key, SMTP TLS handshake, or uploaded certificate.",
                        technical_explanation=(
                            "Neither DKIM keys nor SMTP TLS/certificate parameters could be retrieved during this scan, "
                            "so cryptographic strength cannot be verified."
                        ),
                        recommended_remediation="Supply active DKIM selectors or upload an X.509/S/MIME/OpenPGP artifact.",
                        deduction=0.0,
                    )
                ],
                metadata=primitives_inventory,
                limitations=["Cryptographic strength unverified due to missing DKIM and unreachable/missing SMTP TLS telemetry."],
            )

        if not any(f.status in (CheckStatus.FAIL, CheckStatus.WARNING) for f in findings):
            findings.append(
                FindingDraft(
                    module_name=ModuleName.CRYPTO.value,
                    rule_id="CRYPTO_BASELINE_STRONG",
                    title="Observed Cryptographic Primitives Meet Modern Standards",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="RSA >= 2048-bit or ECDSA/Ed25519, SHA-256+, TLS 1.2/1.3, AEAD+PFS ciphers.",
                    technical_explanation="All observed cryptographic keys, hashes, TLS protocols, and cipher suites satisfy modern security baselines.",
                    recommended_remediation="Continue periodic key rotation and prepare for hybrid post-quantum TLS adoption.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="crypto_inventory",
                            source=domain,
                            observed_value=(
                                f"DKIM={len(primitives_inventory['dkim_algorithms'])}, "
                                f"TLS={len(primitives_inventory['tls_protocols'])}, "
                                f"Certs={len(primitives_inventory['certificate_keys'])}"
                            ),
                            raw_payload=primitives_inventory,
                        )
                    ],
                )
            )

        raw_score = max(0.0, round(100.0 - sum(f.deduction for f in findings), 2))
        if any(f.status == CheckStatus.FAIL for f in findings):
            status = CheckStatus.FAIL
        elif any(f.status == CheckStatus.WARNING for f in findings):
            status = CheckStatus.WARNING
        else:
            status = CheckStatus.PASS

        return ModuleAssessmentDraft(
            module_name=ModuleName.CRYPTO.value,
            check_status=status,
            summary=f"Evaluated cryptographic primitives across {len(primitives_inventory['dkim_algorithms'])} DKIM key(s), {len(primitives_inventory['tls_protocols'])} TLS endpoint(s), and {len(primitives_inventory['certificate_keys'])} certificate(s).",
            raw_score=raw_score,
            findings=findings,
            metadata=primitives_inventory,
        )
