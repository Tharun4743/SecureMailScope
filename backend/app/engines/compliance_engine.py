"""NIST SP 800-52 Rev. 2 & IETF RFC Compliance Matrix Engine."""

from __future__ import annotations

from typing import Any, Dict, List

from app.analyzers.base import FindingDraft, ModuleAssessmentDraft
from app.schemas.common import CheckStatus, ModuleName


class ComplianceEngine:
    """Maps verified findings and module statuses to formal NIST and RFC compliance controls."""

    def evaluate(
        self,
        modules: Dict[str, ModuleAssessmentDraft],
        findings: List[FindingDraft],
    ) -> List[Dict[str, Any]]:
        failed_rules = {f.rule_id for f in findings if f.status == CheckStatus.FAIL}
        warn_rules = {f.rule_id for f in findings if f.status == CheckStatus.WARNING}
        all_triggered = failed_rules | warn_rules

        tls_mod = modules.get(ModuleName.TLS.value)
        cert_mod = modules.get(ModuleName.CERTIFICATES.value)
        crypto_mod = modules.get(ModuleName.CRYPTO.value)
        spf_mod = modules.get(ModuleName.SPF.value)
        dkim_mod = modules.get(ModuleName.DKIM.value)
        dmarc_mod = modules.get(ModuleName.DMARC.value)

        tls_tested = bool(tls_mod and tls_mod.check_status not in (CheckStatus.NOT_TESTED, CheckStatus.UNKNOWN))
        tls_meta = (tls_mod.metadata or {}) if tls_mod else {}
        smtp_probed = bool(tls_tested and tls_meta.get("smtp_probed", True))
        mta_sts_tested = bool(
            tls_mod
            and tls_mod.check_status != CheckStatus.UNKNOWN
            and tls_meta.get("mta_sts_tested", tls_tested)
        )
        cert_tested = bool(cert_mod and cert_mod.check_status not in (CheckStatus.NOT_TESTED, CheckStatus.UNKNOWN))
        auth_tested = any(
            m and m.check_status not in (CheckStatus.NOT_TESTED, CheckStatus.UNKNOWN)
            for m in (spf_mod, dkim_mod, dmarc_mod)
        )

        controls = [
            {
                "control_id": "NIST-800-52-TLS",
                "standard": "NIST SP 800-52 Rev. 2 / RFC 8996",
                "requirement": "Enforce TLS 1.2 / TLS 1.3 only; prohibit SSLv3, TLS 1.0, and TLS 1.1.",
                "tested": smtp_probed,
                "fail_rules": {
                    "SMTP_NO_STARTTLS",
                    "SMTP_DEPRECATED_TLS_NEGOTIATED",
                    "SMTP_TLS_HANDSHAKE_FAILED",
                    "CRYPTO_OBSOLETE_TLS_PROTOCOL",
                    "PCAP_DEPRECATED_TLS_VERSION",
                    "PCAP_STARTTLS_DOWNGRADE",
                },
                "warn_rules": {"SMTP_LEGACY_TLS_ACCEPTED"},
            },
            {
                "control_id": "NIST-800-52-CIPHER",
                "standard": "NIST SP 800-52 Rev. 2 (§3.3.1)",
                "requirement": "Negotiate AEAD ciphers with Ephemeral Diffie-Hellman Forward Secrecy (ECDHE/DHE).",
                "tested": smtp_probed or bool(crypto_mod and crypto_mod.raw_score is not None),
                "fail_rules": {"SMTP_WEAK_CIPHER", "CRYPTO_WEAK_TLS_CIPHER", "PCAP_WEAK_CIPHER"},
                "warn_rules": {"CRYPTO_NO_PFS"},
            },
            {
                "control_id": "RFC-8314-CLEARTEXT",
                "standard": "IETF RFC 8314",
                "requirement": "Mandate confidentiality and prevent cleartext authentication or STARTTLS stripping on mail flows.",
                "tested": smtp_probed,
                "fail_rules": {"PCAP_PLAINTEXT_AUTH", "PCAP_STARTTLS_DOWNGRADE", "SMTP_NO_STARTTLS"},
                "warn_rules": set(),
            },
            {
                "control_id": "NIST-KEY-X509",
                "standard": "NIST SP 800-52 Rev. 2 / FIPS 186",
                "requirement": "Use valid CA-trusted certificates with RSA >= 2048-bit (or ECC >= P-256) and SHA-256+ signatures.",
                "tested": cert_tested,
                "fail_rules": {
                    "CERT_EXPIRED",
                    "CERT_NOT_YET_VALID",
                    "CERT_SELF_SIGNED",
                    "CERT_CHAIN_INVALID",
                    "CERT_UNTRUSTED_CHAIN",
                    "CERT_HOSTNAME_MISMATCH",
                    "CERT_WEAK_RSA_KEY",
                    "CERT_WEAK_RSA",
                    "CERT_DEPRECATED_DSA",
                    "CERT_WEAK_DSA",
                    "CERT_WEAK_ECC_CURVE",
                    "CERT_WEAK_ECC",
                    "CERT_DEPRECATED_SIGNATURE_HASH",
                    "CERT_DEPRECATED_HASH",
                    "CERT_PARSE_ERROR",
                    "CRYPTO_CERT_WEAK_RSA",
                    "CRYPTO_CERT_WEAK_HASH",
                    "DANE_TLSA_MISMATCH",
                },
                "warn_rules": {"CERT_EXPIRING_SOON", "DANE_NO_DNSSEC"},
            },
            {
                "control_id": "RFC-8461-MTA-STS",
                "standard": "IETF RFC 8461 & RFC 8460",
                "requirement": "Publish enforced MTA-STS policy (mode: enforce) and TLS-RPT failure reporting.",
                "tested": mta_sts_tested,
                "fail_rules": {
                    "MTA_STS_MISSING",
                    "MTA_STS_REDIRECT_FORBIDDEN",
                    "MTA_STS_POLICY_UNFETCHABLE",
                    "MTA_STS_INVALID_POLICY",
                    "MTA_STS_MODE_NONE",
                    "MTA_STS_MX_MISMATCH",
                    "MTA_STS_SSRF_BLOCKED",
                },
                "warn_rules": {"MTA_STS_TESTING_MODE", "MTA_STS_SHORT_MAX_AGE", "MTA_STS_FETCH_ERROR", "TLS_RPT_MISSING"},
            },
            {
                "control_id": "RFC-MAIL-AUTH",
                "standard": "RFC 7208 / 6376 / 7489",
                "requirement": "Enforce strict SPF (-all), strong DKIM keys (>=2048-bit / Ed25519), and DMARC quarantine/reject.",
                "tested": auth_tested,
                "fail_rules": {
                    "SPF_MISSING",
                    "SPF_MULTIPLE_RECORDS",
                    "SPF_PERMISSIVE_PLUS_ALL",
                    "SPF_NEUTRAL_ALL",
                    "SPF_SYNTAX_ERROR",
                    "SPF_INCLUDE_CYCLE",
                    "SPF_LOOKUP_LIMIT_EXCEEDED",
                    "DKIM_WEAK_RSA_1024",
                    "DKIM_CRITICAL_WEAK_RSA",
                    "DKIM_WEAK_RSA_LT1024",
                    "DKIM_KEY_PARSE_ERROR",
                    "DKIM_USER_SELECTOR_NOT_FOUND",
                    "DKIM_DEPRECATED_SHA1_RESTRICTION",
                    "DMARC_MISSING",
                    "DMARC_MULTIPLE_RECORDS",
                    "DMARC_MONITORING_ONLY",
                    "DMARC_SYNTAX_ERROR",
                },
                "warn_rules": {
                    "SPF_SOFTFAIL_ALL",
                    "SPF_MISSING_ALL",
                    "SPF_DEPRECATED_PTR",
                    "DMARC_QUARANTINE_POLICY",
                    "DMARC_PARTIAL_PCT",
                    "DMARC_PARTIAL_ENFORCEMENT",
                    "DMARC_WEAK_SUBDOMAIN_POLICY",
                    "DKIM_TESTING_MODE",
                },
            },
        ]

        matrix: List[Dict[str, Any]] = []
        for ctrl in controls:
            hit_fail = sorted(ctrl["fail_rules"] & all_triggered)
            hit_warn = sorted(ctrl["warn_rules"] & all_triggered)

            if not ctrl["tested"] and not hit_fail and not hit_warn:
                status = CheckStatus.NOT_TESTED.value
                evidence_note = "Insufficient telemetry in this scan scope to verify control."
            elif hit_fail:
                status = CheckStatus.FAIL.value
                evidence_note = f"Non-compliant rule(s): {', '.join(hit_fail)}"
            elif hit_warn:
                status = CheckStatus.WARNING.value
                evidence_note = f"Partial compliance / warning(s): {', '.join(hit_warn)}"
            else:
                status = CheckStatus.PASS.value
                evidence_note = "Verified compliant across evaluated telemetry."

            matrix.append(
                {
                    "control_id": ctrl["control_id"],
                    "standard": ctrl["standard"],
                    "requirement": ctrl["requirement"],
                    "status": status,
                    "details": evidence_note,
                }
            )

        return matrix
