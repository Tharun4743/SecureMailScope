"""Explainable Feature-Attribution Cryptographic Risk Classifier (Pure Python, Deterministic)."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from app.analyzers.base import FindingDraft
from app.schemas.common import CheckStatus

# Weighted risk signals mapping verified security rule_ids -> (feature_label, weight_points, standard_ref)
_RISK_SIGNAL_WEIGHTS: Dict[str, Tuple[str, float, str]] = {
    "PCAP_PLAINTEXT_AUTH": ("Cleartext Email Authentication Exposed", 38.0, "RFC 8314"),
    "PCAP_STARTTLS_DOWNGRADE": ("STARTTLS Stripping / Downgrade Detected", 36.0, "RFC 8314 / RFC 8996"),
    "SMTP_NO_STARTTLS": ("SMTP Server Lacks STARTTLS Encryption", 34.0, "NIST SP 800-52"),
    "SMTP_DEPRECATED_TLS_NEGOTIATED": ("Deprecated TLS <= 1.1 Negotiated on SMTP", 30.0, "RFC 8996"),
    "SMTP_TLS_HANDSHAKE_FAILED": ("SMTP STARTTLS Handshake Failed", 26.0, "NIST SP 800-52"),
    "DANE_TLSA_MISMATCH": ("DANE TLSA Certificate Pinning Mismatch", 28.0, "RFC 7672"),
    "PCAP_DEPRECATED_TLS_VERSION": ("Deprecated TLS <= 1.1 Negotiated in Traffic", 28.0, "RFC 8996"),
    "SMTP_LEGACY_TLS_ACCEPTED": ("Mail Server Accepts Legacy TLS 1.0 / 1.1", 24.0, "RFC 8996"),
    "CRYPTO_OBSOLETE_TLS_PROTOCOL": ("Obsolete TLS Protocol Support", 24.0, "RFC 8996"),
    "PCAP_WEAK_CIPHER": ("Weak or Non-PFS Cipher Suite in Capture", 22.0, "NIST SP 800-52 §3.3"),
    "SMTP_WEAK_CIPHER": ("Weak Symmetric Cipher Negotiated", 22.0, "NIST SP 800-52 §3.3"),
    "CRYPTO_WEAK_TLS_CIPHER": ("Broken TLS Cipher Primitive Detected", 28.0, "NIST SP 800-52"),
    "CRYPTO_NO_PFS": ("Missing Perfect Forward Secrecy (ECDHE/DHE)", 14.0, "NIST SP 800-52 §3.3.1"),
    "CERT_EXPIRED": ("Expired Digital Certificate", 30.0, "RFC 5280"),
    "CERT_SELF_SIGNED": ("Self-Signed Untrusted Certificate", 22.0, "RFC 5280"),
    "CERT_CHAIN_INVALID": ("Certificate CA Chain Verification Failed", 22.0, "RFC 5280"),
    "CERT_UNTRUSTED_CHAIN": ("Certificate CA Chain Verification Failed", 22.0, "RFC 5280"),
    "CERT_HOSTNAME_MISMATCH": ("Certificate SAN Hostname Mismatch", 20.0, "RFC 7817"),
    "CERT_WEAK_RSA_KEY": ("Weak Certificate RSA Key (< 2048-bit)", 26.0, "NIST SP 800-52"),
    "CERT_WEAK_RSA": ("Weak Certificate RSA Key (< 2048-bit)", 26.0, "NIST SP 800-52"),
    "CERT_DEPRECATED_DSA": ("Deprecated DSA Certificate Public Key", 24.0, "NIST SP 800-52"),
    "CERT_WEAK_ECC_CURVE": ("Weak Certificate ECC Curve (< 224-bit)", 24.0, "NIST SP 800-52"),
    "CERT_DEPRECATED_SIGNATURE_HASH": ("Deprecated Certificate Signature Hash (SHA-1/MD5)", 24.0, "NIST SP 800-57"),
    "CERT_DEPRECATED_HASH": ("Deprecated Certificate Signature Hash (SHA-1/MD5)", 24.0, "NIST SP 800-57"),
    "DMARC_MISSING": ("Missing DMARC Spoofing Policy", 26.0, "RFC 7489"),
    "DMARC_MONITORING_ONLY": ("Non-Enforcing DMARC Policy (p=none)", 16.0, "RFC 7489"),
    "DMARC_PARTIAL_PCT": ("Partial DMARC Policy Enforcement (pct<100)", 10.0, "RFC 7489"),
    "SPF_MISSING": ("Missing SPF Sender Policy Record", 22.0, "RFC 7208"),
    "SPF_PERMISSIVE_PLUS_ALL": ("Permissive SPF '+all' Record", 28.0, "RFC 7208"),
    "SPF_INCLUDE_CYCLE": ("Cyclic SPF Include/Redirect Graph", 18.0, "RFC 7208"),
    "DKIM_WEAK_RSA_1024": ("Weak 1024-bit DKIM Signing Key", 18.0, "RFC 8301"),
    "DKIM_CRITICAL_WEAK_RSA": ("Critically Weak <1024-bit DKIM Key", 30.0, "RFC 8301"),
    "DKIM_WEAK_RSA_LT1024": ("Critically Weak <1024-bit DKIM Key", 30.0, "RFC 8301"),
    "MTA_STS_MISSING": ("Missing MTA-STS Anti-Downgrade Policy", 12.0, "RFC 8461"),
    "MTA_STS_TESTING_MODE": ("MTA-STS Policy in Non-Enforcing Testing Mode", 6.0, "RFC 8461"),
}


class ExplainableRiskEngine:
    """
    Produces transparent, additive feature attributions explaining how observed protocol,
    cipher, key, and policy weaknesses combine into an actionable Cryptographic Risk Index.
    """

    def explain(
        self,
        findings: List[FindingDraft],
        overall_score: float,
        coverage_percent: float,
    ) -> Dict[str, Any]:
        attributions: List[Dict[str, Any]] = []
        seen_rules = set()

        for f in findings:
            if f.status not in (CheckStatus.FAIL, CheckStatus.WARNING):
                continue
            if f.rule_id in seen_rules:
                continue
            seen_rules.add(f.rule_id)

            if f.rule_id in _RISK_SIGNAL_WEIGHTS:
                feat_label, raw_pts, std_ref = _RISK_SIGNAL_WEIGHTS[f.rule_id]
            else:
                # Fallback calibrated cleanly to deterministic rule severity & deduction
                base = max(4.0, min(25.0, f.deduction * 0.65))
                feat_label = f.title
                raw_pts = base if f.status == CheckStatus.FAIL else round(base * 0.6, 1)
                std_ref = f.module_name

            attributions.append(
                {
                    "rule_id": f.rule_id,
                    "feature": feat_label,
                    "module": f.module_name,
                    "status": f.status.value,
                    "risk_points": round(raw_pts, 1),
                    "standard_ref": std_ref,
                }
            )

        attributions.sort(key=lambda x: -x["risk_points"])
        raw_total = sum(item["risk_points"] for item in attributions)
        risk_index = round(min(100.0, raw_total), 1)

        if raw_total > 0:
            for item in attributions:
                item["share_percent"] = round((item["risk_points"] / raw_total) * 100.0, 1)

        if coverage_percent < 40.0 and risk_index < 25.0:
            tier = "Insufficient Telemetry"
        elif risk_index >= 65.0 or overall_score < 45.0:
            tier = "Critical Cryptographic Risk"
        elif risk_index >= 40.0 or overall_score < 65.0:
            tier = "High Cryptographic Risk"
        elif risk_index >= 18.0 or overall_score < 85.0:
            tier = "Moderate Cryptographic Risk"
        else:
            tier = "Low Cryptographic Risk"

        top_drivers = ", ".join(
            f"{a['feature']} ({a['share_percent']}%)" for a in attributions[:3]
        )
        summary = (
            f"Risk index {risk_index}/100 driven primarily by: {top_drivers}."
            if attributions
            else "Zero active cryptographic or downgrade risk drivers triggered across evaluated checks."
        )

        return {
            "model_name": "Explainable Feature-Attribution Risk Model v1.0",
            "risk_index": risk_index,
            "predicted_tier": tier,
            "coverage_percent": coverage_percent,
            "feature_attributions": attributions[:10],
            "explanation_summary": summary,
        }
