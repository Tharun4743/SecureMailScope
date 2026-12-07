"""Module A2: RFC 6376 / RFC 8463 DKIM Public-Key & Selector Analyzer."""

import base64
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from app.analyzers.base import EvidenceDraft, FindingDraft, ModuleAssessmentDraft
from app.analyzers.dns_analyzer import DNSAnalyzer
from app.schemas.common import CheckStatus, ModuleName, Severity

COMMON_DKIM_SELECTORS = [
    "default",
    "selector1",
    "selector2",
    "google",
    "k1",
    "k2",
    "s1",
    "s2",
    "dkim",
    "mail",
    "smtp",
    "mandrill",
    "mailgun",
    "amazonses",
    "protonmail",
]


def parse_dkim_record(raw_txt: str) -> Dict[str, str]:
    """Parse RFC 6376 tag=value DKIM public key TXT record."""
    tags: Dict[str, str] = {}
    for segment in raw_txt.split(";"):
        part = segment.strip()
        if not part or "=" not in part:
            continue
        k, v = part.split("=", 1)
        tags[k.strip().lower()] = "".join(v.split())
    return tags


def inspect_dkim_public_key(key_type: str, b64_key: str) -> Tuple[str, Optional[int], Optional[str]]:
    """Decode DKIM p= key material and return (algo_label, bit_size, error)."""
    if not b64_key:
        return key_type.upper(), None, "Revoked DKIM key (empty 'p=' tag)"

    try:
        raw_bytes = base64.b64decode("".join(b64_key.split()), validate=True)
    except Exception as exc:
        return key_type.upper(), None, f"Invalid Base64 public key encoding: {exc}"

    kt = key_type.lower()
    if kt == "ed25519":
        if len(raw_bytes) == 32:
            return "Ed25519", 256, None
        try:
            pub = load_der_public_key(raw_bytes)
            if isinstance(pub, ed25519.Ed25519PublicKey):
                return "Ed25519", 256, None
        except Exception:
            pass
        return "Ed25519", len(raw_bytes) * 8, "Unexpected Ed25519 public key byte length"

    try:
        pub = load_der_public_key(raw_bytes)
        if isinstance(pub, rsa.RSAPublicKey):
            return "RSA", pub.key_size, None
        if isinstance(pub, dsa.DSAPublicKey):
            return "DSA", pub.key_size, None
        if isinstance(pub, ec.EllipticCurvePublicKey):
            return "ECDSA", pub.curve.key_size, None
        return type(pub).__name__, None, None
    except Exception as exc:
        return key_type.upper(), None, f"Malformed SubjectPublicKeyInfo ASN.1 DER key: {exc}"


class DKIMAnalyzer:
    """Deterministic DNS DKIM selector discovery and cryptographic key analyzer."""

    def __init__(self, dns_analyzer: DNSAnalyzer) -> None:
        self.dns = dns_analyzer

    def analyze(self, domain: str, user_selectors: Optional[List[str]] = None) -> ModuleAssessmentDraft:
        user_provided = [s.strip() for s in (user_selectors or []) if s.strip()]
        user_lower = {s.lower() for s in user_provided}
        probe_list: List[str] = []
        seen_lower: set[str] = set()
        for candidate in user_provided + COMMON_DKIM_SELECTORS:
            low = candidate.lower()
            if low not in seen_lower:
                seen_lower.add(low)
                probe_list.append(candidate)

        discovered: List[Dict[str, Any]] = []
        missing_user_selectors: List[str] = []
        probed_not_found: List[str] = []
        dns_errors: List[str] = []

        for selector in probe_list:
            qname = f"{selector}._domainkey.{domain}"
            res = self.dns.query_txt(qname)
            if res.status in ("TIMEOUT", "ERROR"):
                dns_errors.append(f"{qname}: {res.error}")
                continue
            dkim_txts: List[str] = []
            for rec in res.records:
                parsed_check = parse_dkim_record(rec)
                if "p" in parsed_check or "DKIM1" in parsed_check.get("v", "").upper():
                    dkim_txts.append(rec)
            if not dkim_txts:
                if selector.lower() in user_lower:
                    missing_user_selectors.append(selector)
                else:
                    probed_not_found.append(selector)
                continue

            for raw_rec in dkim_txts:
                tags = parse_dkim_record(raw_rec)
                key_type = tags.get("k", "rsa").lower()
                version = tags.get("v", "DKIM1")
                hash_algos = [h.strip().lower() for h in tags.get("h", "").split(":") if h.strip()]
                flags = [fl.strip().lower() for fl in tags.get("t", "").split(":") if fl.strip()]
                has_p_tag = "p" in tags
                p_val = tags.get("p", "")

                if not has_p_tag:
                    algo_label, key_bits, key_err = key_type.upper(), None, "Missing required 'p=' public key tag"
                    is_revoked = False
                else:
                    algo_label, key_bits, key_err = inspect_dkim_public_key(key_type, p_val)
                    is_revoked = p_val == ""

                discovered.append(
                    {
                        "selector": selector,
                        "qname": qname,
                        "raw_record": raw_rec,
                        "version": version,
                        "key_type": algo_label,
                        "key_size": key_bits,
                        "hash_restrictions": hash_algos,
                        "flags": flags,
                        "revoked": is_revoked,
                        "key_error": key_err,
                        "user_supplied": selector.lower() in user_lower,
                    }
                )

        findings: List[FindingDraft] = []
        limitations: List[str] = []

        # Report explicitly requested selectors that could not be discovered
        for missing_sel in missing_user_selectors:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DKIM.value,
                    rule_id="DKIM_USER_SELECTOR_NOT_FOUND",
                    title=f"Provided DKIM Selector '{missing_sel}' Not Found",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config=f"Valid DKIM TXT record at {missing_sel}._domainkey.{domain}.",
                    technical_explanation=(
                        f"No DKIM public key record was discovered at '{missing_sel}._domainkey.{domain}'."
                    ),
                    recommended_remediation=(
                        "Verify the selector name in your mail service provider or publish the DKIM TXT record in DNS."
                    ),
                    deduction=35.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dkim",
                            source=f"{missing_sel}._domainkey.{domain}",
                            observed_value="Selector NXDOMAIN or no TXT record",
                            raw_payload={"selector": missing_sel, "user_supplied": True},
                        )
                    ],
                )
            )

        if not discovered and not missing_user_selectors:
            if dns_errors:
                limitations.append("DKIM DNS queries encountered resolver errors/timeouts.")
                status = CheckStatus.UNKNOWN
                score = None
            else:
                limitations.append(
                    "DKIM selectors are domain-specific and cannot be enumerated via DNS wildcard; "
                    f"probed {len(probe_list)} common selectors without discovery."
                )
                status = CheckStatus.NOT_TESTED
                score = None

            findings.append(
                FindingDraft(
                    module_name=ModuleName.DKIM.value,
                    rule_id="DKIM_SELECTOR_UNDISCOVERED",
                    title="DKIM Selectors Could Not Be Automatically Discovered",
                    severity=Severity.MEDIUM if not dns_errors else Severity.INFORMATIONAL,
                    status=status,
                    expected_config="Supply active DKIM selector(s) or verify DNS TXT publication at <selector>._domainkey.<domain>.",
                    technical_explanation=(
                        f"Probed {len(probe_list)} common selectors ({', '.join(probe_list[:8])}...) on '{domain}' "
                        "without finding a DKIM TXT record. Because DNS does not list DKIM selectors, absence from common "
                        "guesses does not prove DKIM is unconfigured, nor can it be counted as passing."
                    ),
                    recommended_remediation=(
                        "Re-run the scan with your specific DKIM selector(s) from outbound email headers (DKIM-Signature s= tag)."
                    ),
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dkim_probe_summary",
                            source=domain,
                            observed_value=f"0/{len(probe_list)} common selectors matched",
                            raw_payload={"probed_selectors": probe_list, "dns_errors": dns_errors},
                        )
                    ],
                )
            )
            return ModuleAssessmentDraft(
                module_name=ModuleName.DKIM.value,
                check_status=status,
                summary="No DKIM selector discovered from common defaults; selector input required for full cryptographic verification.",
                raw_score=score,
                findings=findings,
                limitations=limitations,
                metadata={"probed_selectors": probe_list, "discovered_keys": []},
            )

        # Analyze each discovered DKIM key
        if dns_errors:
            limitations.append(f"Some DKIM selector queries encountered DNS errors/timeouts ({len(dns_errors)}).")

        deductions = sum(f.deduction for f in findings)
        active_keys = 0

        for item in discovered:
            sel = item["selector"]
            qname = item["qname"]
            if item["revoked"]:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.DKIM.value,
                        rule_id="DKIM_REVOKED_KEY",
                        title=f"DKIM Selector '{sel}' Contains Revoked Empty Key",
                        severity=Severity.LOW,
                        status=CheckStatus.WARNING,
                        expected_config="Active 2048-bit RSA or Ed25519 key for active selectors; remove retired records.",
                        technical_explanation=f"'{qname}' has an empty 'p=' value, indicating a revoked/decommissioned DKIM key.",
                        recommended_remediation="Confirm active mail flows use a live rotated selector.",
                        deduction=5.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="dns_txt_dkim",
                                source=qname,
                                observed_value=item["raw_record"],
                                raw_payload=item,
                            )
                        ],
                    )
                )
                continue

            active_keys += 1
            if item["key_error"]:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.DKIM.value,
                        rule_id="DKIM_KEY_PARSE_ERROR",
                        title=f"Malformed DKIM Public Key for Selector '{sel}'",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="Valid ASN.1 DER SubjectPublicKeyInfo (RSA >= 2048-bit) or RFC 8463 Ed25519 key.",
                        technical_explanation=f"Could not parse public key for '{qname}': {item['key_error']}.",
                        recommended_remediation="Regenerate and republish a valid DKIM DNS TXT key record.",
                        deduction=45.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="dns_txt_dkim",
                                source=qname,
                                observed_value=item["raw_record"],
                                raw_payload=item,
                            )
                        ],
                    )
                )
                continue

            key_type = item["key_type"]
            key_size = item["key_size"]
            if key_type == "RSA" and key_size is not None:
                if key_size < 1024:
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.DKIM.value,
                            rule_id="DKIM_CRITICAL_WEAK_RSA",
                            title=f"Critically Weak {key_size}-bit RSA DKIM Key (Selector '{sel}')",
                            severity=Severity.CRITICAL,
                            status=CheckStatus.FAIL,
                            expected_config="RSA >= 2048-bit (or Ed25519) per RFC 8301.",
                            technical_explanation=f"Selector '{sel}' uses a {key_size}-bit RSA key, which is practically factorable.",
                            recommended_remediation="Immediately rotate to a 2048-bit RSA or Ed25519 DKIM key.",
                            deduction=65.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="dkim_public_key",
                                    source=qname,
                                    observed_value=f"RSA {key_size}-bit | {item['raw_record'][:160]}",
                                    raw_payload=item,
                                )
                            ],
                        )
                    )
                elif key_size < 2048:
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.DKIM.value,
                            rule_id="DKIM_WEAK_RSA_1024",
                            title=f"Insufficient {key_size}-bit RSA DKIM Key Strength (Selector '{sel}')",
                            severity=Severity.HIGH,
                            status=CheckStatus.FAIL,
                            expected_config="RSA 2048-bit minimum (RFC 8301 / NIST SP 800-57).",
                            technical_explanation=(
                                f"Selector '{sel}' publishes a {key_size}-bit RSA key. RFC 8301 deprecates <2048-bit DKIM keys "
                                "due to factoring risk."
                            ),
                            recommended_remediation="Rotate selector to a 2048-bit RSA (or Ed25519) DKIM key pair.",
                            deduction=40.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="dkim_public_key",
                                    source=qname,
                                    observed_value=f"RSA {key_size}-bit",
                                    raw_payload=item,
                                )
                            ],
                        )
                    )
            elif key_type == "DSA" or (key_type == "ECDSA" and key_size is not None and key_size < 224):
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.DKIM.value,
                        rule_id="DKIM_WEAK_RSA_1024",
                        title=f"Weak/Deprecated {key_type} DKIM Key (Selector '{sel}')",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="RSA >= 2048-bit or Ed25519 (RFC 8301 / RFC 8463).",
                        technical_explanation=f"Selector '{sel}' publishes a {key_type} ({key_size}-bit) key that falls below modern DKIM baselines.",
                        recommended_remediation="Rotate selector to a 2048-bit RSA or Ed25519 DKIM key.",
                        deduction=40.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="dkim_public_key",
                                source=qname[:250],
                                observed_value=f"{key_type} {key_size or ''}-bit",
                                raw_payload=item,
                            )
                        ],
                    )
                )

            if "sha1" in item["hash_restrictions"]:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.DKIM.value,
                        rule_id="DKIM_DEPRECATED_SHA1_RESTRICTION",
                        title=f"DKIM Selector '{sel}' Restricts Hashing to Deprecated SHA-1",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="h=sha256 (or omit h= to allow SHA-256 default per RFC 8301).",
                        technical_explanation="The 'h=sha1' tag forces SHA-1 signatures, which are cryptographically broken (RFC 8301).",
                        recommended_remediation="Update DKIM DNS record 'h=' tag to 'sha256' and configure MTA for rsa-sha256.",
                        deduction=35.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="dns_txt_dkim",
                                source=qname,
                                observed_value=item["raw_record"],
                                raw_payload=item,
                            )
                        ],
                    )
                )

            if "y" in item["flags"]:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.DKIM.value,
                        rule_id="DKIM_TESTING_MODE",
                        title=f"DKIM Selector '{sel}' Marked in Testing Mode (t=y)",
                        severity=Severity.MEDIUM,
                        status=CheckStatus.WARNING,
                        expected_config="Remove 't=y' flag once production signing is validated.",
                        technical_explanation="The 't=y' flag signals receivers to treat failed DKIM checks as unsigned.",
                        recommended_remediation="Remove 't=y' from the DKIM TXT record after verifying outbound signing.",
                        deduction=15.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="dns_txt_dkim",
                                source=qname,
                                observed_value=item["raw_record"],
                                raw_payload=item,
                            )
                        ],
                    )
                )

        if active_keys > 0 and not any(
            f.module_name == ModuleName.DKIM.value and f.status in (CheckStatus.FAIL, CheckStatus.WARNING)
            for f in findings
        ):
            strong_desc = ", ".join(
                f"{d['selector']} ({d['key_type']} {d['key_size']}-bit)"
                for d in discovered
                if not d["revoked"]
            )
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DKIM.value,
                    rule_id="DKIM_STRONG_KEYS_VERIFIED",
                    title="DKIM Public Key Strength Verified",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="Active DKIM selector(s) publishing >=2048-bit RSA or Ed25519 keys without SHA-1.",
                    technical_explanation=f"Verified active DKIM public key(s): {strong_desc}.",
                    recommended_remediation="Maintain periodic DKIM key rotation (annually or semi-annually).",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dkim_public_key",
                            source=domain,
                            observed_value=strong_desc,
                            raw_payload={"discovered": discovered},
                        )
                    ],
                )
            )

        if dns_errors:
            limitations.append(f"Some DKIM selector queries encountered DNS errors/timeouts ({len(dns_errors)}).")

        deductions = sum(f.deduction for f in findings)
        raw_score = max(0.0, round(100.0 - deductions, 2))
        if any(f.status == CheckStatus.FAIL for f in findings):
            overall_status = CheckStatus.FAIL
        elif any(f.status == CheckStatus.WARNING for f in findings):
            overall_status = CheckStatus.WARNING
        else:
            overall_status = CheckStatus.PASS

        return ModuleAssessmentDraft(
            module_name=ModuleName.DKIM.value,
            check_status=overall_status,
            summary=f"Discovered {len(discovered)} DKIM key record(s) across {len(probe_list)} probed selectors.",
            raw_score=raw_score,
            findings=findings,
            limitations=limitations,
            metadata={
                "discovered_keys": discovered,
                "probed_selectors": probe_list,
                "missing_user_selectors": missing_user_selectors,
            },
        )
