"""Module A3: RFC 7489 DMARC Policy, Alignment & Reporting Analyzer."""

import re
from typing import Dict, List, Tuple

from app.analyzers.base import EvidenceDraft, FindingDraft, ModuleAssessmentDraft
from app.analyzers.dns_analyzer import DNSAnalyzer
from app.schemas.common import CheckStatus, ModuleName, Severity

_VALID_DMARC_TAGS = {"v", "p", "sp", "pct", "adkim", "aspf", "rua", "ruf", "fo", "rf", "ri"}
_MAILTO_URI_RE = re.compile(r"^mailto:[^@\s,]+@[^@\s,]+$", re.IGNORECASE)


def parse_dmarc_record(raw_txt: str) -> Tuple[Dict[str, str], List[str]]:
    tags: Dict[str, str] = {}
    errors: List[str] = []
    parts = [p.strip() for p in raw_txt.split(";") if p.strip()]
    if not parts:
        return tags, ["Empty DMARC record."]

    for idx, part in enumerate(parts):
        if "=" not in part:
            errors.append(f"Malformed DMARC tag '{part}' (missing '=')")
            continue
        k, v = part.split("=", 1)
        key = k.strip().lower()
        val = v.strip()
        if idx == 0 and (key != "v" or val != "DMARC1"):
            errors.append("DMARC record must start with 'v=DMARC1'")
        if key not in _VALID_DMARC_TAGS:
            errors.append(f"Unknown DMARC tag '{key}'")
        if key in tags:
            errors.append(f"Duplicate DMARC tag '{key}'")
        tags[key] = val
    return tags, errors


class DMARCAnalyzer:
    """Deterministic RFC 7489 DMARC record analyzer."""

    def __init__(self, dns_analyzer: DNSAnalyzer) -> None:
        self.dns = dns_analyzer

    def analyze(self, domain: str) -> ModuleAssessmentDraft:
        qname = f"_dmarc.{domain}"
        txt_res = self.dns.query_txt(qname)
        findings: List[FindingDraft] = []

        if txt_res.status in ("TIMEOUT", "ERROR"):
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_DNS_UNREACHABLE",
                    title="DMARC DNS Query Failed",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.UNKNOWN,
                    expected_config=f"Resolvable DMARC TXT record at {qname}.",
                    technical_explanation=txt_res.error or "DNS error resolving _dmarc TXT record.",
                    recommended_remediation="Verify DNS reachability and retry assessment.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_error",
                            source=qname,
                            observed_value=txt_res.error or txt_res.status,
                            raw_payload={"status": txt_res.status},
                        )
                    ],
                )
            )
            return ModuleAssessmentDraft(
                module_name=ModuleName.DMARC.value,
                check_status=CheckStatus.UNKNOWN,
                summary=f"DMARC status unknown due to DNS error: {txt_res.error}",
                raw_score=None,
                findings=findings,
                limitations=[f"DMARC assessment inconclusive: {txt_res.error}"],
            )

        dmarc_records = [r for r in txt_res.records if re.match(r"^v\s*=\s*dmarc1\b", r.strip(), re.IGNORECASE)]
        if not dmarc_records:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_MISSING",
                    title="Missing DMARC Record",
                    severity=Severity.CRITICAL,
                    status=CheckStatus.FAIL,
                    expected_config=f'TXT at {qname}: "v=DMARC1; p=reject; adkim=s; aspf=s; rua=mailto:dmarc@{domain}"',
                    technical_explanation=(
                        f"No DMARC policy record was found at '{qname}'. Without DMARC, domain alignment between "
                        "header From and SPF/DKIM is unverified, leaving the domain vulnerable to direct From-header spoofing."
                    ),
                    recommended_remediation=(
                        f"Publish a DMARC record at '{qname}' starting with 'v=DMARC1; p=none; rua=mailto:...' "
                        "to monitor legitimate senders, then escalate to 'p=quarantine' and 'p=reject'."
                    ),
                    deduction=85.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value="No v=DMARC1 record found",
                            raw_payload={"txt_records": txt_res.records},
                        )
                    ],
                )
            )
            return ModuleAssessmentDraft(
                module_name=ModuleName.DMARC.value,
                check_status=CheckStatus.FAIL,
                summary="No DMARC record published.",
                raw_score=15.0,
                findings=findings,
                metadata={"dmarc_records": []},
            )

        if len(dmarc_records) > 1:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_MULTIPLE_RECORDS",
                    title="Multiple DMARC Records Published",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="Exactly one DMARC TXT record at _dmarc.<domain>.",
                    technical_explanation=(
                        f"Found {len(dmarc_records)} DMARC records at '{qname}'. RFC 7489 §6.6.3 mandates receivers "
                        "ignore DMARC policy when multiple records exist."
                    ),
                    recommended_remediation="Merge or delete duplicate DMARC TXT records so only one exists.",
                    deduction=50.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=" | ".join(dmarc_records),
                            raw_payload={"dmarc_records": dmarc_records},
                        )
                    ],
                )
            )

        primary = dmarc_records[0]
        tags, syntax_errors = parse_dmarc_record(primary)
        policy = tags.get("p", "").lower()
        sub_policy = tags.get("sp", policy).lower()
        adkim = tags.get("adkim", "r").lower()
        aspf = tags.get("aspf", "r").lower()
        rua_raw = tags.get("rua", "")
        ruf_raw = tags.get("ruf", "")
        pct_raw = tags.get("pct", "100")

        if policy not in ("none", "quarantine", "reject"):
            syntax_errors.append(f"Invalid or missing required 'p=' policy tag ('{policy or 'missing'}')")
        if "sp" in tags and sub_policy not in ("none", "quarantine", "reject"):
            syntax_errors.append(f"Invalid 'sp=' subdomain policy ('{sub_policy}')")
        if adkim not in ("r", "s"):
            syntax_errors.append(f"Invalid 'adkim=' alignment value ('{adkim}')")
        if aspf not in ("r", "s"):
            syntax_errors.append(f"Invalid 'aspf=' alignment value ('{aspf}')")

        try:
            pct = int(pct_raw)
            if not (0 <= pct <= 100):
                syntax_errors.append(f"'pct=' out of 0-100 range ({pct})")
                pct = 100
        except ValueError:
            syntax_errors.append(f"Non-integer 'pct=' value '{pct_raw}'")
            pct = 100

        if syntax_errors:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_SYNTAX_ERROR",
                    title="Invalid DMARC Record Syntax",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="RFC 7489 syntax beginning with v=DMARC1 and valid p= policy.",
                    technical_explanation=f"Syntax errors found in DMARC record: {'; '.join(syntax_errors)}.",
                    recommended_remediation="Correct malformed tags in the _dmarc TXT record.",
                    deduction=45.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload={"syntax_errors": syntax_errors, "tags": tags},
                        )
                    ],
                )
            )

        if policy == "none":
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_MONITORING_ONLY",
                    title="DMARC Policy Set to Monitoring-Only (p=none)",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="p=reject (or p=quarantine during gradual enforcement).",
                    technical_explanation=(
                        "With 'p=none', unauthorized emails failing SPF and DKIM alignment are still delivered to "
                        "recipients' inboxes without quarantine or rejection."
                    ),
                    recommended_remediation="Review aggregate RUA reports, verify legitimate senders, and escalate to p=quarantine then p=reject.",
                    deduction=45.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload={"p": policy, "sp": sub_policy},
                        )
                    ],
                )
            )
        elif policy == "quarantine":
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_QUARANTINE_POLICY",
                    title="DMARC Uses Quarantine Instead of Full Reject",
                    severity=Severity.LOW,
                    status=CheckStatus.WARNING,
                    expected_config="p=reject for strongest anti-spoofing enforcement.",
                    technical_explanation=(
                        "'p=quarantine' routes unaligned mail to spam/quarantine rather than rejecting it at SMTP time."
                    ),
                    recommended_remediation="Promote 'p=quarantine' to 'p=reject' once RUA reports show zero legitimate failures.",
                    deduction=10.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload={"p": policy},
                        )
                    ],
                )
            )

        if policy in ("quarantine", "reject") and pct < 100:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_PARTIAL_PCT",
                    title=f"Partial DMARC Enforcement (pct={pct}%)",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARNING,
                    expected_config="pct=100 for complete enforcement across all messages.",
                    technical_explanation=f"Only {pct}% of unaligned messages are subject to the '{policy}' policy.",
                    recommended_remediation="Increment 'pct=' to 100 as sender validation completes.",
                    deduction=15.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload={"pct": pct},
                        )
                    ],
                )
            )

        if policy in ("quarantine", "reject") and sub_policy == "none":
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_WEAK_SUBDOMAIN_POLICY",
                    title="Subdomain DMARC Policy Weakened to sp=none",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARNING,
                    expected_config="sp=reject (or omit sp= to inherit strict parent policy).",
                    technical_explanation="Setting 'sp=none' leaves subdomains unprotected against spoofing despite an enforcing parent policy.",
                    recommended_remediation="Update 'sp=' to 'reject' or 'quarantine'.",
                    deduction=15.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload={"sp": sub_policy},
                        )
                    ],
                )
            )

        # Alignment analysis
        if adkim == "r" or aspf == "r":
            relaxed_tags = [t for t, v in [("adkim", adkim), ("aspf", aspf)] if v == "r"]
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_RELAXED_ALIGNMENT",
                    title=f"Relaxed Identifier Alignment ({', '.join(relaxed_tags)}=r)",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="Consider adkim=s; aspf=s (strict alignment) if subdomains do not share organizational signing.",
                    technical_explanation=(
                        "Relaxed alignment allows organizational subdomains to satisfy From-header alignment; strict ('s') "
                        "requires exact domain match."
                    ),
                    recommended_remediation="Evaluate switching to adkim=s; aspf=s where subdomain isolation is required.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload={"adkim": adkim, "aspf": aspf},
                        )
                    ],
                )
            )

        # Aggregate reporting check
        rua_uris = [u.strip() for u in rua_raw.split(",") if u.strip()]
        if not rua_uris:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_MISSING_RUA",
                    title="No Aggregate Reporting URI (rua=) Configured",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARNING,
                    expected_config=f"rua=mailto:dmarc-reports@{domain}",
                    technical_explanation="Without 'rua=', domain owners receive no aggregate telemetry on spoofing attempts or alignment failures.",
                    recommended_remediation="Add a valid 'rua=mailto:...' reporting destination to monitor DMARC telemetry.",
                    deduction=12.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload={"rua": rua_uris},
                        )
                    ],
                )
            )
        else:
            invalid_uris = [u for u in rua_uris if not _MAILTO_URI_RE.match(u)]
            if invalid_uris:
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.DMARC.value,
                        rule_id="DMARC_INVALID_RUA_URI",
                        title="Malformed DMARC Aggregate Reporting URI",
                        severity=Severity.LOW,
                        status=CheckStatus.WARNING,
                        expected_config="RFC 7489 mailto: URIs in rua= tag.",
                        technical_explanation=f"Invalid RUA reporting URI(s): {', '.join(invalid_uris)}.",
                        recommended_remediation="Format all RUA destinations as valid 'mailto:user@domain' URIs.",
                        deduction=8.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="dns_txt_dmarc",
                                source=qname,
                                observed_value=primary,
                                raw_payload={"invalid_rua": invalid_uris},
                            )
                        ],
                    )
                )

        if not any(f.status in (CheckStatus.FAIL, CheckStatus.WARNING) for f in findings):
            findings.append(
                FindingDraft(
                    module_name=ModuleName.DMARC.value,
                    rule_id="DMARC_STRICT_ENFORCEMENT",
                    title="Strong DMARC Enforcement Configured",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="p=reject, pct=100, valid rua reporting, and explicit alignment.",
                    technical_explanation=f"DMARC enforces '{policy}' at pct={pct}% with RUA reporting ({rua_raw}).",
                    recommended_remediation="Continue reviewing DMARC aggregate reports for emerging spoofing patterns.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_dmarc",
                            source=qname,
                            observed_value=primary,
                            raw_payload=tags,
                        )
                    ],
                )
            )

        raw_score = max(0.0, round(100.0 - sum(f.deduction for f in findings), 2))
        if any(f.status == CheckStatus.FAIL for f in findings):
            overall_status = CheckStatus.FAIL
        elif any(f.status == CheckStatus.WARNING for f in findings):
            overall_status = CheckStatus.WARNING
        else:
            overall_status = CheckStatus.PASS

        return ModuleAssessmentDraft(
            module_name=ModuleName.DMARC.value,
            check_status=overall_status,
            summary=f"DMARC policy='{policy or 'invalid'}', sp='{sub_policy or 'none'}', adkim='{adkim}', aspf='{aspf}', pct={pct}%.",
            raw_score=raw_score,
            findings=findings,
            metadata={
                "dmarc_record": primary,
                "policy": policy,
                "sub_policy": sub_policy,
                "adkim": adkim,
                "aspf": aspf,
                "pct": pct,
                "rua": rua_uris,
                "ruf": [u.strip() for u in ruf_raw.split(",") if u.strip()],
            },
        )
