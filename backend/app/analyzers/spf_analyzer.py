"""Module A1: RFC 7208 Sender Policy Framework (SPF) Analyzer."""

import ipaddress
import re
from typing import Dict, List, Set, Tuple

from app.analyzers.base import EvidenceDraft, FindingDraft, ModuleAssessmentDraft
from app.analyzers.dns_analyzer import DNSAnalyzer
from app.schemas.common import CheckStatus, ModuleName, Severity

_MECHANISM_RE = re.compile(r"^([+\-~?]?)(all|include|a|mx|ptr|ip4|ip6|exists)(?::([^/]+))?(/.*)?$", re.IGNORECASE)
_MODIFIER_RE = re.compile(r"^(redirect|exp)=(.+)$", re.IGNORECASE)


def _validate_cidr(value: str, version: int) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        net = ipaddress.ip_network(value, strict=False)
        return net.version == version
    except ValueError:
        return False


class SPFAnalyzer:
    """Deterministic RFC 7208 SPF record and recursive DNS lookup analyzer."""

    def __init__(self, dns_analyzer: DNSAnalyzer) -> None:
        self.dns = dns_analyzer

    def analyze(self, domain: str) -> ModuleAssessmentDraft:
        txt_res = self.dns.query_txt(domain)
        findings: List[FindingDraft] = []

        if txt_res.status in ("TIMEOUT", "ERROR"):
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_DNS_UNREACHABLE",
                    title="SPF DNS Query Failed",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.UNKNOWN,
                    expected_config=f"Resolvable TXT record at {domain} starting with v=spf1.",
                    technical_explanation=txt_res.error or "DNS resolver encountered an error querying TXT records.",
                    recommended_remediation="Verify authoritative DNS availability and retry the scan.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_error",
                            source=domain,
                            observed_value=txt_res.error or txt_res.status,
                            raw_payload={"status": txt_res.status},
                        )
                    ],
                )
            )
            return ModuleAssessmentDraft(
                module_name=ModuleName.SPF.value,
                check_status=CheckStatus.UNKNOWN,
                summary=f"SPF status unknown due to DNS error: {txt_res.error}",
                raw_score=None,
                findings=findings,
                limitations=[f"SPF assessment inconclusive: {txt_res.error}"],
            )

        spf_records = [r for r in txt_res.records if r.lower().startswith("v=spf1") and (len(r) == 6 or r[6].isspace())]

        if not spf_records:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_MISSING",
                    title="Missing SPF Record",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config='TXT "v=spf1 include:_spf.example.com -all"',
                    technical_explanation=(
                        f"No SPF (v=spf1) TXT record was found for '{domain}'. Without SPF, receiving MTAs cannot "
                        "verify whether sending IPs are authorized to transmit mail for this domain."
                    ),
                    recommended_remediation=(
                        f"Publish a single SPF TXT record at '{domain}' authorizing legitimate outbound mail servers "
                        "and ending with '-all' (hardfail) or '~all' during staged rollout."
                    ),
                    deduction=75.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt",
                            source=domain,
                            observed_value="No v=spf1 record found",
                            raw_payload={"txt_records": txt_res.records},
                        )
                    ],
                )
            )
            return ModuleAssessmentDraft(
                module_name=ModuleName.SPF.value,
                check_status=CheckStatus.FAIL,
                summary="No SPF record published.",
                raw_score=25.0,
                findings=findings,
                metadata={"spf_records": []},
            )

        if len(spf_records) > 1:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_MULTIPLE_RECORDS",
                    title="Multiple SPF Records Detected (RFC 7208 PermError)",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="Exactly one TXT record beginning with 'v=spf1' per domain.",
                    technical_explanation=(
                        f"Found {len(spf_records)} SPF records for '{domain}'. Per RFC 7208 Section 3.2, domains MUST NOT "
                        "publish multiple SPF records; receivers evaluate this as PermError."
                    ),
                    recommended_remediation=(
                        "Consolidate all authorized mechanisms into a single v=spf1 TXT record and remove duplicates."
                    ),
                    deduction=45.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=" | ".join(spf_records),
                            raw_payload={"spf_records": spf_records},
                        )
                    ],
                )
            )

        primary_spf = spf_records[0]
        tokens = primary_spf.split()[1:]
        syntax_errors: List[str] = []
        mechanisms_parsed: List[Dict[str, str]] = []
        all_qualifier: str | None = None
        has_redirect = False

        for token in tokens:
            m_mod = _MODIFIER_RE.match(token)
            if m_mod:
                mod_name = m_mod.group(1).lower()
                if mod_name == "redirect":
                    has_redirect = True
                mechanisms_parsed.append({"type": "modifier", "name": mod_name, "value": m_mod.group(2)})
                continue

            m_mech = _MECHANISM_RE.match(token)
            if not m_mech:
                syntax_errors.append(f"Unrecognized SPF token '{token}'")
                continue

            qualifier = m_mech.group(1) or "+"
            mech_name = m_mech.group(2).lower()
            target = m_mech.group(3) or ""
            cidr = m_mech.group(4) or ""

            if mech_name == "ip4":
                if not _validate_cidr(target + cidr, 4):
                    syntax_errors.append(f"Invalid ip4 CIDR '{token}'")
            elif mech_name == "ip6":
                if not _validate_cidr(target + cidr, 6):
                    syntax_errors.append(f"Invalid ip6 CIDR '{token}'")
            elif mech_name in ("include", "exists", "ptr", "all") and cidr:
                syntax_errors.append(f"Mechanism '{mech_name}' does not permit CIDR length in '{token}'")
            elif mech_name in ("include", "exists") and not target:
                syntax_errors.append(f"Mechanism '{mech_name}' requires a domain target in '{token}'")
            elif mech_name == "all":
                if all_qualifier is None:
                    all_qualifier = qualifier
                else:
                    syntax_errors.append("Multiple 'all' mechanisms present in SPF record")

            mechanisms_parsed.append(
                {"type": "mechanism", "qualifier": qualifier, "name": mech_name, "target": target, "cidr": cidr}
            )

        if syntax_errors:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_SYNTAX_ERROR",
                    title="Invalid SPF Record Syntax",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="RFC 7208 compliant mechanisms and valid IPv4/IPv6 CIDRs.",
                    technical_explanation=f"Syntax errors detected in SPF record: {'; '.join(syntax_errors)}.",
                    recommended_remediation="Fix malformed SPF tokens and verify syntax before publishing.",
                    deduction=35.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=primary_spf,
                            raw_payload={"syntax_errors": syntax_errors},
                        )
                    ],
                )
            )

        # Resolve effective 'redirect=' qualifier when no terminal 'all' mechanism is present (RFC 7208 §6.1)
        if all_qualifier is None and has_redirect:
            redirect_targets = [
                m["value"].strip().rstrip(".").lower()
                for m in mechanisms_parsed
                if m.get("type") == "modifier" and m.get("name") == "redirect"
            ]
            seen_redir: Set[str] = {domain.lower()}
            cur_redir = redirect_targets[0] if redirect_targets else ""
            for _ in range(10):
                if not cur_redir or cur_redir in seen_redir:
                    break
                seen_redir.add(cur_redir)
                redir_res = self.dns.query_txt(cur_redir)
                redir_spfs = [
                    r for r in redir_res.records if r.lower().startswith("v=spf1") and (len(r) == 6 or r[6].isspace())
                ]
                if not redir_spfs:
                    break
                next_redir = ""
                for tok in redir_spfs[0].split()[1:]:
                    mm = _MECHANISM_RE.match(tok)
                    if mm and mm.group(2).lower() == "all":
                        all_qualifier = mm.group(1) or "+"
                        break
                    md = _MODIFIER_RE.match(tok)
                    if md and md.group(1).lower() == "redirect":
                        next_redir = md.group(2).strip().rstrip(".").lower()
                if all_qualifier is not None:
                    break
                cur_redir = next_redir

        # Evaluate 'all' qualifier
        if all_qualifier == "+":
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_PERMISSIVE_PLUS_ALL",
                    title="Overly Permissive '+all' SPF Policy",
                    severity=Severity.CRITICAL,
                    status=CheckStatus.FAIL,
                    expected_config="Record terminating with '-all' (Fail) or '~all' (SoftFail).",
                    technical_explanation=(
                        "The '+all' mechanism authorizes every IP address on the Internet to send email as this domain, "
                        "completely neutralizing SPF anti-spoofing protection."
                    ),
                    recommended_remediation="Immediately replace '+all' with '-all' (or '~all' while auditing legitimate senders).",
                    deduction=70.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=primary_spf,
                            raw_payload={"all_qualifier": "+"},
                        )
                    ],
                )
            )
        elif all_qualifier == "?":
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_NEUTRAL_ALL",
                    title="Neutral '?all' SPF Policy Provides Weak Spoofing Protection",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="End SPF record with '-all' (strict reject) or '~all' (softfail).",
                    technical_explanation="The '?all' neutral qualifier instructs receivers neither to pass nor fail unauthorized hosts.",
                    recommended_remediation="Transition '?all' to '~all' and then '-all' after validating all outbound relays.",
                    deduction=35.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=primary_spf,
                            raw_payload={"all_qualifier": "?"},
                        )
                    ],
                )
            )
        elif all_qualifier == "~":
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_SOFTFAIL_ALL",
                    title="SPF Uses SoftFail ('~all') Instead of HardFail ('-all')",
                    severity=Severity.LOW,
                    status=CheckStatus.WARNING,
                    expected_config="Terminate SPF record with '-all' once all sending sources are verified.",
                    technical_explanation=(
                        "SoftFail ('~all') flags unauthorized senders as suspicious rather than explicit failures, "
                        "which weakens strict enforcement when DMARC is absent or relaxed."
                    ),
                    recommended_remediation="Verify all outbound senders in DMARC reports, then tighten '~all' to '-all'.",
                    deduction=10.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=primary_spf,
                            raw_payload={"all_qualifier": "~"},
                        )
                    ],
                )
            )
        elif all_qualifier is None and not has_redirect:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_MISSING_ALL",
                    title="SPF Record Lacks Explicit 'all' Mechanism or 'redirect' Modifier",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARNING,
                    expected_config="Explicit trailing '-all' mechanism or 'redirect=' modifier.",
                    technical_explanation="Without a trailing 'all' or 'redirect=', evaluation defaults to neutral per RFC 7208 §4.7.",
                    recommended_remediation="Append '-all' to explicitly reject unlisted sending servers.",
                    deduction=25.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=primary_spf,
                            raw_payload={"has_all": False, "has_redirect": False},
                        )
                    ],
                )
            )

        # Deprecated ptr mechanism check
        if any(m.get("name") == "ptr" for m in mechanisms_parsed):
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_DEPRECATED_PTR",
                    title="Deprecated 'ptr' Mechanism Used in SPF",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.WARNING,
                    expected_config="Use explicit 'ip4', 'ip6', or 'include' mechanisms instead of 'ptr'.",
                    technical_explanation="RFC 7208 Section 5.5 strongly discourages 'ptr' due to slow, unreliable reverse DNS lookups.",
                    recommended_remediation="Replace 'ptr' with explicit IPv4/IPv6 CIDR blocks or verified 'include' domains.",
                    deduction=12.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=primary_spf,
                            raw_payload={"deprecated_mechanism": "ptr"},
                        )
                    ],
                )
            )

        # Recursive DNS lookup count check (RFC 7208 Section 4.6.4 limit: 10)
        lookup_count, lookup_chain, cyclic = self._count_dns_lookups(domain, primary_spf)
        if cyclic:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_INCLUDE_CYCLE",
                    title="Cyclic SPF Include/Redirect Reference Detected",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="Acyclic SPF include/redirect dependency graph.",
                    technical_explanation="A circular reference exists across SPF 'include:' or 'redirect=' targets.",
                    recommended_remediation="Remove the circular include/redirect target to prevent PermError.",
                    deduction=35.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="spf_lookup_graph",
                            source=domain,
                            observed_value=" -> ".join(lookup_chain),
                            raw_payload={"lookup_chain": lookup_chain},
                        )
                    ],
                )
            )

        if lookup_count > 10:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_LOOKUP_LIMIT_EXCEEDED",
                    title=f"SPF Exceeds 10-DNS-Lookup Limit ({lookup_count} lookups)",
                    severity=Severity.HIGH,
                    status=CheckStatus.FAIL,
                    expected_config="At most 10 DNS-querying mechanisms (include, a, mx, ptr, exists, redirect).",
                    technical_explanation=(
                        f"Recursive resolution requires {lookup_count} DNS lookups, exceeding RFC 7208's strict 10-lookup cap "
                        "and causing receivers to return PermError."
                    ),
                    recommended_remediation="Flatten unused 'include:' entries or consolidate IPs into ip4/ip6 mechanisms.",
                    deduction=35.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="spf_lookup_count",
                            source=domain,
                            observed_value=f"{lookup_count} DNS lookups ({', '.join(lookup_chain[:10])})",
                            raw_payload={"lookup_count": lookup_count, "lookup_chain": lookup_chain},
                        )
                    ],
                )
            )
        elif lookup_count >= 8:
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_LOOKUP_LIMIT_NEAR",
                    title=f"SPF DNS Lookup Count Approaching Limit ({lookup_count}/10)",
                    severity=Severity.LOW,
                    status=CheckStatus.WARNING,
                    expected_config="Maintain comfortable headroom below 10 DNS lookups.",
                    technical_explanation=f"SPF currently consumes {lookup_count} of 10 allowed DNS lookups; future vendor additions could trigger PermError.",
                    recommended_remediation="Audit third-party 'include:' chains and prune decommissioned mail senders.",
                    deduction=5.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="spf_lookup_count",
                            source=domain,
                            observed_value=f"{lookup_count}/10 lookups",
                            raw_payload={"lookup_count": lookup_count, "lookup_chain": lookup_chain},
                        )
                    ],
                )
            )

        if not any(f.status in (CheckStatus.FAIL, CheckStatus.WARNING) for f in findings):
            findings.append(
                FindingDraft(
                    module_name=ModuleName.SPF.value,
                    rule_id="SPF_VALID_STRICT",
                    title="Valid Strict SPF Configuration",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="Single valid SPF record with <=10 DNS lookups and '-all' enforcement.",
                    technical_explanation=(
                        f"Published SPF record enforces strict '-all' with {lookup_count} DNS lookup(s) and valid RFC 7208 syntax."
                    ),
                    recommended_remediation="Continue monitoring sender inventory before adding new SaaS mail providers.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_spf",
                            source=domain,
                            observed_value=primary_spf,
                            raw_payload={"lookup_count": lookup_count, "all_qualifier": all_qualifier},
                        )
                    ],
                )
            )

        total_deduction = sum(f.deduction for f in findings)
        raw_score = max(0.0, round(100.0 - total_deduction, 2))
        if any(f.status == CheckStatus.FAIL for f in findings):
            overall_status = CheckStatus.FAIL
        elif any(f.status == CheckStatus.WARNING for f in findings):
            overall_status = CheckStatus.WARNING
        else:
            overall_status = CheckStatus.PASS

        return ModuleAssessmentDraft(
            module_name=ModuleName.SPF.value,
            check_status=overall_status,
            summary=f"SPF evaluated ({overall_status.value}): {lookup_count}/10 DNS lookups, qualifier='{all_qualifier or 'none'}'.",
            raw_score=raw_score,
            findings=findings,
            metadata={
                "spf_record": primary_spf,
                "record_count": len(spf_records),
                "lookup_count": lookup_count,
                "lookup_chain": lookup_chain,
                "all_qualifier": all_qualifier,
            },
        )

    def _count_dns_lookups(
        self,
        root_domain: str,
        spf_text: str,
    ) -> Tuple[int, List[str], bool]:
        """Recursively count RFC 7208 Section 4.6.4 DNS-querying mechanisms cleanly across DAGs."""
        chain: List[str] = []
        cyclic = False
        subtree_cache: Dict[str, int] = {}

        def resolve_branch(target: str, depth: int, active_stack: Set[str]) -> int:
            nonlocal cyclic
            if target in active_stack:
                cyclic = True
                return 0
            if target in subtree_cache:
                return subtree_cache[target]
            sub = self.dns.query_txt(target)
            sub_spfs = [r for r in sub.records if r.lower().startswith("v=spf1") and (len(r) == 6 or r[6].isspace())]
            if not sub_spfs:
                subtree_cache[target] = 0
                return 0
            sub_count = walk(target, sub_spfs[0], depth + 1, active_stack | {target})
            subtree_cache[target] = sub_count
            return sub_count

        def walk(current_domain: str, text: str, depth: int, active_stack: Set[str]) -> int:
            if depth > 12:
                return 0
            count = 0
            for token in text.split()[1:]:
                m_mod = _MODIFIER_RE.match(token)
                if m_mod and m_mod.group(1).lower() == "redirect":
                    target = m_mod.group(2).strip().rstrip(".").lower()
                    count += 1
                    chain.append(f"redirect:{target}")
                    count += resolve_branch(target, depth, active_stack)
                    continue

                m_mech = _MECHANISM_RE.match(token)
                if not m_mech:
                    continue
                mech = m_mech.group(2).lower()
                target = (m_mech.group(3) or current_domain).strip().rstrip(".").lower()
                if mech == "include":
                    count += 1
                    chain.append(f"include:{target}")
                    count += resolve_branch(target, depth, active_stack)
                elif mech in ("a", "mx", "ptr", "exists"):
                    count += 1
                    chain.append(f"{mech}:{target}")
                elif mech == "all":
                    break
                if count > 20:
                    break
            return count

        total = walk(root_domain, spf_text, 0, {root_domain.lower()})
        return total, chain, cyclic
