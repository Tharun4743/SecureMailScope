"""Module B2: RFC 8461 MTA-STS and RFC 8460 TLS-RPT Analyzer."""

import http.client
import socket
import ssl
from typing import Any, Dict, List, Optional, Tuple

import certifi

from app.analyzers.base import EvidenceDraft, FindingDraft
from app.analyzers.dns_analyzer import DNSAnalyzer
from app.config import get_settings
from app.schemas.common import CheckStatus, ModuleName, Severity
from app.utils.network_guard import SSRFBlockedError, resolve_safe_ips

MAX_MTA_STS_POLICY_BYTES = 65536


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned strictly to an SSRF-validated IP address (prevents DNS rebinding)."""

    def __init__(self, host: str, pinned_ip: str, timeout: float, ssl_context: ssl.SSLContext) -> None:
        super().__init__(host=host, port=443, timeout=timeout, context=ssl_context)
        self._pinned_ip = pinned_ip
        self._sni_host = host

    def connect(self) -> None:
        af = socket.AF_INET6 if ":" in self._pinned_ip else socket.AF_INET
        raw_sock = socket.socket(af, socket.SOCK_STREAM)
        raw_sock.settimeout(self.timeout)
        try:
            raw_sock.connect((self._pinned_ip, self.port))
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise


def _fetch_pinned_mta_sts_policy(
    sts_host: str,
    validated_ips: List[str],
    timeout: float,
) -> Tuple[int, Optional[str], Optional[str], str]:
    """Fetch /.well-known/mta-sts.txt directly from validated IPs with 64 KiB cap and no redirects."""
    ctx = ssl.create_default_context(cafile=certifi.where())
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    last_exc: Optional[Exception] = None
    for ip in validated_ips:
        conn: Optional[_PinnedHTTPSConnection] = None
        try:
            conn = _PinnedHTTPSConnection(sts_host, ip, timeout=timeout, ssl_context=ctx)
            conn.request(
                "GET",
                "/.well-known/mta-sts.txt",
                headers={
                    "Host": sts_host,
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                    "User-Agent": "SecureMailScope/1.0",
                },
            )
            resp = conn.getresponse()
            raw_body = resp.read(MAX_MTA_STS_POLICY_BYTES + 1)
            if len(raw_body) > MAX_MTA_STS_POLICY_BYTES:
                raise ValueError(
                    f"MTA-STS policy exceeded RFC 8461 64 KiB limit ({len(raw_body)}+ bytes)."
                )
            text = raw_body.decode("utf-8", errors="replace")
            return resp.status, resp.getheader("location"), resp.getheader("content-type"), text
        except Exception as exc:
            last_exc = exc
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
    if last_exc is not None:
        raise last_exc
    raise OSError(f"No reachable IP endpoints for {sts_host}")


def parse_mta_sts_policy_text(policy_text: str) -> Dict[str, Any]:
    """Parse RFC 8461 MTA-STS policy text lines."""
    parsed: Dict[str, Any] = {"mx": []}
    for raw_line in policy_text.splitlines():
        line = raw_line.strip()
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        val = v.strip()
        if key == "mx":
            parsed["mx"].append(val.lower())
        else:
            parsed[key] = val
    return parsed


def _mx_matches_pattern(mx_host: str, patterns: List[str]) -> bool:
    host = mx_host.lower().rstrip(".")
    for raw_pat in patterns:
        pat = raw_pat.lower().rstrip(".")
        if pat.startswith("*."):
            base = pat[2:]
            # RFC 8461: single leftmost wildcard covering >= 1 non-wildcard labels
            if "." in base and host.endswith(pat[1:]) and host.count(".") == pat.count("."):
                return True
        elif host == pat:
            return True
    return False


class MTASTSAnalyzer:
    """Deterministic RFC 8461 MTA-STS and RFC 8460 TLS-RPT evaluator."""

    def __init__(self, dns_analyzer: DNSAnalyzer) -> None:
        self.dns = dns_analyzer
        self.settings = get_settings()

    def analyze(self, domain: str, mx_hosts: List[str]) -> Tuple[List[FindingDraft], Dict[str, Any], float]:
        findings: List[FindingDraft] = []
        metadata: Dict[str, Any] = {
            "mta_sts_dns": None,
            "mta_sts_policy": None,
            "tls_rpt_dns": None,
            "mta_sts_tested": False,
        }
        deduction = 0.0

        # 1. MTA-STS DNS record (_mta-sts.<domain>)
        sts_qname = f"_mta-sts.{domain}"
        sts_dns = self.dns.query_txt(sts_qname)
        sts_records = [r for r in sts_dns.records if "v=stsv1" in r.lower()]

        if sts_dns.status in ("TIMEOUT", "ERROR"):
            deduction += 5.0
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="MTA_STS_DNS_ERROR",
                    title="MTA-STS DNS Lookup Failed",
                    severity=Severity.LOW,
                    status=CheckStatus.UNKNOWN,
                    expected_config=f"Resolvable TXT at {sts_qname} advertising v=STSv1.",
                    technical_explanation=sts_dns.error or "DNS timeout/error querying _mta-sts TXT record.",
                    recommended_remediation="Verify authoritative DNS responsiveness for _mta-sts subdomain.",
                    deduction=5.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_mta_sts",
                            source=sts_qname[:250],
                            observed_value=sts_dns.error or sts_dns.status,
                            raw_payload={"status": sts_dns.status},
                        )
                    ],
                )
            )
        elif len(sts_records) > 1:
            metadata["mta_sts_tested"] = True
            deduction += 12.0
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="MTA_STS_INVALID_POLICY",
                    title="Multiple _mta-sts TXT Records Published",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    expected_config=f"Single v=STSv1 TXT record at {sts_qname}.",
                    technical_explanation=f"Published {len(sts_records)} _mta-sts TXT records; RFC 8461 requires a single record.",
                    recommended_remediation="Remove duplicate _mta-sts TXT records so only one v=STSv1 entry remains.",
                    deduction=12.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_mta_sts",
                            source=sts_qname[:250],
                            observed_value=" | ".join(sts_records)[:500],
                            raw_payload={"records": sts_records},
                        )
                    ],
                )
            )
        elif not sts_records:
            metadata["mta_sts_tested"] = True
            deduction += 15.0
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="MTA_STS_MISSING",
                    title="MTA-STS Policy Not Published",
                    severity=Severity.MEDIUM,
                    status=CheckStatus.FAIL,
                    expected_config=f'TXT at {sts_qname}: "v=STSv1; id=..." and HTTPS policy at https://mta-sts.{domain}/.well-known/mta-sts.txt',
                    technical_explanation=(
                        "Without MTA-STS (RFC 8461) or DANE, sending MTAs cannot enforce TLS encryption or verify MX "
                        "server certificates, leaving SMTP vulnerable to active STARTTLS stripping/downgrade attacks."
                    ),
                    recommended_remediation=(
                        f"Publish _mta-sts.{domain} TXT and host /.well-known/mta-sts.txt starting in 'mode: testing', "
                        "then promote to 'mode: enforce'."
                    ),
                    deduction=15.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_mta_sts",
                            source=sts_qname,
                            observed_value=sts_dns.error or "No v=STSv1 TXT record found",
                            raw_payload={"status": sts_dns.status, "records": sts_dns.records},
                        )
                    ],
                )
            )
        else:
            metadata["mta_sts_tested"] = True
            metadata["mta_sts_dns"] = sts_records[0]
            sts_host = f"mta-sts.{domain}"
            policy_url = f"https://{sts_host}/.well-known/mta-sts.txt"
            try:
                safe_ips = resolve_safe_ips(sts_host, port=443)
                # RFC 8461 §3.3 prohibits HTTP redirects on MTA-STS policy fetches
                status_code, location_hdr, _content_type, body_text = _fetch_pinned_mta_sts_policy(
                    sts_host,
                    safe_ips,
                    timeout=self.settings.http_timeout_seconds,
                )

                if status_code in (301, 302, 303, 307, 308):
                    deduction += 12.0
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.TLS.value,
                            rule_id="MTA_STS_REDIRECT_FORBIDDEN",
                            title="MTA-STS Policy Endpoint Returns Prohibited HTTP Redirect",
                            severity=Severity.MEDIUM,
                            status=CheckStatus.FAIL,
                            expected_config="HTTP 200 OK text/plain response without redirects (RFC 8461 §3.3).",
                            technical_explanation=f"Received HTTP {status_code} redirect from {policy_url}; RFC 8461 forbids redirects.",
                            recommended_remediation="Serve mta-sts.txt directly with HTTP 200 over TLS at the exact URL.",
                            deduction=12.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="http_mta_sts",
                                    source=policy_url[:250],
                                    observed_value=f"HTTP {status_code} -> {location_hdr or ''}",
                                    raw_payload={"status_code": status_code},
                                )
                            ],
                        )
                    )
                elif status_code != 200:
                    deduction += 12.0
                    findings.append(
                        FindingDraft(
                            module_name=ModuleName.TLS.value,
                            rule_id="MTA_STS_POLICY_UNFETCHABLE",
                            title=f"MTA-STS Policy Fetch Failed (HTTP {status_code})",
                            severity=Severity.MEDIUM,
                            status=CheckStatus.FAIL,
                            expected_config="HTTP 200 OK serving valid RFC 8461 policy text.",
                            technical_explanation=f"Fetching {policy_url} returned HTTP {status_code}.",
                            recommended_remediation="Ensure mta-sts subdomain serves /.well-known/mta-sts.txt with a valid TLS cert.",
                            deduction=12.0,
                            evidences=[
                                EvidenceDraft(
                                    evidence_type="http_mta_sts",
                                    source=policy_url[:250],
                                    observed_value=f"HTTP {status_code}",
                                    raw_payload={"status_code": status_code},
                                )
                            ],
                        )
                    )
                else:
                    policy = parse_mta_sts_policy_text(body_text)
                    metadata["mta_sts_policy"] = policy
                    version_val = str(policy.get("version", "")).strip()
                    mode = str(policy.get("mode", "")).lower()
                    max_age_str = str(policy.get("max_age", ""))
                    max_age_valid = True
                    try:
                        max_age = int(max_age_str)
                        if max_age < 0:
                            max_age_valid = False
                    except ValueError:
                        max_age = 0
                        max_age_valid = False

                    if version_val.lower() != "stsv1" or mode not in ("testing", "none", "enforce") or not max_age_valid:
                        deduction += 12.0
                        findings.append(
                            FindingDraft(
                                module_name=ModuleName.TLS.value,
                                rule_id="MTA_STS_INVALID_POLICY",
                                title="Malformed or Incomplete MTA-STS Policy File",
                                severity=Severity.MEDIUM,
                                status=CheckStatus.FAIL,
                                expected_config="version: STSv1, mode: enforce|testing|none, valid max_age integer, and mx: entries.",
                                technical_explanation=(
                                    f"Fetched policy failed RFC 8461 validation (version='{version_val or 'missing'}', "
                                    f"mode='{mode or 'missing'}', max_age='{max_age_str or 'missing'}')."
                                ),
                                recommended_remediation="Publish a valid text/plain RFC 8461 mta-sts.txt policy file.",
                                deduction=12.0,
                                evidences=[
                                    EvidenceDraft(
                                        evidence_type="http_mta_sts",
                                        source=policy_url[:250],
                                        observed_value=body_text.strip()[:500],
                                        raw_payload=policy,
                                    )
                                ],
                            )
                        )
                    elif mode in ("testing", "enforce") and not policy.get("mx"):
                        deduction += 12.0
                        findings.append(
                            FindingDraft(
                                module_name=ModuleName.TLS.value,
                                rule_id="MTA_STS_MX_MISMATCH",
                                title="MTA-STS Policy Omits Required mx: Host Patterns",
                                severity=Severity.HIGH,
                                status=CheckStatus.FAIL,
                                expected_config="One or more 'mx:' patterns matching published MX records.",
                                technical_explanation=f"MTA-STS policy in '{mode}' mode has no 'mx:' lines (RFC 8461 §3.2).",
                                recommended_remediation="Add 'mx:' lines covering every MX hostname for the domain.",
                                deduction=12.0,
                                evidences=[
                                    EvidenceDraft(
                                        evidence_type="http_mta_sts",
                                        source=policy_url[:250],
                                        observed_value=body_text.strip()[:500],
                                        raw_payload=policy,
                                    )
                                ],
                            )
                        )
                    elif mode == "testing":
                        deduction += 6.0
                        findings.append(
                            FindingDraft(
                                module_name=ModuleName.TLS.value,
                                rule_id="MTA_STS_TESTING_MODE",
                                title="MTA-STS Policy Is in Testing Mode (Not Enforcing)",
                                severity=Severity.LOW,
                                status=CheckStatus.WARNING,
                                expected_config="mode: enforce with max_age >= 86400.",
                                technical_explanation="MTA-STS 'mode: testing' reports failures via TLS-RPT but does not block insecure delivery.",
                                recommended_remediation="Verify TLS-RPT reports are clean, then switch policy mode to 'enforce'.",
                                deduction=6.0,
                                evidences=[
                                    EvidenceDraft(
                                        evidence_type="http_mta_sts",
                                        source=policy_url[:250],
                                        observed_value=body_text.strip()[:500],
                                        raw_payload=policy,
                                    )
                                ],
                            )
                        )
                    elif mode == "none":
                        deduction += 12.0
                        findings.append(
                            FindingDraft(
                                module_name=ModuleName.TLS.value,
                                rule_id="MTA_STS_MODE_NONE",
                                title="MTA-STS Policy Mode Disabled (mode: none)",
                                severity=Severity.MEDIUM,
                                status=CheckStatus.FAIL,
                                expected_config="mode: enforce",
                                technical_explanation="MTA-STS 'mode: none' disables strict transport policy enforcement.",
                                recommended_remediation="Enable 'mode: testing' followed by 'mode: enforce'.",
                                deduction=12.0,
                                evidences=[
                                    EvidenceDraft(
                                        evidence_type="http_mta_sts",
                                        source=policy_url[:250],
                                        observed_value=body_text.strip()[:500],
                                        raw_payload=policy,
                                    )
                                ],
                            )
                        )
                    elif mode == "enforce":
                        if max_age < 86400:
                            deduction += 4.0
                            findings.append(
                                FindingDraft(
                                    module_name=ModuleName.TLS.value,
                                    rule_id="MTA_STS_SHORT_MAX_AGE",
                                    title=f"MTA-STS max_age Too Short ({max_age}s)",
                                    severity=Severity.LOW,
                                    status=CheckStatus.WARNING,
                                    expected_config="max_age >= 86400 (recommended 604800+ seconds).",
                                    technical_explanation="Short max_age weakens cached protection against temporary DNS/TLS disruption.",
                                    recommended_remediation="Increase max_age in mta-sts.txt to at least 86400 (1 day) or 604800 (1 week).",
                                    deduction=4.0,
                                    evidences=[
                                        EvidenceDraft(
                                            evidence_type="http_mta_sts",
                                            source=policy_url[:250],
                                            observed_value=f"max_age={max_age}",
                                            raw_payload=policy,
                                        )
                                    ],
                                )
                            )
                        else:
                            findings.append(
                                FindingDraft(
                                    module_name=ModuleName.TLS.value,
                                    rule_id="MTA_STS_ENFORCED",
                                    title="MTA-STS Enforced",
                                    severity=Severity.INFORMATIONAL,
                                    status=CheckStatus.PASS,
                                    expected_config="mode: enforce with matching MX patterns and max_age >= 86400.",
                                    technical_explanation=f"MTA-STS enforces TLS across MX patterns {policy.get('mx', [])} (max_age={max_age}s).",
                                    recommended_remediation="Keep mta-sts.txt synchronized when adding or rotating MX hostnames.",
                                    deduction=0.0,
                                    evidences=[
                                        EvidenceDraft(
                                            evidence_type="http_mta_sts",
                                            source=policy_url[:250],
                                            observed_value=body_text.strip()[:500],
                                            raw_payload=policy,
                                        )
                                    ],
                                )
                            )

                    # Validate that discovered MX records match MTA-STS mx: entries
                    unmatched_mx = [m for m in mx_hosts if not _mx_matches_pattern(m, policy.get("mx", []))]
                    if mx_hosts and policy.get("mx") and unmatched_mx:
                        deduction += 10.0
                        findings.append(
                            FindingDraft(
                                module_name=ModuleName.TLS.value,
                                rule_id="MTA_STS_MX_MISMATCH",
                                title="Published MX Hosts Do Not Match MTA-STS Policy",
                                severity=Severity.HIGH,
                                status=CheckStatus.FAIL,
                                expected_config="Every MX hostname covered by 'mx:' lines in mta-sts.txt.",
                                technical_explanation=f"MX host(s) {unmatched_mx} fail to match MTA-STS policy patterns {policy.get('mx')}.",
                                recommended_remediation="Update mta-sts.txt 'mx:' entries and increment the TXT record 'id=' tag.",
                                deduction=10.0,
                                evidences=[
                                    EvidenceDraft(
                                        evidence_type="http_mta_sts",
                                        source=policy_url[:250],
                                        observed_value=f"Unmatched MX: {unmatched_mx}",
                                        raw_payload={"mx_hosts": mx_hosts, "policy_mx": policy.get("mx")},
                                    )
                                ],
                            )
                        )

            except SSRFBlockedError as exc:
                deduction += 10.0
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="MTA_STS_SSRF_BLOCKED",
                        title="MTA-STS Host Resolved to Disallowed Internal Address",
                        severity=Severity.HIGH,
                        status=CheckStatus.FAIL,
                        expected_config="mta-sts.<domain> resolving to public HTTPS endpoint.",
                        technical_explanation=str(exc),
                        recommended_remediation="Verify public DNS A/AAAA records for mta-sts.<domain>.",
                        deduction=10.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="ssrf_guard",
                                source=policy_url,
                                observed_value=str(exc),
                            )
                        ],
                    )
                )
            except Exception as exc:
                deduction += 8.0
                findings.append(
                    FindingDraft(
                        module_name=ModuleName.TLS.value,
                        rule_id="MTA_STS_FETCH_ERROR",
                        title="Unable to Retrieve MTA-STS HTTPS Policy File",
                        severity=Severity.MEDIUM,
                        status=CheckStatus.WARNING,
                        expected_config=f"Valid TLS-protected HTTPS endpoint at {policy_url}.",
                        technical_explanation=f"Error fetching {policy_url}: {exc}",
                        recommended_remediation="Verify DNS, TLS certificate, and HTTPS listener on mta-sts subdomain.",
                        deduction=8.0,
                        evidences=[
                            EvidenceDraft(
                                evidence_type="http_mta_sts_error",
                                source=policy_url,
                                observed_value=str(exc),
                            )
                        ],
                    )
                )

        # 2. TLS-RPT record (_smtp._tls.<domain>)
        rpt_qname = f"_smtp._tls.{domain}"
        rpt_dns = self.dns.query_txt(rpt_qname)
        rpt_records = [r for r in rpt_dns.records if "v=tlsrptv1" in r.lower()]
        if not rpt_records:
            deduction += 5.0
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="TLS_RPT_MISSING",
                    title="TLS-RPT Reporting Record Not Configured",
                    severity=Severity.LOW,
                    status=CheckStatus.WARNING,
                    expected_config=f'TXT at {rpt_qname}: "v=TLSRPTv1; rua=mailto:tlsrpt@{domain}"',
                    technical_explanation="Without RFC 8460 TLS-RPT, mail operators lack visibility into TLS negotiation failures.",
                    recommended_remediation=f"Publish a TLS-RPT TXT record at {rpt_qname}.",
                    deduction=5.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_tls_rpt",
                            source=rpt_qname,
                            observed_value=rpt_dns.error or "No v=TLSRPTv1 record found",
                            raw_payload={"status": rpt_dns.status},
                        )
                    ],
                )
            )
        else:
            metadata["tls_rpt_dns"] = rpt_records[0]
            findings.append(
                FindingDraft(
                    module_name=ModuleName.TLS.value,
                    rule_id="TLS_RPT_CONFIGURED",
                    title="TLS-RPT Reporting Configured",
                    severity=Severity.INFORMATIONAL,
                    status=CheckStatus.PASS,
                    expected_config="Valid v=TLSRPTv1 TXT record at _smtp._tls.<domain>.",
                    technical_explanation=f"Published TLS-RPT policy: {rpt_records[0]}",
                    recommended_remediation="Monitor incoming TLS-RPT JSON reports for MTA-STS or certificate errors.",
                    deduction=0.0,
                    evidences=[
                        EvidenceDraft(
                            evidence_type="dns_txt_tls_rpt",
                            source=rpt_qname,
                            observed_value=rpt_records[0],
                        )
                    ],
                )
            )

        return findings, metadata, deduction
