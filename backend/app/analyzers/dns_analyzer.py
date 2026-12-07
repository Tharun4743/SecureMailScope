"""Real DNS resolver wrapper using dnspython with timeout and error classification."""

from dataclasses import dataclass, field
from typing import List, Optional, Tuple

import dns.exception
import dns.flags
import dns.rdatatype
import dns.resolver

from app.config import get_settings


@dataclass
class DNSQueryResult:
    qname: str
    rdtype: str
    records: List[str] = field(default_factory=list)
    mx_records: List[Tuple[int, str]] = field(default_factory=list)
    dnssec_ad: bool = False
    status: str = "OK"  # OK | NXDOMAIN | NOANSWER | TIMEOUT | ERROR
    error: Optional[str] = None


class DNSAnalyzer:
    """Deterministic DNS lookup engine with configurable timeouts."""

    def __init__(self, timeout: Optional[float] = None, nameservers: Optional[List[str]] = None) -> None:
        settings = get_settings()
        self.timeout = timeout or settings.dns_timeout_seconds
        self.resolver = dns.resolver.Resolver(configure=True)
        self.resolver.timeout = self.timeout
        self.resolver.lifetime = self.timeout
        self.resolver.use_edns(edns=0, ednsflags=dns.flags.DO, payload=4096)
        if nameservers:
            self.resolver.nameservers = nameservers

    def query_txt(self, qname: str) -> DNSQueryResult:
        """Query TXT records and join multi-chunk strings per RFC 7208."""
        result = DNSQueryResult(qname=qname, rdtype="TXT")
        try:
            answer = self.resolver.resolve(qname, "TXT")
            result.dnssec_ad = bool(answer.response.flags & dns.flags.AD)
            for rdata in answer:
                # Join quoted segments inside a single TXT RR
                joined = "".join(
                    part.decode("utf-8", errors="replace") if isinstance(part, bytes) else str(part)
                    for part in rdata.strings
                )
                result.records.append(joined)
        except dns.resolver.NXDOMAIN:
            result.status = "NXDOMAIN"
            result.error = f"DNS domain '{qname}' does not exist (NXDOMAIN)."
        except dns.resolver.NoAnswer:
            result.status = "NOANSWER"
            result.error = f"No TXT records published for '{qname}'."
        except dns.resolver.NoNameservers as exc:
            result.status = "ERROR"
            result.error = f"No reachable nameservers for '{qname}': {exc}"
        except dns.exception.Timeout:
            result.status = "TIMEOUT"
            result.error = f"DNS TXT query timed out after {self.timeout}s for '{qname}'."
        except dns.exception.DNSException as exc:
            result.status = "ERROR"
            result.error = f"DNS error querying TXT for '{qname}': {exc}"
        return result

    def query_mx(self, domain: str) -> DNSQueryResult:
        """Query MX records sorted ascending by preference."""
        result = DNSQueryResult(qname=domain, rdtype="MX")
        try:
            answer = self.resolver.resolve(domain, "MX")
            result.dnssec_ad = bool(answer.response.flags & dns.flags.AD)
            mx_list: List[Tuple[int, str]] = []
            for rdata in answer:
                host = str(rdata.exchange).rstrip(".").lower()
                mx_list.append((int(rdata.preference), host))
            mx_list.sort(key=lambda item: (item[0], item[1]))
            result.mx_records = mx_list
            result.records = [f"{pref} {host}" for pref, host in mx_list]
        except dns.resolver.NXDOMAIN:
            result.status = "NXDOMAIN"
            result.error = f"Domain '{domain}' does not exist (NXDOMAIN)."
        except dns.resolver.NoAnswer:
            result.status = "NOANSWER"
            result.error = f"No MX records found for '{domain}'."
        except dns.exception.Timeout:
            result.status = "TIMEOUT"
            result.error = f"MX lookup timed out for '{domain}'."
        except dns.exception.DNSException as exc:
            result.status = "ERROR"
            result.error = f"MX lookup error for '{domain}': {exc}"
        return result

    def query_exists_a_or_aaaa(self, qname: str) -> Tuple[bool, bool]:
        """Return (exists, timed_out_or_error) for A/AAAA existence checks."""
        had_error = False
        for rtype in ("A", "AAAA"):
            try:
                ans = self.resolver.resolve(qname, rtype)
                if len(ans) > 0:
                    return True, False
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                continue
            except dns.exception.DNSException:
                had_error = True
        return False, had_error

    def query_tlsa(self, mx_host: str, port: int = 25) -> DNSQueryResult:
        """Query DANE TLSA records at _<port>._tcp.<mx_host>."""
        qname = f"_{port}._tcp.{mx_host.rstrip('.')}"
        result = DNSQueryResult(qname=qname, rdtype="TLSA")
        try:
            answer = self.resolver.resolve(qname, "TLSA")
            result.dnssec_ad = bool(answer.response.flags & dns.flags.AD)
            for rdata in answer:
                result.records.append(str(rdata))
        except dns.resolver.NXDOMAIN:
            result.status = "NXDOMAIN"
        except dns.resolver.NoAnswer:
            result.status = "NOANSWER"
        except dns.exception.Timeout:
            result.status = "TIMEOUT"
            result.error = f"TLSA query timed out after {self.timeout}s for '{qname}'."
        except dns.exception.DNSException as exc:
            result.status = "ERROR"
            result.error = str(exc)
        return result
