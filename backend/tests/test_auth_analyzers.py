"""Tests for Module A: SPF, DKIM, and DMARC analyzers."""

import base64

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from app.analyzers.dkim_analyzer import DKIMAnalyzer
from app.analyzers.dmarc_analyzer import DMARCAnalyzer
from app.analyzers.dns_analyzer import DNSQueryResult
from app.analyzers.spf_analyzer import SPFAnalyzer
from app.schemas.common import CheckStatus, Severity
from tests.conftest import FakeDNSAnalyzer, generate_dkim_rsa_b64


def test_valid_strict_spf():
    dns = FakeDNSAnalyzer(
        txt_map={
            "example.com": DNSQueryResult(
                qname="example.com",
                rdtype="TXT",
                records=["v=spf1 ip4:203.0.113.0/24 -all"],
            )
        }
    )
    res = SPFAnalyzer(dns).analyze("example.com")
    assert res.check_status == CheckStatus.PASS
    assert res.raw_score == 100.0


def test_missing_spf():
    dns = FakeDNSAnalyzer(txt_map={})
    res = SPFAnalyzer(dns).analyze("example.com")
    assert res.check_status == CheckStatus.FAIL
    assert any(f.rule_id == "SPF_MISSING" for f in res.findings)


def test_multiple_spf_records():
    dns = FakeDNSAnalyzer(
        txt_map={
            "example.com": DNSQueryResult(
                qname="example.com",
                rdtype="TXT",
                records=[
                    "v=spf1 include:_spf.a.com -all",
                    "v=spf1 include:_spf.b.com -all",
                ],
            )
        }
    )
    res = SPFAnalyzer(dns).analyze("example.com")
    assert res.check_status == CheckStatus.FAIL
    assert any(f.rule_id == "SPF_MULTIPLE_RECORDS" for f in res.findings)


def test_permissive_plus_all_and_lookup_limit():
    includes = " ".join(f"include:inc{i}.example.com" for i in range(12))
    txt_map = {
        "example.com": DNSQueryResult(
            qname="example.com",
            rdtype="TXT",
            records=[f"v=spf1 {includes} +all"],
        )
    }
    res = SPFAnalyzer(FakeDNSAnalyzer(txt_map=txt_map)).analyze("example.com")
    rule_ids = {f.rule_id for f in res.findings}
    assert "SPF_PERMISSIVE_PLUS_ALL" in rule_ids
    assert "SPF_LOOKUP_LIMIT_EXCEEDED" in rule_ids
    assert res.raw_score == 0.0


def test_dkim_valid_rsa_2048_and_ed25519():
    rsa_b64 = generate_dkim_rsa_b64(2048)
    ed_pub = ed25519.Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    ed_b64 = base64.b64encode(ed_pub).decode("ascii")

    dns = FakeDNSAnalyzer(
        txt_map={
            "s1._domainkey.example.com": DNSQueryResult(
                qname="s1._domainkey.example.com",
                rdtype="TXT",
                records=[f"v=DKIM1; k=rsa; h=sha256; p={rsa_b64}"],
            ),
            "ed._domainkey.example.com": DNSQueryResult(
                qname="ed._domainkey.example.com",
                rdtype="TXT",
                records=[f"v=DKIM1; k=ed25519; p={ed_b64}"],
            ),
        }
    )
    res = DKIMAnalyzer(dns).analyze("example.com", user_selectors=["ed"])
    assert res.check_status == CheckStatus.PASS
    assert res.raw_score == 100.0
    assert len(res.metadata["discovered_keys"]) == 2


def test_dkim_weak_1024_and_sha1():
    weak_b64 = generate_dkim_rsa_b64(1024)
    dns = FakeDNSAnalyzer(
        txt_map={
            "selector1._domainkey.example.com": DNSQueryResult(
                qname="selector1._domainkey.example.com",
                rdtype="TXT",
                records=[f"v=DKIM1; k=rsa; h=sha1; p={weak_b64}"],
            )
        }
    )
    res = DKIMAnalyzer(dns).analyze("example.com")
    rule_ids = {f.rule_id for f in res.findings}
    assert "DKIM_WEAK_RSA_1024" in rule_ids
    assert "DKIM_DEPRECATED_SHA1_RESTRICTION" in rule_ids
    assert res.check_status == CheckStatus.FAIL


def test_dkim_missing_selectors():
    dns = FakeDNSAnalyzer(txt_map={})
    # Missing common selectors -> NOT TESTED (never PASS)
    res_auto = DKIMAnalyzer(dns).analyze("example.com")
    assert res_auto.check_status == CheckStatus.NOT_TESTED
    assert res_auto.raw_score is None

    # Explicit user selector missing -> FAIL
    res_user = DKIMAnalyzer(dns).analyze("example.com", user_selectors=["custom2026"])
    assert res_user.check_status == CheckStatus.FAIL
    assert any(f.rule_id == "DKIM_USER_SELECTOR_NOT_FOUND" for f in res_user.findings)


def test_dmarc_policies_and_invalid_syntax():
    # Missing DMARC
    res_missing = DMARCAnalyzer(FakeDNSAnalyzer()).analyze("example.com")
    assert res_missing.check_status == CheckStatus.FAIL
    assert any(f.rule_id == "DMARC_MISSING" and f.severity == Severity.CRITICAL for f in res_missing.findings)

    # Monitoring only (p=none)
    res_none = DMARCAnalyzer(
        FakeDNSAnalyzer(
            txt_map={
                "_dmarc.example.com": DNSQueryResult(
                    qname="_dmarc.example.com",
                    rdtype="TXT",
                    records=["v=DMARC1; p=none; rua=mailto:dmarc@example.com"],
                )
            }
        )
    ).analyze("example.com")
    assert any(f.rule_id == "DMARC_MONITORING_ONLY" for f in res_none.findings)

    # Invalid syntax
    res_bad = DMARCAnalyzer(
        FakeDNSAnalyzer(
            txt_map={
                "_dmarc.example.com": DNSQueryResult(
                    qname="_dmarc.example.com",
                    rdtype="TXT",
                    records=["v=DMARC1; p=invalidmode; pct=999"],
                )
            }
        )
    ).analyze("example.com")
    assert res_bad.check_status == CheckStatus.FAIL
    assert any(f.rule_id == "DMARC_SYNTAX_ERROR" for f in res_bad.findings)

    # Strict reject
    res_strict = DMARCAnalyzer(
        FakeDNSAnalyzer(
            txt_map={
                "_dmarc.example.com": DNSQueryResult(
                    qname="_dmarc.example.com",
                    rdtype="TXT",
                    records=["v=DMARC1; p=reject; adkim=s; aspf=s; pct=100; rua=mailto:sec@example.com"],
                )
            }
        )
    ).analyze("example.com")
    assert res_strict.check_status == CheckStatus.PASS
    assert res_strict.raw_score == 100.0


def test_spf_shared_dag_not_flagged_as_cycle_and_true_cycle_detected():
    # Two vendors both include shared.provider.com -> valid DAG, NOT a cycle
    dag_dns = FakeDNSAnalyzer(
        txt_map={
            "example.com": DNSQueryResult("example.com", "TXT", records=["v=spf1 include:v1.com include:v2.com -all"]),
            "v1.com": DNSQueryResult("v1.com", "TXT", records=["v=spf1 include:shared.com -all"]),
            "v2.com": DNSQueryResult("v2.com", "TXT", records=["v=spf1 include:shared.com -all"]),
            "shared.com": DNSQueryResult("shared.com", "TXT", records=["v=spf1 ip4:203.0.113.1/32 -all"]),
        }
    )
    res_dag = SPFAnalyzer(dag_dns).analyze("example.com")
    assert not any(f.rule_id == "SPF_INCLUDE_CYCLE" for f in res_dag.findings)
    assert res_dag.check_status == CheckStatus.PASS

    # Genuine cycle: a.com -> b.com -> a.com
    cycle_dns = FakeDNSAnalyzer(
        txt_map={
            "a.com": DNSQueryResult("a.com", "TXT", records=["v=spf1 include:b.com -all"]),
            "b.com": DNSQueryResult("b.com", "TXT", records=["v=spf1 include:a.com -all"]),
        }
    )
    res_cycle = SPFAnalyzer(cycle_dns).analyze("a.com")
    assert any(f.rule_id == "SPF_INCLUDE_CYCLE" for f in res_cycle.findings)
