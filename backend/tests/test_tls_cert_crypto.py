"""Tests for Module B (TLS/MTA-STS), Module C (Certificates/OpenPGP), and Module D (Crypto)."""

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.analyzers.certificate_analyzer import CertificateAnalyzer, inspect_x509_certificate
from app.analyzers.crypto_analyzer import CryptoAssessmentEngine
from app.analyzers.dns_analyzer import DNSQueryResult
from app.analyzers.tls_analyzer import TLSAnalyzer, classify_cipher_suite
from app.schemas.common import CheckStatus
from tests.conftest import FakeDNSAnalyzer, generate_test_x509_cert


def test_valid_ca_signed_certificate():
    pem = generate_test_x509_cert(
        common_name="mx.example.com",
        san_names=["mx.example.com"],
        key_size=2048,
        days_valid_offset=(-5, 180),
        self_signed=False,
    )
    cert = x509.load_pem_x509_certificate(pem)
    draft, findings = inspect_x509_certificate(cert, target_hostname="mx.example.com", chain_valid=True)
    assert draft.is_expired is False
    assert draft.hostname_match is True
    assert draft.key_algorithm == "RSA"
    assert draft.key_size == 2048
    assert all(f.status == CheckStatus.PASS for f in findings)


def test_expired_weak_self_signed_mismatched_certificate():
    pem = generate_test_x509_cert(
        common_name="wrong.example.org",
        san_names=["wrong.example.org"],
        key_size=1024,
        days_valid_offset=(-90, -10),
        hash_algo=hashes.SHA256(),
        self_signed=True,
    )
    cert = x509.load_pem_x509_certificate(pem)
    draft, findings = inspect_x509_certificate(cert, target_hostname="mx.example.com", chain_valid=False)
    rules = {f.rule_id for f in findings}
    assert draft.is_expired is True
    assert draft.hostname_match is False
    assert "CERT_EXPIRED" in rules
    assert "CERT_SELF_SIGNED" in rules
    assert "CERT_HOSTNAME_MISMATCH" in rules
    assert "CERT_WEAK_RSA_KEY" in rules


def test_deprecated_sha1_certificate_signature_detected(monkeypatch):
    pem = generate_test_x509_cert(
        common_name="mx.example.com",
        san_names=["mx.example.com"],
        key_size=2048,
        self_signed=False,
    )
    real_cert = x509.load_pem_x509_certificate(pem)

    class Sha1CertProxy:
        def __getattr__(self, item):
            return getattr(real_cert, item)

        @property
        def signature_hash_algorithm(self):
            return hashes.SHA1()

    draft, findings = inspect_x509_certificate(Sha1CertProxy(), target_hostname="mx.example.com", chain_valid=True)
    assert any(f.rule_id == "CERT_DEPRECATED_SIGNATURE_HASH" for f in findings)
    assert any("SHA1" in flag for flag in draft.weak_crypto_flags)


def test_openpgp_weak_key_inspection():
    import base64
    import hashlib

    # Build minimal valid RFC 4880 v4 1024-bit RSA Public-Key Packet (Tag 6) + SHA-1 self-sig (Tag 2)
    modulus_bytes = (1 << 1023).to_bytes(128, "big")
    exp_bytes = (65537).to_bytes(3, "big")
    mpi_n = (1024).to_bytes(2, "big") + modulus_bytes
    mpi_e = (17).to_bytes(2, "big") + exp_bytes
    pk_body = bytes([4]) + (1700000000).to_bytes(4, "big") + bytes([1]) + mpi_n + mpi_e
    pk_pkt = bytes([0xC0 | 6, len(pk_body)]) + pk_body

    # Signature packet (Tag 2): version 4, sig_type=0x13, pub_algo=1 (RSA), hash_algo=2 (SHA-1), hashed_len=0
    sig_body = bytes([4, 0x13, 1, 2, 0, 0, 0, 0, 0, 0])
    sig_pkt = bytes([0xC0 | 2, len(sig_body)]) + sig_body

    uid_body = b"Legacy User <legacy@example.com>"
    uid_pkt = bytes([0xC0 | 13, len(uid_body)]) + uid_body

    blob = pk_pkt + uid_pkt + sig_pkt
    b64 = base64.b64encode(blob).decode("ascii")
    armored = f"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n{b64}\n=ABCD\n-----END PGP PUBLIC KEY BLOCK-----\n".encode("ascii")

    res = CertificateAnalyzer().analyze_uploaded_artifact(armored, filename="legacy.asc")
    assert res["artifact_type"] == "openpgp"
    assert res["status"] == CheckStatus.FAIL
    assert res["certificates"][0].key_algorithm == "RSA"
    assert res["certificates"][0].key_size == 1024
    assert any("SHA-1" in f or "1024-bit" in f for f in res["certificates"][0].weak_crypto_flags)
    assert hashlib.sha1(b"\x99" + len(pk_body).to_bytes(2, "big") + pk_body).hexdigest().upper() == res["certificates"][0].serial_number


def test_cipher_suite_classification():
    weak_rc4, reasons_rc4 = classify_cipher_suite("RC4-SHA", 128)
    assert weak_rc4 is True
    assert any("RC4" in r for r in reasons_rc4)

    weak_nopfs, reasons_nopfs = classify_cipher_suite("AES256-GCM-SHA384", 256)
    assert weak_nopfs is True
    assert any("Perfect Forward Secrecy" in r for r in reasons_nopfs)

    strong, _ = classify_cipher_suite("TLS_AES_256_GCM_SHA384", 256)
    assert strong is False


def test_tls_smtp_connection_failure_reports_not_tested():
    dns = FakeDNSAnalyzer(
        mx_map={
            "example.com": DNSQueryResult(
                qname="example.com",
                rdtype="MX",
                mx_records=[(10, "mx.example.com")],
                records=["10 mx.example.com"],
            )
        }
    )
    tls = TLSAnalyzer(dns)
    tls._probe_smtp_starttls = lambda _mx: (_ for _ in ()).throw(TimeoutError("port 25 timed out"))  # type: ignore[method-assign]
    mod, certs, _, unreach = tls.analyze("example.com")
    assert certs == []
    assert unreach is not None
    assert mod.raw_score is None
    assert any(f.rule_id == "SMTP_PORT25_UNREACHABLE" for f in mod.findings)


def test_tls_starttls_success_with_hop_by_hop_disclaimer(monkeypatch):
    pem = generate_test_x509_cert(
        common_name="mx.example.com",
        san_names=["mx.example.com"],
        key_size=2048,
        self_signed=False,
    )
    cert_der = x509.load_pem_x509_certificate(pem).public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization").hazmat.primitives.serialization.Encoding.DER
    )
    dns = FakeDNSAnalyzer(
        mx_map={
            "example.com": DNSQueryResult(
                qname="example.com",
                rdtype="MX",
                mx_records=[(10, "mx.example.com")],
                records=["10 mx.example.com"],
            )
        },
        txt_map={
            "_smtp._tls.example.com": DNSQueryResult(
                qname="_smtp._tls.example.com",
                rdtype="TXT",
                records=["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
            )
        },
    )
    tls = TLSAnalyzer(dns)
    tls._probe_smtp_starttls = lambda mx: {  # type: ignore[method-assign]
        "mx_host": mx,
        "resolved_ip": "93.184.216.34",
        "connected": True,
        "starttls_supported": True,
        "tls_version": "TLSv1.3",
        "cipher_name": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
        "legacy_tls_supported": [],
        "chain_valid": True,
        "chain_error": None,
        "cert_der": cert_der,
        "ehlo_lines": ["STARTTLS", "8BITMIME"],
        "error": None,
    }
    mod, certs, cert_findings, _ = tls.analyze("example.com")
    assert len(certs) == 1
    assert any("hop-by-hop" in lim.lower() for lim in mod.limitations)
    assert any(f.rule_id == "SMTP_STARTTLS_VERIFIED" for f in mod.findings)

    # Crypto engine check
    crypto_mod = CryptoAssessmentEngine().evaluate(
        domain="example.com",
        dkim_meta={"discovered_keys": []},
        tls_meta=mod.metadata,
        certificates=certs,
    )
    assert crypto_mod.check_status == CheckStatus.PASS
    assert crypto_mod.raw_score == 100.0


def test_certificate_upload_pem():
    pem = generate_test_x509_cert(common_name="mail.example.com", key_size=2048, self_signed=False)
    res = CertificateAnalyzer().analyze_uploaded_artifact(
        raw_bytes=pem,
        filename="mail.pem",
        target_hostname="mail.example.com",
    )
    assert res["status"] == CheckStatus.PASS
    assert len(res["certificates"]) == 1
