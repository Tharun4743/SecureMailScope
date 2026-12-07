"""Tests for domain validation, SSRF guards, private key rejection, and .eml safety."""

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app.analyzers.certificate_analyzer import CertificateAnalyzer
from app.utils.eml_parser import inspect_eml_safely
from app.utils.network_guard import SSRFBlockedError, is_public_routable_ip, resolve_safe_ips
from app.utils.openpgp_parser import PrivateKeyRejectedError
from app.utils.validators import DomainValidationError, normalize_and_validate_domain


def test_valid_domain_normalization():
    assert normalize_and_validate_domain("  Example.COM. ") == "example.com"
    assert normalize_and_validate_domain("sub.mail-server.org") == "sub.mail-server.org"


@pytest.mark.parametrize(
    "bad_domain",
    [
        "",
        "localhost",
        "mail.internal",
        "127.0.0.1",
        "192.168.1.1",
        "https://example.com",
        "user@example.com",
        "example.com:25",
        "example.123",
        "singlelabel",
        "bad_label!.com",
    ],
)
def test_invalid_domains_rejected(bad_domain):
    with pytest.raises(DomainValidationError):
        normalize_and_validate_domain(bad_domain)


def test_ssrf_private_ip_blocking():
    assert is_public_routable_ip("8.8.8.8") is True
    assert is_public_routable_ip("127.0.0.1") is False
    assert is_public_routable_ip("10.0.0.5") is False
    assert is_public_routable_ip("172.16.10.1") is False
    assert is_public_routable_ip("192.168.1.10") is False
    assert is_public_routable_ip("169.254.169.254") is False
    assert is_public_routable_ip("::1") is False
    assert is_public_routable_ip("100.64.0.1") is False


def test_resolve_safe_ips_blocks_localhost(monkeypatch):
    monkeypatch.setattr(
        "socket.getaddrinfo",
        lambda host, port, type=None: [(2, 1, 6, "", ("127.0.0.1", port))],
    )
    with pytest.raises(SSRFBlockedError):
        resolve_safe_ips("evil-rebind.example.com", 25)


def test_private_key_upload_rejected():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_priv = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    analyzer = CertificateAnalyzer()
    with pytest.raises(PrivateKeyRejectedError):
        analyzer.analyze_uploaded_artifact(pem_priv, filename="secret.pem")


def test_eml_discards_body_and_inspects_headers():
    eml_bytes = (
        b"From: sender@example.com\r\n"
        b"To: victim@example.org\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Received: from mx.example.com (mx.example.com [93.184.216.34]) "
        b"using TLSv1.3 with cipher TLS_AES_256_GCM_SHA384\r\n"
        b"DKIM-Signature: v=1; a=rsa-sha256; d=example.com; s=s1; h=from:to; bh=abc; b=xyz\r\n"
        b"Content-Type: text/plain\r\n\r\n"
        b"TOP SECRET MESSAGE BODY SHOULD BE DISCARDED"
    )
    headers, blobs = inspect_eml_safely(eml_bytes)
    assert headers["body_discarded"] is True
    assert headers["from_domain"] == "example.com"
    assert len(headers["dkim_signatures"]) == 1
    assert headers["dkim_signatures"][0]["a"] == "rsa-sha256"
    assert headers["tls_hops"][0]["tls_version"] == "TLSv1.3"
    assert blobs == []
    assert "TOP SECRET MESSAGE BODY" not in str(headers)
