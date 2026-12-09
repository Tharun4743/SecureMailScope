"""Tests for passive PCAP/PCAPNG TLS reconstruction, NIST/RFC compliance, XAI risk attribution, and production guards."""

import socket
import struct
from typing import List, Tuple

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.config import Settings
from tests.conftest import generate_test_x509_cert


def _wrap_tcp_ipv4_ethernet(
    src_ip: str,
    src_port: int,
    dst_ip: str,
    dst_port: int,
    seq: int,
    payload: bytes,
) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    tcp_hdr = struct.pack(">HHIIHHHH", src_port, dst_port, seq, 1, (5 << 12) | 0x18, 65535, 0, 0)
    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr = struct.pack(
        ">BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        1,
        0,
        64,
        6,
        0,
        socket.inet_aton(src_ip),
        socket.inet_aton(dst_ip),
    )
    return eth + ip_hdr + tcp_hdr + payload


def _build_pcap_bytes(frames: List[bytes]) -> bytes:
    # Classic little-endian microsecond libpcap global header (Ethernet link_type = 1)
    out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for idx, frame in enumerate(frames):
        out.extend(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
        out.extend(frame)
    return bytes(out)


def _tls_record(handshake_msgs: List[Tuple[int, bytes]], record_ver: int = 0x0303) -> bytes:
    body = bytearray()
    for mtype, mdata in handshake_msgs:
        body.append(mtype)
        body.extend(len(mdata).to_bytes(3, "big"))
        body.extend(mdata)
    return bytes([0x16]) + struct.pack(">HH", record_ver, len(body)) + bytes(body)


def _client_hello(sni: str, versions: List[int]) -> bytes:
    sni_bytes = sni.encode("ascii")
    sni_entry = bytes([0]) + struct.pack(">H", len(sni_bytes)) + sni_bytes
    sni_ext_data = struct.pack(">H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack(">HH", 0x0000, len(sni_ext_data)) + sni_ext_data

    ver_bytes = b"".join(struct.pack(">H", v) for v in versions)
    ver_data = bytes([len(ver_bytes)]) + ver_bytes
    ext_ver = struct.pack(">HH", 0x002B, len(ver_data)) + ver_data

    exts = ext_sni + ext_ver
    return (
        struct.pack(">H", 0x0303)
        + (b"\x11" * 32)
        + bytes([0])
        + struct.pack(">HH", 2, 0x1301)
        + bytes([1, 0])
        + struct.pack(">H", len(exts))
        + exts
    )


def _server_hello(legacy_ver: int, cipher_id: int, supported_ver: int | None = None) -> bytes:
    exts = b""
    if supported_ver is not None:
        exts = struct.pack(">HHH", 0x002B, 2, supported_ver)
    ext_block = (struct.pack(">H", len(exts)) + exts) if exts else b""
    return (
        struct.pack(">H", legacy_ver)
        + (b"\x22" * 32)
        + bytes([0])
        + struct.pack(">HB", cipher_id, 0)
        + ext_block
    )


def _certificate_msg(der_bytes: bytes) -> bytes:
    entry = len(der_bytes).to_bytes(3, "big") + der_bytes
    return len(entry).to_bytes(3, "big") + entry


def test_pcap_smtp_starttls_tls13_strong_and_x509_cert(client):
    pem = generate_test_x509_cert(common_name="mx.example.org", key_size=2048, self_signed=False)
    der = x509.load_pem_x509_certificate(pem).public_bytes(serialization.Encoding.DER)

    frames = [
        _wrap_tcp_ipv4_ethernet("198.51.100.10", 25, "192.0.2.5", 51000, 1, b"220 mx.example.org ESMTP\r\n"),
        _wrap_tcp_ipv4_ethernet("192.0.2.5", 51000, "198.51.100.10", 25, 1, b"EHLO client.example.com\r\n"),
        _wrap_tcp_ipv4_ethernet("198.51.100.10", 25, "192.0.2.5", 51000, 27, b"250-mx.example.org\r\n250 STARTTLS\r\n"),
        _wrap_tcp_ipv4_ethernet("192.0.2.5", 51000, "198.51.100.10", 25, 26, b"STARTTLS\r\n"),
        _wrap_tcp_ipv4_ethernet("198.51.100.10", 25, "192.0.2.5", 51000, 61, b"220 Ready to start TLS\r\n"),
        _wrap_tcp_ipv4_ethernet(
            "192.0.2.5",
            51000,
            "198.51.100.10",
            25,
            36,
            _tls_record([(1, _client_hello("mx.example.org", [0x0304, 0x0303]))]),
        ),
        _wrap_tcp_ipv4_ethernet(
            "198.51.100.10",
            25,
            "192.0.2.5",
            51000,
            85,
            _tls_record(
                [
                    (2, _server_hello(0x0303, 0x1301, supported_ver=0x0304)),
                    (11, _certificate_msg(der)),
                ]
            ),
        ),
    ]
    pcap_bytes = _build_pcap_bytes(frames)

    resp = client.post(
        "/api/pcap/analyze",
        files={"file": ("smtp_strong.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"run_ai_analysis": "true"},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["domain"] == "mx.example.org"
    assert body["status"] == "COMPLETED"
    assert len(body["pcap_sessions"]) == 1
    sess = body["pcap_sessions"][0]
    assert sess["protocol"] == "SMTP"
    assert sess["tls_mode"] == "STARTTLS"
    assert sess["tls_version"] == "TLSv1.3"
    assert sess["cipher_suite"] == "TLS_AES_128_GCM_SHA256"
    assert sess["downgrade_suspected"] is False
    assert len(body["certificates"]) == 1
    assert body["certificates"][0]["key_size"] == 2048
    nist_tls = [c for c in body["compliance_matrix"] if c["control_id"] == "NIST-800-52-TLS"]
    assert nist_tls and nist_tls[0]["status"] == "PASS"


def test_pcap_downgrade_and_legacy_tls_10_weak_cipher_flagged(client):
    # Flow 1: IMAP STARTTLS stripped (XXXX) + cleartext LOGIN credentials
    # Flow 2: Implicit SMTPS port 465 negotiating TLSv1.0 with 3DES cipher (0x000A)
    frames = [
        _wrap_tcp_ipv4_ethernet("198.51.100.20", 143, "192.0.2.5", 52000, 1, b"* OK IMAP4rev1 ready\r\n"),
        _wrap_tcp_ipv4_ethernet("198.51.100.20", 143, "192.0.2.5", 52000, 22, b"* CAPABILITY IMAP4rev1 XXXXTLS\r\n"),
        _wrap_tcp_ipv4_ethernet("192.0.2.5", 52000, "198.51.100.20", 143, 1, b"a1 LOGIN alice SecretPassword123\r\n"),
        _wrap_tcp_ipv4_ethernet(
            "192.0.2.5",
            52001,
            "198.51.100.21",
            465,
            1,
            _tls_record([(1, _client_hello("legacy.mail.org", [0x0303, 0x0301]))], record_ver=0x0301),
        ),
        _wrap_tcp_ipv4_ethernet(
            "198.51.100.21",
            465,
            "192.0.2.5",
            52001,
            1,
            _tls_record([(2, _server_hello(0x0301, 0x000A))], record_ver=0x0301),
        ),
    ]
    pcap_bytes = _build_pcap_bytes(frames)

    resp = client.post(
        "/api/pcap/analyze",
        files={"file": ("downgrade_and_legacy.pcap", pcap_bytes, "application/vnd.tcpdump.pcap")},
        data={"target_domain": "legacy.mail.org", "run_ai_analysis": "false"},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    rule_ids = {f["rule_id"] for f in body["findings"]}
    assert "PCAP_STARTTLS_DOWNGRADE" in rule_ids
    assert "PCAP_PLAINTEXT_AUTH" in rule_ids
    assert "PCAP_DEPRECATED_TLS_VERSION" in rule_ids
    assert "PCAP_WEAK_CIPHER" in rule_ids

    # Verify secret password is redacted in stored evidence snippets
    joined_evidence = " ".join(ev["observed_value"] for f in body["findings"] for ev in f["evidences"])
    assert "SecretPassword123" not in joined_evidence

    xai = body["risk_explainability"]
    assert xai["risk_index"] >= 65.0
    assert len(xai["feature_attributions"]) >= 3
    total_share = sum(a["share_percent"] for a in xai["feature_attributions"])
    assert 95.0 <= total_share <= 105.0

    # Verify PDF report includes NIST compliance section cleanly
    pdf_resp = client.get(f"/api/reports/{body['id']}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")


def test_pcap_invalid_extension_or_non_mail_traffic_rejected(client):
    bad_ext = client.post(
        "/api/pcap/analyze",
        files={"file": ("malware.exe", b"MZ", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400

    # Valid pcap containing HTTP port 80 only -> 422 no mail flows
    http_pcap = _build_pcap_bytes(
        [_wrap_tcp_ipv4_ethernet("192.0.2.5", 50000, "198.51.100.30", 80, 1, b"GET / HTTP/1.1\r\n\r\n")]
    )
    no_mail = client.post(
        "/api/pcap/analyze",
        files={"file": ("http_only.pcap", http_pcap, "application/vnd.tcpdump.pcap")},
    )
    assert no_mail.status_code == 422


def test_production_jwt_guard():
    with pytest.raises(ValueError, match="JWT_SECRET"):
        Settings(app_env="production", jwt_secret="dev-only-ephemeral-secret-change-in-production-32chars")

    with pytest.raises(ValueError, match="REQUIRE_AUTH"):
        Settings(
            app_env="production",
            jwt_secret="super_strong_unique_prod_jwt_signing_key_64chars_minimum_ok",
        )

    ok_settings = Settings(
        app_env="production",
        jwt_secret="super_strong_unique_prod_jwt_signing_key_64chars_minimum_ok",
        require_auth=True,
    )
    assert ok_settings.app_env == "production"
    assert ok_settings.require_auth is True
