"""Pytest fixtures: isolated test DB, X.509 certificate factories, and fake DNS resolver."""

from datetime import datetime, timedelta, timezone
from typing import Dict, List, Tuple

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.analyzers.dns_analyzer import DNSQueryResult
from app.database.connection import Base, get_db
from app.main import app


class FakeDNSAnalyzer:
    """Controlled deterministic DNS fixture resolver for testing."""

    def __init__(
        self,
        txt_map: Dict[str, DNSQueryResult] | None = None,
        mx_map: Dict[str, DNSQueryResult] | None = None,
        tlsa_map: Dict[str, DNSQueryResult] | None = None,
        a_exists: Dict[str, bool] | None = None,
    ) -> None:
        self.txt_map = {k.lower(): v for k, v in (txt_map or {}).items()}
        self.mx_map = {k.lower(): v for k, v in (mx_map or {}).items()}
        self.tlsa_map = {k.lower(): v for k, v in (tlsa_map or {}).items()}
        self.a_exists = {k.lower(): v for k, v in (a_exists or {}).items()}

    def query_txt(self, qname: str) -> DNSQueryResult:
        return self.txt_map.get(
            qname.lower(),
            DNSQueryResult(qname=qname, rdtype="TXT", status="NXDOMAIN", error="NXDOMAIN"),
        )

    def query_mx(self, domain: str) -> DNSQueryResult:
        return self.mx_map.get(
            domain.lower(),
            DNSQueryResult(qname=domain, rdtype="MX", status="NOANSWER", error="No MX"),
        )

    def query_exists_a_or_aaaa(self, qname: str) -> Tuple[bool, bool]:
        return self.a_exists.get(qname.lower(), False), False

    def query_tlsa(self, mx_host: str, port: int = 25) -> DNSQueryResult:
        qname = f"_{port}._tcp.{mx_host}".lower()
        return self.tlsa_map.get(
            qname,
            DNSQueryResult(qname=qname, rdtype="TLSA", status="NXDOMAIN"),
        )


def generate_test_x509_cert(
    common_name: str = "mail.example.com",
    san_names: List[str] | None = None,
    key_size: int = 2048,
    days_valid_offset: Tuple[int, int] = (-10, 365),
    hash_algo: hashes.HashAlgorithm = hashes.SHA256(),
    self_signed: bool = True,
) -> bytes:
    """Generate a synthetic X.509 PEM certificate for unit tests."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = (
        subject
        if self_signed
        else x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Trusted Test Intermediate CA")])
    )
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=days_valid_offset[0]))
        .not_valid_after(now + timedelta(days=days_valid_offset[1]))
    )
    sans = [x509.DNSName(n) for n in (san_names or [common_name])]
    builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    cert = builder.sign(private_key=private_key, algorithm=hash_algo)
    return cert.public_bytes(serialization.Encoding.PEM)


def generate_dkim_rsa_b64(key_size: int = 2048) -> str:
    import base64

    priv = rsa.generate_private_key(public_exponent=65537, key_size=key_size)
    der = priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return base64.b64encode(der).decode("ascii")


@pytest.fixture()
def db_session():
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    session = TestingSession()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(db_session):
    def _override_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_db
    with TestClient(app) as tc:
        yield tc
    app.dependency_overrides.clear()
