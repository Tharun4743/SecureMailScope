"""End-to-end API integration tests (Scan -> Dashboard -> History -> AI -> Certs -> PDF/JSON/CSV -> Auth)."""

from cryptography import x509

from app.analyzers.dns_analyzer import DNSQueryResult
from app.services.scan_service import ScanService
from tests.conftest import FakeDNSAnalyzer, generate_dkim_rsa_b64, generate_test_x509_cert


def test_full_scan_dashboard_history_ai_and_reports_circuit(client, monkeypatch):
    dkim_b64 = generate_dkim_rsa_b64(2048)
    pem = generate_test_x509_cert(common_name="mx.example.com", key_size=2048, self_signed=False)
    cert_der = x509.load_pem_x509_certificate(pem).public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization").hazmat.primitives.serialization.Encoding.DER
    )

    fake_dns = FakeDNSAnalyzer(
        txt_map={
            "example.com": DNSQueryResult("example.com", "TXT", records=["v=spf1 ip4:203.0.113.0/24 -all"]),
            "default._domainkey.example.com": DNSQueryResult(
                "default._domainkey.example.com",
                "TXT",
                records=[f"v=DKIM1; k=rsa; h=sha256; p={dkim_b64}"],
            ),
            "_dmarc.example.com": DNSQueryResult(
                "_dmarc.example.com",
                "TXT",
                records=["v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@example.com"],
            ),
            "_smtp._tls.example.com": DNSQueryResult(
                "_smtp._tls.example.com",
                "TXT",
                records=["v=TLSRPTv1; rua=mailto:tlsrpt@example.com"],
            ),
        },
        mx_map={
            "example.com": DNSQueryResult(
                "example.com",
                "MX",
                mx_records=[(10, "mx.example.com")],
                records=["10 mx.example.com"],
            )
        },
    )

    orig_init = ScanService.__init__

    def _patched_init(self, dns_analyzer=None):
        orig_init(self, dns_analyzer=fake_dns)
        self.tls._probe_smtp_starttls = lambda mx: {  # type: ignore[method-assign]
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
            "ehlo_lines": ["STARTTLS"],
            "error": None,
        }

    monkeypatch.setattr(ScanService, "__init__", _patched_init)

    # 1. Run real scan via POST /api/scans
    resp = client.post("/api/scans", json={"domain": "example.com", "dkim_selectors": ["default"]})
    assert resp.status_code == 201, resp.text
    scan_data = resp.json()
    scan_id = scan_data["id"]
    assert scan_data["domain"] == "example.com"
    assert scan_data["status"] == "COMPLETED"
    assert scan_data["overall_score"] > 80.0

    # 2. Fetch scan & findings
    assert client.get(f"/api/scans/{scan_id}").status_code == 200
    f_resp = client.get(f"/api/scans/{scan_id}/findings")
    assert f_resp.status_code == 200
    assert len(f_resp.json()) >= 5

    # 3. Domain results
    dom_resp = client.get("/api/domains/example.com/results")
    assert dom_resp.status_code == 200
    assert dom_resp.json()["total_scans"] == 1

    # 4. Dashboard reflects real DB scan
    dash = client.get("/api/dashboard").json()
    assert dash["total_domains_assessed"] == 1
    assert dash["total_scans_completed"] == 1
    assert dash["overall_posture_score"] == scan_data["overall_score"]

    # 5. History
    hist = client.get("/api/history?domain=example.com").json()
    assert hist["total"] == 1
    assert hist["items"][0]["scan_id"] == scan_id

    # 6. AI Advisor endpoint
    ai_resp = client.post("/api/ai/analyze", json={"scan_id": scan_id, "force_refresh": True})
    assert ai_resp.status_code == 200
    assert ai_resp.json()["scan_id"] == scan_id
    assert len(ai_resp.json()["recommendations"]) >= 1

    # 7. Certificate Upload endpoint
    upload_resp = client.post(
        "/api/certificates/analyze",
        files={"file": ("mx.pem", pem, "application/x-pem-file")},
        data={"target_hostname": "mx.example.com", "scan_id": scan_id},
    )
    assert upload_resp.status_code == 200
    assert upload_resp.json()["status"] == "PASS"

    # 8. Report Center PDF, JSON, CSV
    pdf_resp = client.get(f"/api/reports/{scan_id}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")

    json_resp = client.get(f"/api/reports/{scan_id}/json")
    assert json_resp.status_code == 200
    assert json_resp.json()["scan_id"] == scan_id

    csv_resp = client.get(f"/api/reports/{scan_id}/csv")
    assert csv_resp.status_code == 200
    assert "Domain,Scan ID,Module" in csv_resp.text


def test_invalid_domain_returns_422(client):
    resp = client.post("/api/scans", json={"domain": "http://localhost:8000"})
    assert resp.status_code == 422


def test_rbac_register_login_and_admin_guard(client):
    # First registered user becomes Admin
    reg1 = client.post(
        "/api/auth/register",
        json={
            "email": "lead.analyst@company.org",
            "full_name": "Lead Analyst",
            "password": "StrongPassword!2026",
        },
    )
    assert reg1.status_code == 201

    login1 = client.post(
        "/api/auth/login",
        json={"email": "lead.analyst@company.org", "password": "StrongPassword!2026"},
    )
    assert login1.status_code == 200
    admin_token = login1.json()["access_token"]
    assert login1.json()["user"]["role"] == "Admin"

    # Second registered user defaults to Analyst and cannot access /api/auth/users
    client.post(
        "/api/auth/register",
        json={
            "email": "junior@company.org",
            "full_name": "Junior Analyst",
            "password": "StrongPassword!2026",
        },
    )
    login2 = client.post(
        "/api/auth/login",
        json={"email": "junior@company.org", "password": "StrongPassword!2026"},
    )
    analyst_token = login2.json()["access_token"]
    assert login2.json()["user"]["role"] == "Analyst"

    forbidden = client.get("/api/auth/users", headers={"Authorization": f"Bearer {analyst_token}"})
    assert forbidden.status_code == 403

    allowed = client.get("/api/auth/users", headers={"Authorization": f"Bearer {admin_token}"})
    assert allowed.status_code == 200
    assert len(allowed.json()) == 2
