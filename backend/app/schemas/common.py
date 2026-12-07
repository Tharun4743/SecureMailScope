"""Shared enums and base types across SecureMailScope schemas."""

from enum import Enum


class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class CheckStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    UNKNOWN = "UNKNOWN"
    NOT_TESTED = "NOT TESTED"


class ModuleName(str, Enum):
    SPF = "SPF"
    DKIM = "DKIM"
    DMARC = "DMARC"
    TLS = "TLS"
    CERTIFICATES = "Certificates"
    CRYPTO = "Cryptographic"


class ScanStatus(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class UserRole(str, Enum):
    ADMIN = "Admin"
    ANALYST = "Analyst"
    VIEWER = "Viewer"


class CertificateSourceType(str, Enum):
    SMTP_TLS = "smtp_tls"
    UPLOADED_X509 = "uploaded_x509"
    SMIME = "smime"
    OPENPGP = "openpgp"
    EML_HEADER = "eml_header"
