"""Input validation and sanitization helpers for domains, selectors, and uploads."""

import ipaddress
import re
from pathlib import Path
from typing import List

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SELECTOR_RE = re.compile(
    r"^[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?(?:\.[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?)*$"
)

RESERVED_DOMAINS = {
    "localhost",
    "localhost.localdomain",
    "localdomain",
    "local",
    "internal",
    "intranet",
    "lan",
    "home.arpa",
    "arpa",
    "corp",
    "invalid",
}

ALLOWED_UPLOAD_EXTENSIONS = {
    ".pem",
    ".crt",
    ".cer",
    ".der",
    ".p7b",
    ".p7c",
    ".p7s",
    ".asc",
    ".gpg",
    ".pgp",
    ".pub",
    ".eml",
}

ALLOWED_PCAP_EXTENSIONS = {".pcap", ".pcapng", ".cap"}


class DomainValidationError(ValueError):
    """Raised when a domain input fails syntax or policy validation."""


def normalize_and_validate_domain(raw_domain: str) -> str:
    """Validate and normalize an email domain according to RFC 1035 / RFC 5891."""
    if not raw_domain or not isinstance(raw_domain, str):
        raise DomainValidationError("Domain input cannot be empty.")

    candidate = raw_domain.strip().lower().rstrip(".")
    if "://" in candidate or "/" in candidate or "@" in candidate or ":" in candidate or " " in candidate:
        raise DomainValidationError(
            "Enter a bare domain name (e.g., example.com) without URLs, ports, paths, or email addresses."
        )

    # Reject raw IP addresses directly
    try:
        ipaddress.ip_address(candidate)
        raise DomainValidationError("IP addresses are not valid email domains for posture assessment.")
    except ValueError:
        pass

    try:
        ascii_domain = candidate.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise DomainValidationError("Domain contains invalid internationalized characters.") from exc

    if len(ascii_domain) < 3 or len(ascii_domain) > 253:
        raise DomainValidationError("Domain length must be between 3 and 253 characters.")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise DomainValidationError("Domain must contain a valid top-level domain (e.g., example.com).")

    if ascii_domain in RESERVED_DOMAINS or labels[-1] in RESERVED_DOMAINS:
        raise DomainValidationError(f"Scanning reserved or internal domain '{ascii_domain}' is not permitted.")

    for label in labels:
        if not _LABEL_RE.match(label):
            raise DomainValidationError(f"Invalid DNS label '{label}' in domain '{ascii_domain}'.")

    if labels[-1].isdigit():
        raise DomainValidationError("Top-level domain cannot be purely numeric.")

    return ascii_domain


def validate_dkim_selectors(selectors: List[str]) -> List[str]:
    """Sanitize and deduplicate custom DKIM selector inputs."""
    cleaned: List[str] = []
    seen = set()
    for sel in selectors:
        s = sel.strip().rstrip(".")
        if not s:
            continue
        if not _SELECTOR_RE.match(s):
            raise DomainValidationError(f"Invalid DKIM selector format: '{sel}'.")
        lower = s.lower()
        if lower not in seen:
            seen.add(lower)
            cleaned.append(s)
    return cleaned


def sanitize_upload_filename(filename: str, allowed_extensions: set[str] | None = None) -> str:
    """Return a safe basename and enforce a strict extension allowlist."""
    allowed = allowed_extensions or ALLOWED_UPLOAD_EXTENSIONS
    base = Path(filename or "").name.strip()
    safe = re.sub(r"[^a-zA-Z0-9._-]", "_", base)
    if not safe or safe in (".", ".."):
        raise ValueError(
            f"Unsupported or missing upload filename. Supported types: {', '.join(sorted(allowed))}"
        )
    ext = Path(safe).suffix.lower()
    if not ext or ext not in allowed:
        raise ValueError(
            f"Unsupported or missing file extension '{ext or '(none)'}'. Supported types: {', '.join(sorted(allowed))}"
        )
    return safe
