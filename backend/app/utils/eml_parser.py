"""Safe .eml security header & S/MIME signature extractor (discards message body)."""

import email
import re
from email import policy
from email.errors import MessageError
from email.utils import parseaddr
from typing import Any, Dict, List, Tuple

_RECEIVED_TLS_RE = re.compile(
    r"(?:version=((?:TLS|SSL)v[\d.]+)|cipher=([A-Za-z0-9_+-]+)|using\s+((?:TLS|SSL)v[\d.]+)\s+with\s+cipher\s+([A-Za-z0-9_+-]+))",
    re.IGNORECASE,
)


def _parse_dkim_signature_header(header_val: str) -> Dict[str, str]:
    fields: Dict[str, str] = {}
    for part in header_val.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            key = k.strip().lower()
            if key in {"v", "a", "d", "s", "c", "h"}:
                fields[key] = re.sub(r"\s+", "", v.strip())
    return fields


def inspect_eml_safely(raw_bytes: bytes) -> Tuple[Dict[str, Any], List[bytes]]:
    """
    Extract cryptographic headers and optional PKCS#7/S-MIME signature blocks from an .eml file.
    Message bodies, HTML payloads, and non-signature attachments are intentionally discarded.
    """
    try:
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
        auth_results = [str(v) for v in msg.get_all("Authentication-Results", [])]
        arc_results = [str(v) for v in msg.get_all("ARC-Authentication-Results", [])]
        dkim_headers = [_parse_dkim_signature_header(str(v)) for v in msg.get_all("DKIM-Signature", [])]
        received_spf = [str(v) for v in msg.get_all("Received-SPF", [])]

        tls_hops: List[Dict[str, str]] = []
        for rec in msg.get_all("Received", []):
            rec_str = str(rec)
            matches = _RECEIVED_TLS_RE.findall(rec_str)
            if matches:
                hop_info: Dict[str, str] = {"raw_snippet": rec_str[:220]}
                for m in matches:
                    if m[0]:
                        hop_info["tls_version"] = m[0]
                    if m[1]:
                        hop_info["cipher"] = m[1]
                    if m[2]:
                        hop_info["tls_version"] = m[2]
                    if m[3]:
                        hop_info["cipher"] = m[3]
                tls_hops.append(hop_info)

        # Extract only S/MIME signature containers if present; discard all body text
        smime_pkcs7_blobs: List[bytes] = []
        content_types_seen: List[str] = []
        for part in msg.walk():
            ctype = part.get_content_type().lower()
            content_types_seen.append(ctype)
            if ctype in ("application/pkcs7-signature", "application/x-pkcs7-signature", "application/pkcs7-mime"):
                payload = part.get_payload(decode=True)
                if payload:
                    smime_pkcs7_blobs.append(payload)

        from_domain = ""
        from_header = str(msg.get("From", ""))
        _, parsed_addr = parseaddr(from_header)
        if "@" in parsed_addr:
            from_domain = parsed_addr.rsplit("@", 1)[-1].strip().lower()
        elif "@" in from_header:
            candidate = from_header.split("@")[-1].strip()
            from_domain = re.split(r"[\s>\"'(,;]", candidate)[0].lower()
    except (MessageError, LookupError, UnicodeError, TypeError) as exc:
        raise ValueError(f"Malformed or unreadable .eml message headers: {exc}") from exc

    summary_headers: Dict[str, Any] = {
        "from_domain": from_domain or None,
        "authentication_results": auth_results,
        "arc_authentication_results": arc_results,
        "received_spf": received_spf,
        "dkim_signatures": dkim_headers,
        "tls_hops": tls_hops,
        "mime_types_inspected": list(dict.fromkeys(content_types_seen)),
        "smime_signature_parts_found": len(smime_pkcs7_blobs),
        "body_discarded": True,
    }
    return summary_headers, smime_pkcs7_blobs
