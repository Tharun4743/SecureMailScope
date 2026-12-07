"""RFC 4880 OpenPGP public-key packet inspector (strictly rejects private keys)."""

import base64
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

_PGP_ALGOS: Dict[int, str] = {
    1: "RSA",
    2: "RSA-Encrypt-Only",
    3: "RSA-Sign-Only",
    16: "ElGamal",
    17: "DSA",
    18: "ECDH",
    19: "ECDSA",
    22: "EdDSA",
}

_PGP_HASH_ALGOS: Dict[int, str] = {
    1: "MD5",
    2: "SHA-1",
    3: "RIPEMD-160",
    8: "SHA-256",
    9: "SHA-384",
    10: "SHA-512",
    11: "SHA-224",
}

_CURVE_OIDS: Dict[bytes, Tuple[str, int]] = {
    bytes.fromhex("2b06010401da470f01"): ("Ed25519", 256),
    bytes.fromhex("2b060104019755010501"): ("Curve25519", 256),
    bytes.fromhex("2a8648ce3d030107"): ("NIST P-256", 256),
    bytes.fromhex("2b81040022"): ("NIST P-384", 384),
    bytes.fromhex("2b81040023"): ("NIST P-521", 521),
    bytes.fromhex("2b2403030208010107"): ("brainpoolP256r1", 256),
}

_ARMOR_RE = re.compile(
    r"-----BEGIN PGP PUBLIC KEY BLOCK-----(.*?)-----END PGP PUBLIC KEY BLOCK-----",
    re.DOTALL,
)


class PrivateKeyRejectedError(ValueError):
    """Raised when private key material is submitted instead of public keys."""


@dataclass
class OpenPGPKeyInfo:
    user_ids: List[str] = field(default_factory=list)
    primary_algorithm: str = "Unknown"
    primary_key_size: Optional[int] = None
    ecc_curve: Optional[str] = None
    fingerprint: str = ""
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    is_expired: bool = False
    subkeys: List[Dict[str, object]] = field(default_factory=list)
    signature_hashes: List[str] = field(default_factory=list)
    weak_crypto_flags: List[str] = field(default_factory=list)


def _dearmor_pgp(raw_bytes: bytes) -> bytes:
    text = raw_bytes.decode("utf-8", errors="ignore")
    if "PGP PRIVATE KEY BLOCK" in text:
        raise PrivateKeyRejectedError(
            "OpenPGP private key block detected and rejected. Submit public keys only."
        )
    match = _ARMOR_RE.search(text)
    if not match:
        return raw_bytes

    body = match.group(1)
    # Strip armor header lines up to the first blank line
    parts = re.split(r"\r?\n\r?\n", body.lstrip("\r\n"), maxsplit=1)
    payload = parts[1] if len(parts) == 2 else parts[0]
    b64_lines = [
        line.strip()
        for line in payload.splitlines()
        if line.strip() and not line.strip().startswith("=")
    ]
    return base64.b64decode("".join(b64_lines))


def _read_mpi_bits(buf: bytes, offset: int) -> Tuple[int, int]:
    if offset + 2 > len(buf):
        raise ValueError("Truncated MPI header.")
    bit_len = int.from_bytes(buf[offset : offset + 2], "big")
    byte_len = (bit_len + 7) // 8
    end = offset + 2 + byte_len
    if end > len(buf):
        raise ValueError("Truncated MPI payload.")
    return bit_len, end


def _iter_packets(data: bytes) -> List[Tuple[int, bytes]]:
    packets: List[Tuple[int, bytes]] = []
    idx = 0
    while idx < len(data):
        ptag = data[idx]
        idx += 1
        if not (ptag & 0x80):
            raise ValueError("Invalid OpenPGP packet header.")

        if ptag & 0x40:
            # New packet format (RFC 4880 Section 4.2.2)
            tag = ptag & 0x3F
            if idx >= len(data):
                break
            first = data[idx]
            idx += 1
            if first < 192:
                length = first
            elif first < 224:
                if idx >= len(data):
                    break
                second = data[idx]
                idx += 1
                length = ((first - 192) << 8) + second + 192
            elif first == 255:
                if idx + 4 > len(data):
                    break
                length = int.from_bytes(data[idx : idx + 4], "big")
                idx += 4
            else:
                # Partial body length not expected in exported public keys
                break
        else:
            # Old packet format (RFC 4880 Section 4.2.1)
            tag = (ptag >> 2) & 0x0F
            ltype = ptag & 0x03
            if ltype == 0:
                if idx + 1 > len(data):
                    raise ValueError("Truncated OpenPGP packet length.")
                length = data[idx]
                idx += 1
            elif ltype == 1:
                if idx + 2 > len(data):
                    raise ValueError("Truncated OpenPGP packet length.")
                length = int.from_bytes(data[idx : idx + 2], "big")
                idx += 2
            elif ltype == 2:
                if idx + 4 > len(data):
                    raise ValueError("Truncated OpenPGP packet length.")
                length = int.from_bytes(data[idx : idx + 4], "big")
                idx += 4
            else:
                length = len(data) - idx

        if idx + length > len(data):
            raise ValueError("Truncated OpenPGP packet body.")
        body = data[idx : idx + length]
        idx += length
        packets.append((tag, body))
    return packets


def _parse_public_key_packet(body: bytes) -> Dict[str, object]:
    if len(body) < 6:
        raise ValueError("Public-key packet too short.")
    version = body[0]
    if version != 4:
        raise ValueError(f"Unsupported OpenPGP key version {version} (v4 required).")

    creation_ts = int.from_bytes(body[1:5], "big")
    algo_id = body[5]
    algo_name = _PGP_ALGOS.get(algo_id, f"Algorithm-{algo_id}")
    key_bits: Optional[int] = None
    curve_name: Optional[str] = None
    offset = 6

    if algo_id in (1, 2, 3, 16, 17):
        key_bits, _ = _read_mpi_bits(body, offset)
    elif algo_id in (18, 19, 22):
        if offset < len(body):
            oid_len = body[offset]
            if offset + 1 + oid_len > len(body):
                raise ValueError("Truncated OpenPGP EC curve OID.")
            oid = body[offset + 1 : offset + 1 + oid_len]
            curve_info = _CURVE_OIDS.get(oid)
            if curve_info:
                curve_name, key_bits = curve_info
            else:
                curve_name = f"Unknown-OID-{oid.hex()}"

    # RFC 4880 v4 fingerprint: SHA-1(0x99 || 2-byte len || packet body)
    fp_input = b"\x99" + len(body).to_bytes(2, "big") + body
    fingerprint = hashlib.sha1(fp_input).hexdigest().upper()

    return {
        "algorithm": algo_name,
        "key_size": key_bits,
        "ecc_curve": curve_name,
        "created_at": datetime.fromtimestamp(creation_ts, tz=timezone.utc),
        "fingerprint": fingerprint,
        "creation_ts": creation_ts,
    }


def _parse_signature_subpackets(sub_data: bytes) -> Tuple[Optional[int], List[int]]:
    key_exp_seconds: Optional[int] = None
    pref_hashes: List[int] = []
    pos = 0
    while pos < len(sub_data):
        first = sub_data[pos]
        pos += 1
        if first < 192:
            sublen = first
        elif first < 255:
            if pos >= len(sub_data):
                break
            sublen = ((first - 192) << 8) + sub_data[pos] + 192
            pos += 1
        else:
            if pos + 4 > len(sub_data):
                break
            sublen = int.from_bytes(sub_data[pos : pos + 4], "big")
            pos += 4
        if sublen == 0 or pos + sublen > len(sub_data):
            break
        stype = sub_data[pos] & 0x7F
        spayload = sub_data[pos + 1 : pos + sublen]
        pos += sublen
        if stype == 9 and len(spayload) == 4:
            key_exp_seconds = int.from_bytes(spayload, "big")
        elif stype == 21:
            pref_hashes.extend(list(spayload))
    return key_exp_seconds, pref_hashes


def inspect_openpgp_public_key(raw_bytes: bytes) -> OpenPGPKeyInfo:
    """Parse an OpenPGP public key (ASCII-armored or binary) and detect crypto weaknesses."""
    binary = _dearmor_pgp(raw_bytes)
    packets = _iter_packets(binary)
    if not packets:
        raise ValueError("No valid OpenPGP packets found.")

    info = OpenPGPKeyInfo()
    primary_creation_ts: Optional[int] = None

    for tag, body in packets:
        if tag in (5, 7):
            raise PrivateKeyRejectedError(
                "Secret OpenPGP packet (Tag 5/7) detected and rejected. Submit public keys only."
            )
        if tag == 6 and not info.fingerprint:
            parsed = _parse_public_key_packet(body)
            info.primary_algorithm = str(parsed["algorithm"])
            info.primary_key_size = parsed["key_size"]  # type: ignore[assignment]
            info.ecc_curve = parsed["ecc_curve"]  # type: ignore[assignment]
            info.fingerprint = str(parsed["fingerprint"])
            info.created_at = parsed["created_at"]  # type: ignore[assignment]
            primary_creation_ts = int(parsed["creation_ts"])  # type: ignore[arg-type]
        elif tag == 14:
            parsed = _parse_public_key_packet(body)
            info.subkeys.append(
                {
                    "algorithm": parsed["algorithm"],
                    "key_size": parsed["key_size"],
                    "ecc_curve": parsed["ecc_curve"],
                    "fingerprint": parsed["fingerprint"],
                    "created_at": parsed["created_at"].isoformat(),  # type: ignore[union-attr]
                }
            )
        elif tag == 13:
            info.user_ids.append(body.decode("utf-8", errors="replace"))
        elif tag == 2 and len(body) >= 6:
            sig_ver = body[0]
            if sig_ver == 4:
                sig_type = body[1]
                hash_id = body[3]
                hash_name = _PGP_HASH_ALGOS.get(hash_id, f"Hash-{hash_id}")
                if hash_name not in info.signature_hashes:
                    info.signature_hashes.append(hash_name)
                if sig_type in (0x20, 0x28):
                    flag_msg = "OpenPGP revocation certificate/signature present."
                    if flag_msg not in info.weak_crypto_flags:
                        info.weak_crypto_flags.append(flag_msg)
                hashed_len = int.from_bytes(body[4:6], "big")
                sub_end = 6 + hashed_len
                if sub_end <= len(body):
                    exp_sec, _ = _parse_signature_subpackets(body[6:sub_end])
                    if (
                        sig_type in (0x10, 0x11, 0x12, 0x13, 0x1F)
                        and exp_sec
                        and exp_sec > 0
                        and primary_creation_ts
                        and info.expires_at is None
                    ):
                        info.expires_at = datetime.fromtimestamp(
                            primary_creation_ts + exp_sec, tz=timezone.utc
                        )
            elif sig_ver == 3 and len(body) >= 17:
                hash_id = body[16]
                hash_name = _PGP_HASH_ALGOS.get(hash_id, f"Hash-{hash_id}")
                if hash_name not in info.signature_hashes:
                    info.signature_hashes.append(hash_name)

    if not info.fingerprint:
        raise ValueError("No OpenPGP Public-Key packet (Tag 6) found in artifact.")

    now = datetime.now(timezone.utc)
    if info.expires_at and info.expires_at < now:
        info.is_expired = True
        info.weak_crypto_flags.append("OpenPGP primary key has expired.")

    def _audit_key(label: str, alg: str, bits: Optional[int], curve: Optional[str]) -> None:
        if alg.startswith("RSA") and (bits is None or bits < 2048):
            info.weak_crypto_flags.append(
                f"Weak RSA key length on {label} ({bits or 0}-bit < 2048-bit minimum)."
            )
        elif alg == "DSA":
            info.weak_crypto_flags.append(f"Deprecated DSA public key algorithm detected on {label}.")
        elif alg == "ElGamal":
            info.weak_crypto_flags.append(f"Legacy ElGamal encryption key detected on {label}.")
        elif alg in ("ECDH", "ECDSA", "EdDSA") and (bits is None or bits < 224):
            info.weak_crypto_flags.append(
                f"Weak or unrecognized ECC curve on {label} ({curve or 'unknown'}, {bits or 0}-bit)."
            )

    _audit_key("primary key", info.primary_algorithm, info.primary_key_size, info.ecc_curve)
    for idx, sk in enumerate(info.subkeys, start=1):
        _audit_key(
            f"subkey #{idx}",
            str(sk.get("algorithm", "Unknown")),
            sk.get("key_size") if isinstance(sk.get("key_size"), int) else None,
            str(sk.get("ecc_curve") or "") or None,
        )

    for h in info.signature_hashes:
        if h in ("MD5", "SHA-1"):
            info.weak_crypto_flags.append(f"Deprecated OpenPGP signature hash algorithm ({h}).")

    return info
