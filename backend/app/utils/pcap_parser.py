"""Pure-Python passive PCAP/PCAPNG, TCP flow, mail-preamble, and TLS handshake parser."""

from __future__ import annotations

import re
import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

_XXXX_DOWNGRADE_RE = re.compile(r"(?:^|\s)X{4,}(?:TLS)?\b", re.IGNORECASE)
_STARTTLS_CMD_RE = re.compile(r"(?:^|\s)STARTTLS\b", re.IGNORECASE)
_STLS_CMD_RE = re.compile(r"(?:^|\s)STLS\b", re.IGNORECASE)
_PLAIN_AUTH_RE = re.compile(
    r"(?:^|\s)(?:AUTH\s+(?:PLAIN|LOGIN)|AUTHENTICATE\s+(?:PLAIN|LOGIN)|PASS\s+|USER\s+|[A-Z0-9._-]+\s+LOGIN\s+)",
    re.IGNORECASE,
)

MAIL_PORT_PROTOCOLS: Dict[int, str] = {
    25: "SMTP",
    465: "SMTPS",
    587: "SMTP-SUBMISSION",
    110: "POP3",
    995: "POP3S",
    143: "IMAP",
    993: "IMAPS",
}

IMPLICIT_TLS_PORTS = {465, 993, 995}

TLS_VERSION_NAMES: Dict[int, str] = {
    0x0300: "SSLv3",
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}

CIPHER_SUITE_NAMES: Dict[int, Tuple[str, int]] = {
    # TLS 1.3
    0x1301: ("TLS_AES_128_GCM_SHA256", 128),
    0x1302: ("TLS_AES_256_GCM_SHA384", 256),
    0x1303: ("TLS_CHACHA20_POLY1305_SHA256", 256),
    0x1304: ("TLS_AES_128_CCM_SHA256", 128),
    0x1305: ("TLS_AES_128_CCM_8_SHA256", 128),
    # TLS 1.2 Strong ECDHE AEAD
    0xC02B: ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 128),
    0xC02C: ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 256),
    0xC02F: ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 128),
    0xC030: ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 256),
    0xCCA8: ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 256),
    0xCCA9: ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 256),
    # TLS 1.2 DHE AEAD
    0x009E: ("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", 128),
    0x009F: ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", 256),
    # TLS 1.2 Legacy CBC / Non-PFS / Weak
    0xC013: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 128),
    0xC014: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 256),
    0xC027: ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 128),
    0xC028: ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", 256),
    0x009C: ("TLS_RSA_WITH_AES_128_GCM_SHA256", 128),
    0x009D: ("TLS_RSA_WITH_AES_256_GCM_SHA384", 256),
    0x002F: ("TLS_RSA_WITH_AES_128_CBC_SHA", 128),
    0x0035: ("TLS_RSA_WITH_AES_256_CBC_SHA", 256),
    0x003C: ("TLS_RSA_WITH_AES_128_CBC_SHA256", 128),
    0x003D: ("TLS_RSA_WITH_AES_256_CBC_SHA256", 256),
    0x000A: ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", 112),
    0xC012: ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 112),
    0x0004: ("TLS_RSA_WITH_RC4_128_MD5", 128),
    0x0005: ("TLS_RSA_WITH_RC4_128_SHA", 128),
    0xC011: ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", 128),
    0x0003: ("TLS_RSA_EXPORT_WITH_RC4_40_MD5", 40),
    0x0000: ("TLS_NULL_WITH_NULL_NULL", 0),
}


@dataclass
class TcpSegment:
    packet_index: int
    timestamp: float
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    seq: int
    flags: int
    payload: bytes


@dataclass
class ReconstructedMailSession:
    session_id: str
    protocol: str
    client_ip: str
    client_port: int
    server_ip: str
    server_port: int
    packet_count: int
    sni_hostname: Optional[str] = None
    starttls_advertised: bool = False
    starttls_requested: bool = False
    starttls_succeeded: bool = False
    downgrade_indicator: Optional[str] = None
    plaintext_auth_detected: bool = False
    tls_detected: bool = False
    offered_tls_versions: List[str] = field(default_factory=list)
    negotiated_tls_version: Optional[str] = None
    negotiated_cipher: Optional[str] = None
    cipher_bits: Optional[int] = None
    certificates_der: List[bytes] = field(default_factory=list)
    preamble_snippets: List[str] = field(default_factory=list)


def _decode_ethernet(frame: bytes) -> Optional[Tuple[int, bytes]]:
    if len(frame) < 14:
        return None
    ethertype = struct.unpack(">H", frame[12:14])[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(frame) < offset + 4:
            return None
        ethertype = struct.unpack(">H", frame[offset + 2 : offset + 4])[0]
        offset += 4
    return ethertype, frame[offset:]


def _decode_frame(link_type: int, frame: bytes) -> Optional[Tuple[int, bytes]]:
    if link_type == 1:  # LINKTYPE_ETHERNET
        return _decode_ethernet(frame)
    if link_type == 0:  # LINKTYPE_NULL (BSD loopback)
        if len(frame) < 4:
            return None
        af = struct.unpack("<I", frame[:4])[0]
        if af == 2:
            return 0x0800, frame[4:]
        if af in (10, 24, 28, 30):
            return 0x86DD, frame[4:]
        return None
    if link_type == 101:  # LINKTYPE_RAW
        if not frame:
            return None
        ver = frame[0] >> 4
        if ver == 4:
            return 0x0800, frame
        if ver == 6:
            return 0x86DD, frame
        return None
    if link_type == 113:  # LINKTYPE_LINUX_SLL
        if len(frame) < 16:
            return None
        ethertype = struct.unpack(">H", frame[14:16])[0]
        return ethertype, frame[16:]
    if link_type == 276:  # LINKTYPE_LINUX_SLL2
        if len(frame) < 20:
            return None
        ethertype = struct.unpack(">H", frame[:2])[0]
        return ethertype, frame[20:]
    return None


def _parse_tcp_segment(packet_index: int, timestamp: float, link_type: int, frame: bytes) -> Optional[TcpSegment]:
    decoded = _decode_frame(link_type, frame)
    if not decoded:
        return None
    ethertype, ip_bytes = decoded

    if ethertype == 0x0800:  # IPv4
        if len(ip_bytes) < 20:
            return None
        ver_ihl = ip_bytes[0]
        if (ver_ihl >> 4) != 4:
            return None
        ihl = (ver_ihl & 0x0F) * 4
        total_len = struct.unpack(">H", ip_bytes[2:4])[0]
        proto = ip_bytes[9]
        if proto != 6 or ihl < 20 or len(ip_bytes) < ihl:
            return None
        src_ip = socket.inet_ntop(socket.AF_INET, ip_bytes[12:16])
        dst_ip = socket.inet_ntop(socket.AF_INET, ip_bytes[16:20])
        end_ip = min(len(ip_bytes), total_len) if total_len >= ihl else len(ip_bytes)
        tcp_bytes = ip_bytes[ihl:end_ip]
    elif ethertype == 0x86DD:  # IPv6
        if len(ip_bytes) < 40 or (ip_bytes[0] >> 4) != 6:
            return None
        payload_len = struct.unpack(">H", ip_bytes[4:6])[0]
        next_hdr = ip_bytes[6]
        src_ip = socket.inet_ntop(socket.AF_INET6, ip_bytes[8:24])
        dst_ip = socket.inet_ntop(socket.AF_INET6, ip_bytes[24:40])
        offset = 40
        while next_hdr in (0, 43, 60) and len(ip_bytes) >= offset + 8:
            next_hdr = ip_bytes[offset]
            ext_len = (ip_bytes[offset + 1] + 1) * 8
            offset += ext_len
        if next_hdr != 6 or len(ip_bytes) < offset:
            return None
        end_ip = min(len(ip_bytes), 40 + payload_len) if payload_len > 0 else len(ip_bytes)
        tcp_bytes = ip_bytes[offset:end_ip]
    else:
        return None

    if len(tcp_bytes) < 20:
        return None
    src_port, dst_port, seq, _ack, off_flags = struct.unpack(">HHIIH", tcp_bytes[:14])
    data_offset = ((off_flags >> 12) & 0x0F) * 4
    flags = off_flags & 0x3F
    if data_offset < 20 or len(tcp_bytes) < data_offset:
        return None

    return TcpSegment(
        packet_index=packet_index,
        timestamp=timestamp,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        seq=seq,
        flags=flags,
        payload=tcp_bytes[data_offset:],
    )


def extract_pcap_packets(raw_bytes: bytes, max_packets: int = 50000) -> List[Tuple[int, float, int, bytes]]:
    """Extract raw packets from classic libpcap or pcapng capture bytes."""
    if len(raw_bytes) < 24:
        raise ValueError("Capture file is too small to be a valid PCAP or PCAPNG file.")

    magic_be = raw_bytes[:4]

    # PCAPNG (Section Header Block type 0x0A0D0D0A)
    if magic_be == b"\x0a\x0d\x0d\x0a":
        return _extract_pcapng_packets(raw_bytes, max_packets=max_packets)

    # Classic libpcap magic detection
    if magic_be == b"\xa1\xb2\xc3\xd4":
        endian, ts_scale = ">", 1e-6
    elif magic_be == b"\xd4\xc3\xb2\xa1":
        endian, ts_scale = "<", 1e-6
    elif magic_be == b"\xa1\xb2\x3c\x4d":
        endian, ts_scale = ">", 1e-9
    elif magic_be == b"\x4d\x3c\xb2\xa1":
        endian, ts_scale = "<", 1e-9
    else:
        raise ValueError("Unrecognized capture header magic. Upload a valid .pcap or .pcapng file.")

    _v_maj, _v_min, _tz, _sig, _snaplen, network = struct.unpack(f"{endian}HHIIII", raw_bytes[4:24])
    offset = 24
    packets: List[Tuple[int, float, int, bytes]] = []
    idx = 0
    while offset + 16 <= len(raw_bytes) and len(packets) < max_packets:
        ts_sec, ts_sub, incl_len, _orig_len = struct.unpack(f"{endian}IIII", raw_bytes[offset : offset + 16])
        offset += 16
        if incl_len > 262144 or offset + incl_len > len(raw_bytes):
            break
        packets.append((idx, ts_sec + ts_sub * ts_scale, network, raw_bytes[offset : offset + incl_len]))
        offset += incl_len
        idx += 1
    return packets


def _extract_pcapng_packets(raw_bytes: bytes, max_packets: int = 50000) -> List[Tuple[int, float, int, bytes]]:
    offset = 0
    endian = "<"
    interfaces: List[int] = []
    packets: List[Tuple[int, float, int, bytes]] = []
    idx = 0

    while offset + 12 <= len(raw_bytes) and len(packets) < max_packets:
        if raw_bytes[offset : offset + 4] == b"\x0a\x0d\x0d\x0a" and offset + 12 <= len(raw_bytes):
            byte_order_magic = raw_bytes[offset + 8 : offset + 12]
            if byte_order_magic == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif byte_order_magic == b"\x1a\x2b\x3c\x4d":
                endian = ">"

        btype, total_len = struct.unpack(f"{endian}II", raw_bytes[offset : offset + 8])
        if total_len < 12 or offset + total_len > len(raw_bytes):
            break
        body = raw_bytes[offset + 8 : offset + total_len - 4]

        if btype == 0x0A0D0D0A:  # Section Header Block starts new interface table
            interfaces.clear()
        elif btype == 0x00000001 and len(body) >= 2:  # IDB
            link_type = struct.unpack(f"{endian}H", body[:2])[0]
            interfaces.append(link_type)
        elif btype == 0x00000006 and len(body) >= 20:  # EPB
            if_id, ts_hi, ts_lo, cap_len, _orig_len = struct.unpack(f"{endian}IIIII", body[:20])
            link_type = interfaces[if_id] if if_id < len(interfaces) else 1
            frame = body[20 : 20 + cap_len]
            if len(frame) == cap_len:
                ts = ((ts_hi << 32) | ts_lo) * 1e-6
                packets.append((idx, ts, link_type, frame))
                idx += 1
        elif btype == 0x00000003 and len(body) >= 4:  # SPB
            link_type = interfaces[0] if interfaces else 1
            orig_len = struct.unpack(f"{endian}I", body[:4])[0]
            spb_end = min(len(body), 4 + orig_len)
            packets.append((idx, float(idx), link_type, body[4:spb_end]))
            idx += 1

        offset += total_len

    return packets


def _reassemble_ordered_payload(segments: List[TcpSegment]) -> bytes:
    """Order TCP payload segments by modular 32-bit sequence offset and trim overlaps."""
    payload_segs = [s for s in segments if s.payload]
    if not payload_segs:
        return b""
    # Anchor modular sequence math around SYN (if present) or the first captured segment's seq
    syn_segs = [s for s in segments if s.flags & 0x02]
    isn = (syn_segs[0].seq + 1) & 0xFFFFFFFF if syn_segs else payload_segs[0].seq
    payload_segs.sort(key=lambda s: (((s.seq - isn) & 0xFFFFFFFF), s.packet_index))

    out = bytearray()
    cursor: Optional[int] = None
    for seg in payload_segs:
        rel_seq = (seg.seq - isn) & 0xFFFFFFFF
        if cursor is None:
            out.extend(seg.payload)
            cursor = rel_seq + len(seg.payload)
            continue
        if rel_seq < cursor:
            overlap = cursor - rel_seq
            if overlap >= len(seg.payload):
                continue
            out.extend(seg.payload[overlap:])
            cursor += len(seg.payload) - overlap
        else:
            out.extend(seg.payload)
            cursor = rel_seq + len(seg.payload)
    return bytes(out)


def _find_tls_offset(stream: bytes) -> int:
    """Locate the first TLS Handshake record (0x16 0x03 0x00..0x04) offset cleanly."""
    for idx in range(0, max(0, len(stream) - 5)):
        if stream[idx] == 0x16 and stream[idx + 1] == 0x03 and stream[idx + 2] in (0, 1, 2, 3, 4):
            rec_len = struct.unpack(">H", stream[idx + 3 : idx + 5])[0]
            if 4 <= rec_len <= 16384:
                return idx
    return -1


def _extract_tls_handshake_stream(stream: bytes) -> bytes:
    """Concatenate consecutive TLS handshake record payloads starting at the first TLS record."""
    start = _find_tls_offset(stream)
    if start < 0:
        return b""
    out = bytearray()
    pos = start
    while pos + 5 <= len(stream):
        ctype = stream[pos]
        maj, min_v = stream[pos + 1], stream[pos + 2]
        rec_len = struct.unpack(">H", stream[pos + 3 : pos + 5])[0]
        if maj != 0x03 or min_v > 0x04 or pos + 5 + rec_len > len(stream):
            break
        if ctype == 0x16:
            out.extend(stream[pos + 5 : pos + 5 + rec_len])
        pos += 5 + rec_len
    return bytes(out)


def _iter_handshake_messages(hs_bytes: bytes) -> List[Tuple[int, bytes]]:
    msgs: List[Tuple[int, bytes]] = []
    pos = 0
    while pos + 4 <= len(hs_bytes):
        msg_type = hs_bytes[pos]
        msg_len = int.from_bytes(hs_bytes[pos + 1 : pos + 4], "big")
        pos += 4
        if msg_len > len(hs_bytes) - pos:
            break
        msgs.append((msg_type, hs_bytes[pos : pos + msg_len]))
        pos += msg_len
    return msgs


def _parse_client_hello(body: bytes) -> Tuple[Optional[str], List[str]]:
    if len(body) < 38:
        return None, []
    legacy_ver = struct.unpack(">H", body[0:2])[0]
    offered_versions: List[str] = []
    if legacy_ver in TLS_VERSION_NAMES:
        offered_versions.append(TLS_VERSION_NAMES[legacy_ver])
    sni: Optional[str] = None

    pos = 34
    if pos >= len(body):
        return sni, offered_versions
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 2 > len(body):
        return sni, offered_versions
    cs_len = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos >= len(body):
        return sni, offered_versions
    comp_len = body[pos]
    pos += 1 + comp_len
    if pos + 2 > len(body):
        return sni, offered_versions
    ext_total = struct.unpack(">H", body[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(body), pos + ext_total)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack(">HH", body[pos : pos + 4])
        pos += 4
        ext_data = body[pos : pos + ext_len]
        pos += ext_len
        if len(ext_data) != ext_len:
            break
        if ext_type == 0x0000 and len(ext_data) >= 5:  # SNI
            list_len = struct.unpack(">H", ext_data[0:2])[0]
            p2 = 2
            while p2 + 3 <= min(len(ext_data), 2 + list_len):
                ntype = ext_data[p2]
                nlen = struct.unpack(">H", ext_data[p2 + 1 : p2 + 3])[0]
                p2 += 3
                if ntype == 0 and p2 + nlen <= len(ext_data):
                    sni = ext_data[p2 : p2 + nlen].decode("ascii", errors="ignore")
                    break
                p2 += nlen
        elif ext_type == 0x002B and len(ext_data) >= 3:  # supported_versions
            vlen = ext_data[0]
            for vp in range(1, min(len(ext_data), 1 + vlen) - 1, 2):
                ver_code = struct.unpack(">H", ext_data[vp : vp + 2])[0]
                if ver_code in TLS_VERSION_NAMES and TLS_VERSION_NAMES[ver_code] not in offered_versions:
                    offered_versions.append(TLS_VERSION_NAMES[ver_code])

    return sni, offered_versions


def _parse_server_hello(body: bytes) -> Tuple[Optional[str], Optional[str], Optional[int]]:
    if len(body) < 38:
        return None, None, None
    legacy_ver = struct.unpack(">H", body[0:2])[0]
    ver_name = TLS_VERSION_NAMES.get(legacy_ver, f"0x{legacy_ver:04x}")

    pos = 34
    if pos >= len(body):
        return ver_name, None, None
    sid_len = body[pos]
    pos += 1 + sid_len
    if pos + 3 > len(body):
        return ver_name, None, None
    cipher_id = struct.unpack(">H", body[pos : pos + 2])[0]
    cipher_name, cipher_bits = CIPHER_SUITE_NAMES.get(cipher_id, (f"TLS_CIPHER_0x{cipher_id:04X}", None))
    pos += 3  # 2-byte cipher + 1-byte compression method

    if pos + 2 <= len(body):
        ext_total = struct.unpack(">H", body[pos : pos + 2])[0]
        pos += 2
        ext_end = min(len(body), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack(">HH", body[pos : pos + 4])
            pos += 4
            ext_data = body[pos : pos + ext_len]
            pos += ext_len
            if ext_type == 0x002B and len(ext_data) == 2:
                sel_ver = struct.unpack(">H", ext_data)[0]
                ver_name = TLS_VERSION_NAMES.get(sel_ver, ver_name)

    return ver_name, cipher_name, cipher_bits


def _parse_certificate_msg(body: bytes) -> List[bytes]:
    certs: List[bytes] = []
    if len(body) < 3:
        return certs
    total_len = int.from_bytes(body[:3], "big")
    pos = 3
    end = min(len(body), 3 + total_len)
    while pos + 3 <= end:
        clen = int.from_bytes(body[pos : pos + 3], "big")
        pos += 3
        if clen <= 0 or pos + clen > end:
            break
        certs.append(body[pos : pos + clen])
        pos += clen
    return certs


def reconstruct_mail_sessions(raw_bytes: bytes) -> List[ReconstructedMailSession]:
    """Parse capture bytes into reconstructed SMTP/IMAP/POP3 sessions and TLS parameters."""
    packets = extract_pcap_packets(raw_bytes)
    flows: Dict[Tuple[Tuple[str, int], Tuple[str, int], int], List[TcpSegment]] = {}
    epoch_by_tuple: Dict[Tuple[Tuple[str, int], Tuple[str, int]], int] = {}

    for idx, ts, link_type, frame in packets:
        seg = _parse_tcp_segment(idx, ts, link_type, frame)
        if not seg:
            continue
        if seg.src_port not in MAIL_PORT_PROTOCOLS and seg.dst_port not in MAIL_PORT_PROTOCOLS:
            continue
        ep_a = (seg.src_ip, seg.src_port)
        ep_b = (seg.dst_ip, seg.dst_port)
        base_key = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
        cur_epoch = epoch_by_tuple.get(base_key, 0)
        is_pure_syn = bool(seg.flags & 0x02) and not bool(seg.flags & 0x10)
        if is_pure_syn and any(s.payload for s in flows.get((base_key[0], base_key[1], cur_epoch), [])):
            cur_epoch += 1
            epoch_by_tuple[base_key] = cur_epoch
        flows.setdefault((base_key[0], base_key[1], cur_epoch), []).append(seg)

    sessions: List[ReconstructedMailSession] = []
    for flow_idx, (_key, segs) in enumerate(flows.items(), start=1):
        # Identify server side by well-known mail port (prioritize dst_port match)
        server_ep: Optional[Tuple[str, int]] = None
        client_ep: Optional[Tuple[str, int]] = None
        for s in segs:
            if s.dst_port in MAIL_PORT_PROTOCOLS:
                server_ep = (s.dst_ip, s.dst_port)
                client_ep = (s.src_ip, s.src_port)
                break
            if s.src_port in MAIL_PORT_PROTOCOLS:
                server_ep = (s.src_ip, s.src_port)
                client_ep = (s.dst_ip, s.dst_port)
                break
        if not server_ep or not client_ep:
            continue

        c2s_segs = [s for s in segs if (s.src_ip, s.src_port) == client_ep]
        s2c_segs = [s for s in segs if (s.src_ip, s.src_port) == server_ep]
        c2s_bytes = _reassemble_ordered_payload(c2s_segs)
        s2c_bytes = _reassemble_ordered_payload(s2c_segs)

        protocol = MAIL_PORT_PROTOCOLS.get(server_ep[1], "MAIL")
        session = ReconstructedMailSession(
            session_id=f"flow-{flow_idx}",
            protocol=protocol,
            client_ip=client_ep[0],
            client_port=client_ep[1],
            server_ip=server_ep[0],
            server_port=server_ep[1],
            packet_count=len(segs),
        )

        c2s_tls_off = _find_tls_offset(c2s_bytes)
        s2c_tls_off = _find_tls_offset(s2c_bytes)
        c2s_pre = (c2s_bytes[:c2s_tls_off] if c2s_tls_off >= 0 else c2s_bytes).decode("utf-8", errors="ignore")
        s2c_pre = (s2c_bytes[:s2c_tls_off] if s2c_tls_off >= 0 else s2c_bytes).decode("utf-8", errors="ignore")

        for line in s2c_pre.splitlines()[:6]:
            clean_ln = line.strip()
            if clean_ln and len(session.preamble_snippets) < 8:
                session.preamble_snippets.append(clean_ln[:140])

        redact_next_lines = 0
        for line in c2s_pre.splitlines()[:10]:
            clean_ln = line.strip()
            if not clean_ln or len(session.preamble_snippets) >= 8:
                continue
            upper_ln = clean_ln.upper()
            if redact_next_lines > 0:
                redact_next_lines -= 1
                session.preamble_snippets.append("[AUTH_CONTINUATION_REDACTED]")
            elif (
                upper_ln.startswith(("AUTH ", "PASS ", "LOGIN ", "USER "))
                or " LOGIN " in upper_ln
                or " AUTHENTICATE " in upper_ln
            ):
                if "AUTH LOGIN" in upper_ln or "AUTH PLAIN" in upper_ln or "AUTHENTICATE" in upper_ln:
                    redact_next_lines = 2
                session.preamble_snippets.append(clean_ln.split()[0] + " [REDACTED]")
            else:
                session.preamble_snippets.append(clean_ln[:140])

        s2c_upper = s2c_pre.upper()
        c2s_upper = c2s_pre.upper()

        session.starttls_advertised = bool(_STARTTLS_CMD_RE.search(s2c_upper)) or (
            protocol.startswith("POP3") and bool(_STLS_CMD_RE.search(s2c_upper))
        )
        session.starttls_requested = bool(_STARTTLS_CMD_RE.search(c2s_upper)) or (
            protocol.startswith("POP3") and bool(_STLS_CMD_RE.search(c2s_upper))
        )

        # Any cleartext credentials inside c2s_pre occurred strictly before TLS handshake
        if _PLAIN_AUTH_RE.search(c2s_upper):
            session.plaintext_auth_detected = True

        # Inspect TLS Handshakes
        c2s_hs = _extract_tls_handshake_stream(c2s_bytes)
        s2c_hs = _extract_tls_handshake_stream(s2c_bytes)
        if c2s_hs or s2c_hs:
            session.tls_detected = True
            for mtype, mbody in _iter_handshake_messages(c2s_hs):
                if mtype == 1:
                    sni, offered = _parse_client_hello(mbody)
                    session.sni_hostname = session.sni_hostname or sni
                    session.offered_tls_versions = offered
            for mtype, mbody in _iter_handshake_messages(s2c_hs):
                if mtype == 2:
                    ver, cname, cbits = _parse_server_hello(mbody)
                    session.negotiated_tls_version = ver
                    session.negotiated_cipher = cname
                    session.cipher_bits = cbits
                elif mtype == 11:
                    session.certificates_der.extend(_parse_certificate_msg(mbody))

            if session.starttls_requested or session.server_port in IMPLICIT_TLS_PORTS:
                session.starttls_succeeded = True

        # Detect explicit STARTTLS stripping / downgrade indicators
        if (
            _XXXX_DOWNGRADE_RE.search(s2c_upper)
            or (bool(_STLS_CMD_RE.search(c2s_upper)) and not session.tls_detected)
            or (session.starttls_requested and not session.tls_detected)
        ):
            session.downgrade_indicator = "STARTTLS/STLS stripping or cleartext fallback observed after command/capability Tampering."
        elif (
            session.negotiated_tls_version in ("SSLv3", "TLSv1.0", "TLSv1.1")
            and any(v in ("TLSv1.2", "TLSv1.3") for v in session.offered_tls_versions)
        ):
            session.downgrade_indicator = (
                f"Client offered {', '.join(session.offered_tls_versions)}, but server negotiated obsolete {session.negotiated_tls_version}."
            )
        elif session.server_port not in IMPLICIT_TLS_PORTS and not session.tls_detected and s2c_pre:
            if session.plaintext_auth_detected or not session.starttls_advertised:
                session.downgrade_indicator = "Mail session operated purely in plaintext without TLS encryption upgrade."

        sessions.append(session)

    return sessions
