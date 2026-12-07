"""SSRF protection, public-IP verification, and sliding-window rate limiting."""

import ipaddress
import socket
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, List

from app.config import get_settings


class SSRFBlockedError(ValueError):
    """Raised when a resolved network target points to a private or prohibited address."""


class RateLimitExceededError(RuntimeError):
    """Raised when a client exceeds configured scan rate limits."""


_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")


def _is_ipv4_public(addr: ipaddress.IPv4Address) -> bool:
    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or addr in _CGNAT_NET
    ):
        return False
    return bool(addr.is_global)


def is_public_routable_ip(ip_str: str) -> bool:
    """Verify an IP address is globally routable and not internal, loopback, link-local, or reserved."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return _is_ipv4_public(addr.ipv4_mapped)
        if addr.sixtofour and not _is_ipv4_public(addr.sixtofour):
            return False
        if addr.teredo:
            server_ip, client_ip = addr.teredo
            if not (_is_ipv4_public(server_ip) and _is_ipv4_public(client_ip)):
                return False
        if addr in _NAT64_WELL_KNOWN or addr in _NAT64_LOCAL:
            return False

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    ):
        return False

    if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NET:
        return False

    return bool(addr.is_global)


def resolve_safe_ips(hostname: str, port: int = 25) -> List[str]:
    """Resolve hostname and enforce SSRF validation across all returned IP addresses."""
    settings = get_settings()
    try:
        addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise OSError(f"DNS resolution failed for host '{hostname}': {exc}") from exc

    ips: List[str] = []
    seen = set()
    for family, _, _, _, sockaddr in addr_info:
        if family not in (socket.AF_INET, socket.AF_INET6):
            continue
        ip_str = sockaddr[0]
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if not settings.allow_private_network_targets and not is_public_routable_ip(ip_str):
            raise SSRFBlockedError(
                f"Blocked target '{hostname}' resolving to non-public IP '{ip_str}' (SSRF protection)."
            )
        if ip_str not in seen:
            seen.add(ip_str)
            ips.append(ip_str)

    if not ips:
        raise OSError(f"No routable A/AAAA addresses resolved for '{hostname}'.")

    return ips


class SlidingWindowRateLimiter:
    """Thread-safe sliding-window rate limiter keyed by client identifier."""

    def __init__(self, max_requests: int = 15, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, key: str) -> None:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            if len(self._buckets) > 1024:
                stale_keys = [
                    k
                    for k, q in self._buckets.items()
                    if not q or q[-1] < cutoff
                ]
                for stale_key in stale_keys:
                    del self._buckets[stale_key]

            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                raise RateLimitExceededError(
                    f"Rate limit exceeded ({self.max_requests} scans per {self.window_seconds}s). Wait before retrying."
                )
            bucket.append(now)


scan_rate_limiter = SlidingWindowRateLimiter(
    max_requests=get_settings().rate_limit_scans_per_minute,
    window_seconds=60,
)
