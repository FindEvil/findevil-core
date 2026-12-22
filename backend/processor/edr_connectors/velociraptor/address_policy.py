"""Resolve-once address policy for Velociraptor dial targets (AC 3)."""

from __future__ import annotations

import ipaddress
import logging
import socket
from dataclasses import dataclass
from typing import Iterable, Sequence

from .errors import VelociraptorError, VelociraptorErrorKind

logger = logging.getLogger(__name__)

CGNAT_V4 = ipaddress.ip_network("100.64.0.0/10")
AWS_IMDS_V4 = ipaddress.ip_address("169.254.169.254")
AWS_IMDS_V6 = ipaddress.ip_address("fd00:ec2::254")
NAT64_PREFIX = ipaddress.ip_network("64:ff9b::/96")
SIXTO4_PREFIX = ipaddress.ip_network("2002::/16")
TEREDO_PREFIX = ipaddress.ip_network("2001::/32")

# Env var: defaults to True when unset (safe for hosted).
ENV_BLOCK_PRIVATE = "VELOCIRAPTOR_BLOCK_PRIVATE_NETWORKS"
ENV_PRIVATE_ALLOWLIST = "VELOCIRAPTOR_PRIVATE_NETWORK_ALLOWLIST"


class AddressPolicyError(VelociraptorError):
    def __init__(self, message: str | None = None):
        super().__init__(VelociraptorErrorKind.ADDRESS_REFUSED, message)


@dataclass(frozen=True)
class ResolvedEndpoint:
    """Checked dial target: connect to ``dial_host`` (an IP), never re-resolve."""

    original_host: str
    dial_host: str
    port: int
    checked_addresses: tuple[str, ...]

    @property
    def dial_target(self) -> str:
        """gRPC target string for the checked IP (IPv6 bracketed)."""
        host = self.dial_host
        if ":" in host and not host.startswith("["):
            return f"[{host}]:{self.port}"
        return f"{host}:{self.port}"


def block_private_networks_enabled(
    env: dict[str, str] | None = None,
) -> bool:
    """True when private ranges must be refused.

    Production reads Django settings (single source of truth for the env var).
    Pass ``env=`` only in unit tests that assert raw env parsing.
    Unset variable / setting default means blocking on (hosted-safe).
    """
    if env is not None:
        raw = env.get(ENV_BLOCK_PRIVATE)
        if raw is None:
            return True
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    from django.conf import settings

    return bool(getattr(settings, "VELOCIRAPTOR_BLOCK_PRIVATE_NETWORKS", True))


def private_network_allowlist(
    env: dict[str, str] | None = None,
) -> tuple[ipaddress._BaseNetwork, ...]:
    if env is not None:
        raw = env.get(ENV_PRIVATE_ALLOWLIST, "") or ""
    else:
        from django.conf import settings

        raw = getattr(settings, "VELOCIRAPTOR_PRIVATE_NETWORK_ALLOWLIST", "") or ""
    networks: list[ipaddress._BaseNetwork] = []
    for part in raw.split(","):
        part = part.strip()
        if not part:
            continue
        networks.append(ipaddress.ip_network(part, strict=False))
    return tuple(networks)


def log_address_policy_at_startup() -> None:
    blocking = block_private_networks_enabled()
    allow = private_network_allowlist()
    logger.info(
        "Velociraptor address policy: %s=%s (default true when unset); "
        "private allowlist present=%s count=%s",
        ENV_BLOCK_PRIVATE,
        blocking,
        bool(allow),
        len(allow),
    )


def resolve_and_check_endpoint(
    host: str,
    port: int,
    *,
    block_private: bool | None = None,
    allowlist: Sequence[ipaddress._BaseNetwork] | None = None,
    resolver=None,
) -> ResolvedEndpoint:
    """Resolve ``host`` once, check every IP, return a dial-to-IP endpoint.

    ``resolver`` is injectable for tests: ``(host, port) -> list[str]`` of IPs.
    """
    host = (host or "").strip()
    if not host:
        raise AddressPolicyError("A server address is required.")
    if not isinstance(port, int) or port < 1 or port > 65535:
        raise AddressPolicyError("API port must be between 1 and 65535.")

    if block_private is None:
        block_private = block_private_networks_enabled()
    if allowlist is None:
        allowlist = private_network_allowlist()

    # Literal IP: still "resolve" to a single address (no DNS).
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
        addresses = [str(literal)]
    except ValueError:
        if resolver is not None:
            addresses = list(resolver(host, port))
        else:
            addresses = _dns_resolve(host, port)

    if not addresses:
        raise AddressPolicyError("Cannot resolve the server address.")

    for addr in addresses:
        _check_address(
            addr,
            block_private=block_private,
            allowlist=allowlist,
        )

    # Dial the first checked address (already validated); no second lookup.
    dial_host = addresses[0]
    return ResolvedEndpoint(
        original_host=host,
        dial_host=dial_host,
        port=port,
        checked_addresses=tuple(addresses),
    )


def _dns_resolve(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise AddressPolicyError("Cannot resolve the server address.") from e
    seen: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.append(ip)
    return seen


def _check_address(
    addr: str,
    *,
    block_private: bool,
    allowlist: Sequence[ipaddress._BaseNetwork],
) -> None:
    ip = ipaddress.ip_address(addr)
    effective = list(_effective_addresses(ip))
    for candidate in effective:
        if _is_always_refused(candidate):
            raise AddressPolicyError()
        if block_private and _is_private_for_policy(candidate):
            if not _in_allowlist(candidate, allowlist):
                raise AddressPolicyError()


def _effective_addresses(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> Iterable[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Yield the address and any unwrapped embedded IPv4 forms to check."""
    yield ip
    if isinstance(ip, ipaddress.IPv4Address):
        return

    embedded = _unwrap_embedded_ipv4(ip)
    if embedded is not None:
        yield embedded


def _unwrap_embedded_ipv4(
    ip: ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | None:
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped

    # IPv4-compatible (::a.b.c.d), including ::ffff-less forms.
    if ip.packed[:12] == b"\x00" * 12:
        return ipaddress.IPv4Address(ip.packed[12:])

    if ip in NAT64_PREFIX:
        return ipaddress.IPv4Address(ip.packed[12:])

    if ip in SIXTO4_PREFIX:
        return ipaddress.IPv4Address(ip.packed[2:6])

    if ip in TEREDO_PREFIX:
        # Client IPv4 is the last 4 bytes, XOR 0xFFFFFFFF.
        raw = int.from_bytes(ip.packed[12:], "big") ^ 0xFFFFFFFF
        return ipaddress.IPv4Address(raw)

    return None


def _is_always_refused(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if ip == AWS_IMDS_V4 or ip == AWS_IMDS_V6:
        return True
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return True
    # Reserved, but not merely because the address is an IPv6 embedding wrapper
    # we already unwrapped — those wrappers are checked via the embedded IPv4.
    if isinstance(ip, ipaddress.IPv6Address) and (
        ip.ipv4_mapped is not None
        or ip in NAT64_PREFIX
        or ip in SIXTO4_PREFIX
        or ip in TEREDO_PREFIX
        or (ip.packed[:12] == b"\x00" * 12 and ip.packed[12:] != b"\x00" * 4)
    ):
        # Embedding container itself: only refuse if the embedded IPv4 refuses.
        # Always-refused for the container is handled by checking the embedded form.
        return False
    if ip.is_reserved:
        return True
    return False


def _is_private_for_policy(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip, ipaddress.IPv4Address) and ip in CGNAT_V4:
        return True
    # RFC 1918 / ULA etc.
    if ip.is_private and not ip.is_loopback and not ip.is_link_local:
        return True
    return False


def _in_allowlist(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    allowlist: Sequence[ipaddress._BaseNetwork],
) -> bool:
    return any(ip in net for net in allowlist)
