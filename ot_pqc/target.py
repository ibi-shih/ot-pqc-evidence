"""Preflight an exact, operator-maintained lab IP allowlist before probing."""

from __future__ import annotations

import ipaddress
from pathlib import Path

from .scanner import ProbeError


ALLOWLIST_LIMIT = 4096
ALLOWLIST_ENTRIES_LIMIT = 64


def approved_lab_ip(host: str, allowlist: Path) -> str:
    """Accept only a literal, non-public IP listed in a separate local file.

    There is no DNS lookup and no subnet or CIDR entry. The caller connects
    to the returned normalized IP, so a name cannot resolve to another host
    between the preflight check and the socket connection.
    """
    if "%" in host:
        raise ProbeError("Use an IP address without an IPv6 scope identifier")
    try:
        target = ipaddress.ip_address(host)
    except ValueError as exc:
        raise ProbeError("Probe host must be a literal lab IP address, not a hostname") from exc
    if (target.is_unspecified or target.is_multicast or str(target) == "255.255.255.255"
            or not (target.is_private or target.is_loopback or target.is_link_local)):
        raise ProbeError("Probe target must be a private, loopback, or link-local lab IP")
    try:
        with allowlist.open("rb") as handle:
            data = handle.read(ALLOWLIST_LIMIT + 1)
    except OSError as exc:
        raise ProbeError(f"Cannot read lab allowlist {allowlist}: {exc}") from exc
    if len(data) > ALLOWLIST_LIMIT:
        raise ProbeError("Lab allowlist exceeds the 4096 byte limit")
    try:
        lines = data.decode("utf-8-sig").splitlines()
    except UnicodeError as exc:
        raise ProbeError("Lab allowlist must be UTF-8 text") from exc
    entries = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
    if not entries or len(entries) > ALLOWLIST_ENTRIES_LIMIT:
        raise ProbeError("Lab allowlist must contain 1–64 exact IP addresses")
    allowed = set()
    for entry in entries:
        if "%" in entry:
            raise ProbeError("Lab allowlist cannot contain IPv6 scope identifiers")
        try:
            allowed.add(ipaddress.ip_address(entry))
        except ValueError as exc:
            raise ProbeError(f"Lab allowlist contains an invalid IP address: {entry}") from exc
    if target not in allowed:
        raise ProbeError("Probe target is not listed in the lab allowlist")
    return str(target)
