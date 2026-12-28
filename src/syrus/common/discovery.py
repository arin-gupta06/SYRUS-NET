"""Read-only, zero-dependency LAN/mDNS agentless discovery.

Every discovered entry is strictly observational: ``trust`` is always ``"untrusted"``
and ``agentless`` is always ``True``. Discovered hosts are never auto-enrolled and
never gain Ed25519 identity or authority (see ``docs/THREAT_MODEL.md``, T8).
"""
from __future__ import annotations

import ipaddress
import re
import socket
import struct
import subprocess
import sys
from typing import Any

_MAC_RE = re.compile(r"(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BROADCAST_MACS = {"ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"}

DEFAULT_MDNS_SERVICES = (
    "_syrus._tcp.local",
    "_http._tcp.local",
    "_ssh._tcp.local",
    "_googlecast._tcp.local",
)


def _normalize_mac(raw: str) -> str:
    return raw.lower().replace("-", ":")


def _is_usable_lan_ip(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return not (ip.is_multicast or ip.is_loopback or ip.is_unspecified or ip.is_reserved)


def parse_arp_table(text: str) -> list[dict[str, Any]]:
    """Parse Windows ``arp -a`` or Linux ``ip neigh`` output into safe LAN records."""
    seen: set[tuple[str, str]] = set()
    devices: list[dict[str, Any]] = []
    for line in text.splitlines():
        ip_m = _IPV4_RE.search(line)
        mac_m = _MAC_RE.search(line)
        if not ip_m or not mac_m:
            continue
        ip_str = ip_m.group(0)
        mac = _normalize_mac(mac_m.group(0))
        if not _is_usable_lan_ip(ip_str) or mac in _BROADCAST_MACS:
            continue
        if (ip_str, mac) in seen:
            continue
        seen.add((ip_str, mac))
        devices.append({
            "ip": ip_str,
            "mac": mac,
            "source": "arp",
            "trust": "untrusted",
            "agentless": True,
        })
    return devices


def discover_arp(timeout_s: float = 4.0) -> list[dict[str, Any]]:
    """Read the OS neighbor/ARP cache without sending active network scans."""
    cmd = ["arp", "-a"] if sys.platform == "win32" else ["ip", "neigh"]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    except Exception:
        return []
    if res.returncode != 0 and sys.platform != "win32":
        try:
            res = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=timeout_s, check=False)
        except Exception:
            return []
    return parse_arp_table(res.stdout or "")


def _encode_dns_name(name: str) -> bytes:
    parts = [p.encode("ascii", errors="ignore") for p in name.strip(".").split(".") if p]
    out = bytearray()
    for label in parts:
        if len(label) > 63:
            raise ValueError(f"DNS label too long: {label!r}")
        out.append(len(label))
        out.extend(label)
    out.append(0)
    return bytes(out)


def build_mdns_query(service: str) -> bytes:
    """Build a minimal RFC 6762 PTR multicast DNS query packet."""
    header = struct.pack("!HHHHHH", 0, 0, 1, 0, 0, 0)
    qname = _encode_dns_name(service)
    # QTYPE=PTR (12), QCLASS=IN (1) with unicast-response bit cleared
    question = qname + struct.pack("!HH", 12, 1)
    return header + question


def _read_dns_name(packet: bytes, offset: int, *, depth: int = 0) -> tuple[str, int]:
    if depth > 8 or offset >= len(packet):
        return "", len(packet)
    labels: list[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    while pos < len(packet):
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                return "", len(packet)
            ptr = ((length & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            target, _ = _read_dns_name(packet, ptr, depth=depth + 1)
            if target:
                labels.append(target)
            break
        pos += 1
        if pos + length > len(packet):
            return "", len(packet)
        labels.append(packet[pos:pos + length].decode("utf-8", errors="ignore"))
        pos += length
        if not jumped:
            end_pos = pos
    return ".".join(labels), end_pos


def parse_mdns_response(packet: bytes) -> list[dict[str, Any]]:
    """Safely parse PTR and A records from an mDNS response packet."""
    if len(packet) < 12:
        return []
    _tx, _flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    pos = 12
    for _ in range(min(qdcount, 32)):
        _, pos = _read_dns_name(packet, pos)
        if pos + 4 > len(packet):
            return []
        pos += 4

    records: list[dict[str, Any]] = []
    total_rr = min(ancount + nscount + arcount, 64)
    for _ in range(total_rr):
        name, pos = _read_dns_name(packet, pos)
        if pos + 10 > len(packet):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", packet[pos:pos + 10])
        pos += 10
        if pos + rdlen > len(packet):
            break
        rdata = packet[pos:pos + rdlen]
        if rtype == 12:  # PTR
            target, _ = _read_dns_name(packet, pos)
            if target:
                records.append({
                    "service": name,
                    "name": target,
                    "source": "mdns",
                    "trust": "untrusted",
                    "agentless": True,
                })
        elif rtype == 1 and rdlen == 4:  # A
            ip_str = socket.inet_ntoa(rdata)
            if _is_usable_lan_ip(ip_str):
                records.append({
                    "host": name,
                    "ip": ip_str,
                    "source": "mdns",
                    "trust": "untrusted",
                    "agentless": True,
                })
        pos += rdlen
    return records


def discover_mdns(
    services: tuple[str, ...] = DEFAULT_MDNS_SERVICES,
    *,
    timeout_s: float = 0.6,
    max_packets: int = 32,
) -> list[dict[str, Any]]:
    """Send bounded passive PTR queries to 224.0.0.251:5353 and collect responses."""
    results: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    sock: socket.socket | None = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.settimeout(timeout_s)
        for svc in services:
            try:
                sock.sendto(build_mdns_query(svc), ("224.0.0.251", 5353))
            except OSError:
                continue
        for _ in range(max_packets):
            try:
                data, (sender_ip, _) = sock.recvfrom(4096)
            except (socket.timeout, OSError):
                break
            for rec in parse_mdns_response(data):
                rec.setdefault("ip", sender_ip)
                key = (str(rec.get("ip", "")), str(rec.get("name", rec.get("host", ""))))
                if key not in seen:
                    seen.add(key)
                    results.append(rec)
    except OSError:
        return []
    finally:
        if sock is not None:
            sock.close()
    return results


def discover_lan(*, include_mdns: bool = False, mdns_timeout_s: float = 0.6) -> dict[str, Any]:
    """Return a unified read-only view of agentless LAN neighbors and optional mDNS services."""
    arp = discover_arp()
    mdns = discover_mdns(timeout_s=mdns_timeout_s) if include_mdns else []
    return {
        "trust": "untrusted",
        "agentless": True,
        "arp": arp,
        "mdns": mdns,
        "count": len(arp) + len(mdns),
    }
