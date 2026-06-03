"""
Cisco IOS / IOS-XE configuration parser.

Extracts structured data from raw show-running-config output so downstream
tools (Batfish, Nautobot sync) have typed objects to work with.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class Interface:
    name: str
    ip_address: str | None = None
    subnet_mask: str | None = None
    description: str | None = None
    shutdown: bool = False
    vlan: int | None = None


@dataclass
class StaticRoute:
    prefix: str
    mask: str
    next_hop: str
    admin_distance: int = 1


@dataclass
class DeviceConfig:
    hostname: str = ""
    interfaces: list[Interface] = field(default_factory=list)
    static_routes: list[StaticRoute] = field(default_factory=list)
    ntp_servers: list[str] = field(default_factory=list)
    dns_servers: list[str] = field(default_factory=list)
    aaa_new_model: bool = False
    raw: str = ""


_HOSTNAME_RE = re.compile(r"^hostname\s+(\S+)", re.MULTILINE)
_INTERFACE_RE = re.compile(r"^interface\s+(\S+)", re.MULTILINE)
_IP_ADDR_RE = re.compile(r"^\s+ip address\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", re.MULTILINE)
_DESCRIPTION_RE = re.compile(r"^\s+description\s+(.+)", re.MULTILINE)
_SHUTDOWN_RE = re.compile(r"^\s+shutdown\b", re.MULTILINE)
_VLAN_RE = re.compile(r"Vlan(\d+)", re.IGNORECASE)
_STATIC_ROUTE_RE = re.compile(
    r"^ip route\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)(?:\s+(\d+))?",
    re.MULTILINE,
)
_NTP_RE = re.compile(r"^ntp server\s+(\S+)", re.MULTILINE)
_DNS_RE = re.compile(r"^ip name-server\s+(.+)", re.MULTILINE)


def _split_stanzas(config: str) -> list[str]:
    """Split config text into top-level stanzas delimited by '!'."""
    return [s.strip() for s in config.split("!") if s.strip()]


def parse_config(raw_config: str) -> DeviceConfig:
    """
    Parse a Cisco IOS running-config string into a structured DeviceConfig.

    Args:
        raw_config: Output of 'show running-config' as a plain string.

    Returns:
        DeviceConfig with hostname, interfaces, routes, and server lists populated.
    """
    cfg = DeviceConfig(raw=raw_config)

    # Hostname
    if m := _HOSTNAME_RE.search(raw_config):
        cfg.hostname = m.group(1)

    # NTP
    cfg.ntp_servers = _NTP_RE.findall(raw_config)

    # DNS
    for line in _DNS_RE.findall(raw_config):
        cfg.dns_servers.extend(line.split())

    # AAA
    cfg.aaa_new_model = bool(re.search(r"^aaa new-model", raw_config, re.MULTILINE))

    # Static routes
    for m in _STATIC_ROUTE_RE.finditer(raw_config):
        cfg.static_routes.append(
            StaticRoute(
                prefix=m.group(1),
                mask=m.group(2),
                next_hop=m.group(3),
                admin_distance=int(m.group(4)) if m.group(4) else 1,
            )
        )

    # Interfaces — find each stanza that starts with 'interface'
    stanzas = _split_stanzas(raw_config)
    for stanza in stanzas:
        if not stanza.startswith("interface"):
            continue
        lines = stanza.splitlines()
        iface = Interface(name=lines[0].split(None, 1)[1])

        if m := _IP_ADDR_RE.search(stanza):
            iface.ip_address = m.group(1)
            iface.subnet_mask = m.group(2)

        if m := _DESCRIPTION_RE.search(stanza):
            iface.description = m.group(1).strip()

        iface.shutdown = bool(_SHUTDOWN_RE.search(stanza))

        if m := _VLAN_RE.search(iface.name):
            iface.vlan = int(m.group(1))

        cfg.interfaces.append(iface)

    return cfg
