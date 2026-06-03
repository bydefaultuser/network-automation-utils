# network-automation-utils

> Python utilities for network automation — Nautobot integration, Cisco IOS config parsing, and NIST NVD CVE lookup.

These are the building blocks I use when automating network operations at scale. Each module is self-contained and has no dependency on the others — use what fits your stack.

## Modules

### `nautobot/` — Nautobot REST API Client

A synchronous httpx-based client with automatic pagination and retry logic.

```python
from network_automation_utils.nautobot import NautobotClient

with NautobotClient(base_url="https://nautobot.example.com", token="your-token") as nb:
    # Get all active routers at a specific site
    routers = nb.get_devices(site="hyd-dc1", role="router", status="active")
    for r in routers:
        print(r["name"], r["primary_ip"]["address"])

    # Get rendered config context for a device
    ctx = nb.get_config_context("core-rtr-01")
    print(ctx["ntp"]["servers"])
```

**Features:**
- Transparent pagination — `get_devices()` returns all pages, not just the first 100
- Exponential backoff retries (3 attempts) on transient errors
- Context-manager support for clean session teardown

---

### `parsers/` — Cisco IOS Config Parser

Parse raw `show running-config` output into structured Python objects.

```python
from network_automation_utils.parsers import parse_config

with open("running-config.txt") as f:
    raw = f.read()

cfg = parse_config(raw)

print(cfg.hostname)           # core-rtr-01
print(cfg.ntp_servers)        # ['10.0.0.1', '10.0.0.2']

for iface in cfg.interfaces:
    if iface.ip_address and not iface.shutdown:
        print(f"{iface.name}: {iface.ip_address}/{iface.subnet_mask}")

for route in cfg.static_routes:
    print(f"{route.prefix} via {route.next_hop} (AD {route.admin_distance})")
```

**Extracted fields:**
- Hostname, NTP servers, DNS servers, AAA new-model flag
- Interfaces: name, IP/mask, description, shutdown state, VLAN ID
- Static routes: prefix, mask, next-hop, admin distance

---

### `cve/` — NIST NVD CVE Lookup

Query the NIST National Vulnerability Database API v2 for CVEs affecting your network equipment.

```python
from network_automation_utils.cve import lookup_cves

# Find high/critical CVEs for Cisco IOS XE 17.3
cves = lookup_cves(
    keyword="cisco ios xe 17.3",
    cvss_v3_severity="HIGH",
    max_results=20,
)

for cve in cves:
    print(cve)
# [CRITICAL] CVE-2023-20198 (CVSS 10.0) — A vulnerability in the web UI feature...
# [HIGH] CVE-2023-20273 (CVSS 7.2) — ...
```

**Features:**
- Sorted by severity (CRITICAL → HIGH → MEDIUM → LOW)
- Automatic pagination for large result sets
- Optional API key for higher rate limits
- Parses CVSS v3.1, v3.0, and v2 scores

---

## Installation

```bash
git clone https://github.com/bydefaultuser/network-automation-utils
cd network-automation-utils
pip install -r requirements.txt
```

## Environment Variables

```bash
# Optional — for Nautobot client
export NAUTOBOT_URL=https://nautobot.example.com
export NAUTOBOT_TOKEN=your-api-token

# Optional — for NVD API (removes rate limiting)
export NVD_API_KEY=your-nvd-api-key
```

## Project Structure

```
network-automation-utils/
├── nautobot/
│   ├── __init__.py
│   └── client.py       # NautobotClient with pagination and retries
├── parsers/
│   ├── __init__.py
│   └── config_parser.py  # Cisco IOS running-config parser
├── cve/
│   ├── __init__.py
│   └── lookup.py       # NIST NVD CVE lookup
├── requirements.txt
└── README.md
```

## License

MIT
