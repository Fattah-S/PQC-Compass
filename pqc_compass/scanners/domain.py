"""Outside-in discovery for one domain: find its public services, probe them, write an inventory.

Discovery uses public sources only:

* **Certificate Transparency** (crt.sh): host names that appear in certificates issued for the domain;
* **DNS**: the domain itself, ``www``, its MX hosts and a few common service names.

Each host that resolves is then probed with ordinary client connections: TLS on 443, SMTP STARTTLS on
25 for mail hosts, SSH on 22 and IKEv2 on UDP 500 for VPN-like names. Nothing is attacked or brute-forced.
Only scan domains you are authorised to test.

What cannot be seen from outside is listed in the output (internal PKI, code signing, firmware, HSMs,
data at rest, site-to-site VPNs that answer only known peers, origin servers behind a CDN): those
systems still need to be added to the inventory by hand.
"""

from __future__ import annotations

import datetime as dt
import json
import re
import shutil
import socket
import subprocess
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field

from . import ike, ssh, tls

COMMON = ("www", "mail", "smtp", "vpn", "remote", "portal", "api", "login", "sso", "gw", "ssh")
VPN_HINT = re.compile(r"(^|[.-])(vpn|ipsec|ike|remote|gw|gateway|fw|firewall|sslvpn|anyconnect)([.-]|\d|$)")
SSH_HINT = re.compile(r"(^|[.-])(ssh|sftp|git|bastion|jump)([.-]|\d|$)")
NOT_VISIBLE = (
    "Internal traffic, internal PKI and code / firmware signing",
    "HSMs, in-application crypto and data at rest (databases, backups)",
    "Site-to-site VPN gateways that only answer known peers",
    "Origin servers behind a CDN (the CDN's own TLS settings are what is seen)",
    "Third-party SaaS used by the organisation",
)


@dataclass
class DomainScan:
    domain: str
    hosts: list[str]
    assets: list[dict] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)       # "host:port reason"
    sources: dict[str, int] = field(default_factory=dict)  # where host names came from

    def inventory(self, today: dt.date | None = None) -> dict:
        today = today or dt.date.today()
        notes = (f"Outside-in scan of {self.domain} on {today.isoformat()}: {len(self.hosts)} host(s) found "
                 f"({', '.join(f'{k} {v}' for k, v in self.sources.items())}), {len(self.assets)} service(s) probed. "
                 "Not visible from outside, add by hand: " + "; ".join(NOT_VISIBLE) + ".")
        return {"organization": {"name": self.domain, "assessment_date": today.isoformat(), "notes": notes},
                "assets": self.assets}


def _fetch(url: str, timeout: float = 30.0) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": "pqc-compass-scanner"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", "replace")


def ct_names(domain: str, fetch: Callable[[str], str] = _fetch) -> list[str]:
    """Host names under ``domain`` seen in Certificate Transparency logs (crt.sh). Wildcards are dropped."""
    url = "https://crt.sh/?" + urllib.parse.urlencode({"q": f"%.{domain}", "output": "json"})
    try:
        rows = json.loads(fetch(url) or "[]")
    except (OSError, ValueError):
        return []
    names = set()
    for row in rows:
        for n in str(row.get("name_value", "")).splitlines():
            n = n.strip().lower().rstrip(".")
            if n and not n.startswith("*") and (n == domain or n.endswith("." + domain)):
                names.add(n)
    return sorted(names)


def mx_hosts(domain: str, dig: str | None = None) -> list[str]:
    dig = dig or shutil.which("dig")
    if not dig:
        return []
    try:
        out = subprocess.run([dig, "+short", "+time=3", "MX", domain], capture_output=True, text=True, timeout=10,
                             check=False).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    return sorted({line.split()[-1].rstrip(".").lower() for line in out.splitlines() if len(line.split()) == 2})


def resolves(host: str) -> bool:
    try:
        socket.getaddrinfo(host, None)
        return True
    except OSError:
        return False


def port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    try:
        socket.create_connection((host, port), timeout=timeout).close()
        return True
    except OSError:
        return False


def discover(domain: str, max_hosts: int = 50, use_ct: bool = True, fetch: Callable[[str], str] = _fetch,
             resolve: Callable[[str], bool] = resolves) -> tuple[list[str], list[str], dict[str, int]]:
    """Return (hosts, mail hosts, counts per source)."""
    domain = domain.strip().lower().rstrip(".")
    ct = ct_names(domain, fetch) if use_ct else []
    mx = mx_hosts(domain)
    guessed = [domain] + [f"{c}.{domain}" for c in COMMON]
    seen: dict[str, None] = {}
    for h in [domain, *mx, *ct, *guessed]:
        seen.setdefault(h)
    hosts = [h for h in seen if resolve(h)][:max_hosts]
    return hosts, [h for h in mx if h in hosts], {"certificate transparency": len(ct), "MX": len(mx),
                                                 "common names": len(guessed)}


def scan_domain(domain: str, max_hosts: int = 50, use_ct: bool = True, timeout: float = 5.0,
                enumerate_suites: bool = False, log: Callable[[str], None] = lambda _m: None,
                fetch: Callable[[str], str] = _fetch, resolve: Callable[[str], bool] = resolves,
                is_open: Callable[[str, int], bool] = port_open) -> DomainScan:
    domain = domain.strip().lower().rstrip(".")
    hosts, mail, sources = discover(domain, max_hosts, use_ct, fetch, resolve)
    result = DomainScan(domain, hosts, sources=sources)
    for h in hosts:
        jobs: list[tuple[int, str]] = [(443, "tls")]
        if h in mail or h.startswith(("mail.", "smtp.", "mx")):
            jobs.append((25, "smtp"))
        if SSH_HINT.search(h) or h == domain:
            jobs.append((22, "ssh"))
        for port, kind in jobs:
            if not is_open(h, port):
                continue
            log(f"  {h}:{port} {kind}")
            try:
                if kind == "ssh":
                    result.assets.append(ssh.probe(h, port, timeout))
                else:
                    result.assets.append(tls.probe(h, port, timeout, enumerate_suites=enumerate_suites,
                                                   starttls="smtp" if kind == "smtp" else None,
                                                   web_pki=kind == "tls"))
            except (OSError, ValueError) as exc:
                result.skipped.append(f"{h}:{port} {kind}: {exc}")
        if VPN_HINT.search(h):
            log(f"  {h}:500 ike")
            try:
                asset = ike.probe(h, 500, timeout)
            except (OSError, ValueError) as exc:
                asset, why = None, str(exc)
            else:
                why = "no answer (gateways often answer only known peers): not verifiable from outside"
            if asset:
                result.assets.append(asset)
            else:
                result.skipped.append(f"{h}:500 ike: {why}")
    return result
