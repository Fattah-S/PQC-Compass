"""Remediation playbook: *where* to change the crypto on each platform, and in what order.

For every system with quantum-vulnerable key exchange (or weak TLS configuration),
PQC-Compass emits platform-specific configuration in four stages:

1. **observe**: log what clients negotiate today and find legacy clients that would break;
2. **visibility**: check that IDS / NGFW / TLS-inspection tools support ML-KEM, or replace them with logging;
3. **hybrid**: offer X25519MLKEM768 first while keeping a classical fallback;
4. **enforce**: PQC-only once legacy traffic is gone (optional; many orgs stay hybrid).

Snippets were checked against vendor documentation in December 2026; version
requirements are listed with each platform. Always test with ``-t`` / ``configtest``
before reloading.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .classifier import QuantumStatus, Role
from .risk_engine import AssetRisk

STRONG_TLS12 = ("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:"
                "ECDHE-RSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256")


@dataclass
class Stage:
    key: str
    title: str
    config: str
    verify: str
    exit_when: str


@dataclass
class Playbook:
    asset_id: str
    asset_name: str
    platform: str
    where: list[str]
    prerequisites: list[str]
    stages: list[Stage]
    notes: list[str] = field(default_factory=list)
    legacy_clients: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["stages"] = [s.__dict__ for s in self.stages]
        return d


_OBSERVE_EXIT = "You know which clients cannot do TLS 1.3 + ML-KEM, and each has an owner and an upgrade or exception."
_HYBRID_EXIT = "Most handshakes negotiate X25519MLKEM768 and no client broke."
_ENFORCE_EXIT = "Legacy share is ~0 for a full business cycle (month-end, batch jobs, partners)."

VISIBILITY_STAGE = Stage(
    "visibility", "Security visibility review (before hybrid)",
    "# Checklist - for every security tool that looks at this traffic:\n"
    "# 1. Inline TLS inspection (NGFW, TLS-inspection proxy, WAF, load balancer that re-encrypts):\n"
    "#    does its current firmware negotiate X25519MLKEM768 on BOTH sides? If not, it will strip PQC\n"
    "#    (downgrade to classical) or drop the larger ClientHello. Get the vendor's PQC version and date.\n"
    "# 2. Passive decryption (IDS/NDR fed the server private key, Wireshark with the key):\n"
    "#    already fails with ECDHE (forward secrecy) and cannot work with ML-KEM. Do not plan around it.\n"
    "# 3. Replace lost visibility with logging where TLS ends: reverse-proxy / server access logs\n"
    "#    (protocol, cipher, group, SNI), endpoint/EDR telemetry, or an authorised inline proxy that supports PQC.\n"
    "# 4. Decrypt mirroring: if IDS/NDR need cleartext, take it from the inline inspection device's decrypt\n"
    "#    mirror port (never by handing them server private keys).\n"
    "# 5. No inspection at all? The NGFW's IPS/AV/app-control then misses this traffic. Decide with legal/privacy\n"
    "#    whether to inspect (with a PQC-capable device) or rely on termination-point and endpoint logs.\n"
    "# Record the result in the inventory: tls_inspection: {mode: none|inline|passive, pqc_support, decrypt_mirror}",
    "Test a hybrid handshake through each inline device in staging; confirm the IDS/SIEM still gets the fields it needs.",
    "Every inspection point supports ML-KEM or has a replacement visibility source, signed off by the SOC.",
)

_COMMON_NOTES = [
    ("Hybrid keeps a classical fallback, so clients without ML-KEM still connect (they stay exposed to "
    "harvest-now-decrypt-later until they upgrade)."),
    "The hybrid ClientHello is ~1 KB larger: test load balancers, WAFs and TLS-inspection proxies in the path.",
]


def _nginx() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["/etc/nginx/nginx.conf (http{} block, all sites)", "or /etc/nginx/sites-enabled/<site> (server{} block)"]
    pre = [("nginx built against OpenSSL 3.5+: `nginx -V 2>&1 | grep 'built with'` (Debian 13, RHEL 9.8/10, Alpine 3.22 ship it; "
           "Ubuntu 24.04 / Debian 12 ship OpenSSL 3.0 and need a newer build).")]
    stages = [
        Stage("observe", "Log what clients negotiate",
              "log_format tls '$remote_addr $ssl_protocol $ssl_cipher $ssl_curve \"$http_user_agent\"';\n"
              "access_log /var/log/nginx/tls.log tls;",
              "awk '{print $2, $4}' /var/log/nginx/tls.log | sort | uniq -c | sort -rn", _OBSERVE_EXIT),
        Stage("hybrid", "Offer hybrid ML-KEM first, keep classical fallback",
              "ssl_protocols TLSv1.2 TLSv1.3;\n"
              "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;\n"
              f"ssl_ciphers {STRONG_TLS12};\n"
              "ssl_prefer_server_ciphers off;",
              "nginx -t && systemctl reload nginx\n"
              "openssl s_client -connect HOST:443 -tls1_3 -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i 'group'",
              _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)",
              "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:SecP256r1MLKEM768;",
              "nginx -t && systemctl reload nginx", _ENFORCE_EXIT),
    ]
    notes = ["An explicit classical-only ssl_ecdh_curve (e.g. X25519:prime256v1) silently disables the hybrid on OpenSSL 3.5+.",
             "One unknown group name makes nginx refuse to start: always run `nginx -t`.",
             "On OpenSSL 3.5+ leaving ssl_ecdh_curve unset already offers X25519MLKEM768 by default."]
    return where, pre, stages, notes


def _apache() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["Debian/Ubuntu: /etc/apache2/mods-available/ssl.conf (global) or /etc/apache2/sites-enabled/<site>-ssl.conf",
             "RHEL: /etc/httpd/conf.d/ssl.conf"]
    pre = ["httpd 2.4 with mod_ssl linked against OpenSSL 3.5+ (`httpd -V`, `ldd $(which httpd) | grep ssl`)."]
    stages = [
        Stage("observe", "Log what clients negotiate",
              'CustomLog /var/log/apache2/tls.log "%h %{SSL_PROTOCOL}x %{SSL_CIPHER}x \\"%{User-Agent}i\\""',
              "awk '{print $2, $3}' /var/log/apache2/tls.log | sort | uniq -c | sort -rn", _OBSERVE_EXIT),
        Stage("hybrid", "Offer hybrid ML-KEM first, keep classical fallback",
              "SSLProtocol -all +TLSv1.2 +TLSv1.3\n"
              "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1\n"
              f"SSLCipherSuite {STRONG_TLS12}\n"
              "SSLHonorCipherOrder off",
              "apachectl configtest && systemctl reload apache2   # httpd on RHEL", _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)",
              "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:SecP256r1MLKEM768",
              "apachectl configtest && systemctl reload apache2", _ENFORCE_EXIT),
    ]
    return where, pre, stages, ["mod_ssl has no variable for the negotiated group; confirm groups with openssl s_client or a scanner."]


def _haproxy() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["/etc/haproxy/haproxy.cfg (bind line of the TLS frontend)"]
    pre = ["HAProxy built against OpenSSL 3.5+ (`haproxy -vv | grep -i openssl`)."]
    stages = [
        Stage("observe", "Log what clients negotiate",
              "log-format \"%ci %sslv %sslc %{+Q}[capture.req.hdr(0)]\"\nhttp-request capture req.hdr(User-Agent) len 120",
              "grep -o 'TLSv1\\.[0-3] [A-Z0-9_-]*' /var/log/haproxy.log | sort | uniq -c", _OBSERVE_EXIT),
        Stage("hybrid", "Offer hybrid ML-KEM first, keep classical fallback",
              f"bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.2 curves X25519MLKEM768:X25519:P-256 ciphers {STRONG_TLS12}",
              "haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy", _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)",
              "bind :443 ssl crt /etc/haproxy/site.pem ssl-min-ver TLSv1.3 curves X25519MLKEM768:SecP256r1MLKEM768",
              "haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy", _ENFORCE_EXIT),
    ]
    return where, pre, stages, []


def _openssl() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = [("System OpenSSL config: Debian/Ubuntu /etc/ssl/openssl.cnf, RHEL /etc/pki/tls/openssl.cnf "
             "(RHEL: prefer `update-crypto-policies`)"), "Applies to services that use the system OpenSSL defaults."]
    pre = [("OpenSSL 3.5+ (`openssl version`). Its default group list already starts with X25519MLKEM768, so often the fix "
           "is: upgrade OpenSSL and remove old explicit group lists.")]
    stages = [
        Stage("observe", "Check what the service negotiates",
              "# no config change", "openssl s_client -connect HOST:PORT -tls1_3 </dev/null 2>/dev/null | grep -iE 'Protocol|group'",
              _OBSERVE_EXIT),
        Stage("hybrid", "System-wide hybrid default",
              "openssl_conf = openssl_init\n\n[openssl_init]\nssl_conf = ssl_sect\n\n[ssl_sect]\n"
              "system_default = system_default_sect\n\n[system_default_sect]\nMinProtocol = TLSv1.2\n"
              "Groups = X25519MLKEM768:X25519:prime256v1",
              "openssl s_client -connect HOST:PORT -groups X25519MLKEM768 </dev/null", _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)", "MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:SecP256r1MLKEM768",
              "restart the service, then re-run the s_client check", _ENFORCE_EXIT),
    ]
    return where, pre, stages, []


def _windows() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = [("Group Policy: Computer Configuration > Administrative Templates > Network > SSL Configuration Settings > "
             "ECC Curve Order (key-exchange groups) and SSL Cipher Suite Order (cipher suites)"),
             ("Registry behind the policy: HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002 "
             "(EccCurves REG_MULTI_SZ, Functions REG_SZ)"),
             "Or PowerShell TLS cmdlets (when no policy is set)"]
    pre = [("Schannel hybrid ML-KEM needs Windows Server 2025 (KB5099536) or Windows 11 24H2/25H2 (KB5089573) or later "
           "cumulative updates. Windows 10 / Server 2022 and older do not get it."),
           "It ships OFF by default and only works with TLS 1.3. IIS, RDP and .NET/Kestrel use Schannel; browsers do not."]
    stages = [
        Stage("observe", "See current groups and legacy clients",
              "Get-TlsEccCurve\nGet-TlsCipherSuite | Select-Object Name",
              "Review Schannel event logs / IIS logs for TLS 1.0-1.2 clients", _OBSERVE_EXIT),
        Stage("hybrid", "Enable hybrid ML-KEM first, keep classical fallback",
              'Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0\n'
              "# or GPO 'ECC Curve Order': X25519_MLKEM768, curve25519, NistP256, NistP384\n"
              'Disable-TlsCipherSuite -Name "TLS_RSA_WITH_3DES_EDE_CBC_SHA"   # repeat for each weak suite',
              "Get-TlsEccCurve   # X25519_MLKEM768 listed first; restart the service (or reboot) to be safe",
              _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)",
              "GPO 'ECC Curve Order': X25519_MLKEM768, SecP256r1_MLKEM768 (anything not listed is no longer offered)",
              "gpupdate /force, then test from an old and a new client", _ENFORCE_EXIT),
    ]
    notes = ["Group Policy overrides the PowerShell setting; if 'ECC Curve Order' is configured, edit it there.",
             ("Windows steps come from Microsoft's July 2026 release notes as reported by secondary sources: confirm against "
             "Microsoft Learn before production rollout.")]
    return where, pre, stages, notes


def _java() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["JVM options of the service (e.g. JAVA_OPTS / systemd unit / setenv.sh)",
             "or code: SSLParameters.setNamedGroups(...)"]
    pre = [("JDK 27+ (JEP 527) enables X25519MLKEM768 by default for javax.net.ssl, unless jdk.tls.namedGroups overrides it. "
           "Older JDKs need a provider such as Bouncy Castle or a TLS-terminating proxy in front.")]
    stages = [
        Stage("observe", "See what is negotiated", "-Djavax.net.debug=ssl:handshake   # temporarily, on a test instance",
              "grep -i 'named group' in the debug output", _OBSERVE_EXIT),
        Stage("hybrid", "Upgrade to JDK 27+ and keep a classical fallback",
              "-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1",
              "Remove any older jdk.tls.namedGroups override that omits X25519MLKEM768", _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)",
              "-Djdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768\n-Djdk.tls.server.protocols=TLSv1.3",
              "Restart and test old clients", _ENFORCE_EXIT),
    ]
    return where, pre, stages, []


def _openssh() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["/etc/ssh/sshd_config (server) and ~/.ssh/config or /etc/ssh/ssh_config (clients)"]
    pre = ["OpenSSH 9.9+ supports mlkem768x25519-sha256; OpenSSH 10.0+ uses it by default."]
    stages = [
        Stage("observe", "See what is negotiated", "LogLevel VERBOSE", "ssh -v HOST 2>&1 | grep 'kex: algorithm'", _OBSERVE_EXIT),
        Stage("hybrid", "Prefer PQC key exchange, keep fallback",
              "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256",
              "sshd -t && systemctl reload sshd", _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)", "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512",
              "sshd -t && systemctl reload sshd", _ENFORCE_EXIT),
    ]
    return where, pre, stages, []


def _strongswan() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["/etc/swanctl/swanctl.conf (connections.<name>.proposals and children.<name>.esp_proposals)"]
    pre = ["strongSwan 6.0+ (ML-KEM as an additional IKEv2 key exchange, RFC 9370). Both peers must support it."]
    stages = [
        Stage("observe", "Check peer support", "# list peers and their IKE versions / vendors", "swanctl --list-sas", _OBSERVE_EXIT),
        Stage("hybrid", "Add ML-KEM as additional key exchange",
              "proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\nesp_proposals = aes256gcm16-x25519-ke1_mlkem768",
              "swanctl --load-all && swanctl --list-sas", _HYBRID_EXIT),
        Stage("enforce", "Require it", "Remove proposals without ke1_mlkem768", "swanctl --load-all", _ENFORCE_EXIT),
    ]
    return where, pre, stages, ["Commercial VPN appliances: ask the vendor for their RFC 9370 / ML-KEM release."]


def _appliance() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["Vendor management console / firmware"]
    pre = ["A vendor release that supports TLS 1.3 hybrid ML-KEM (or IKEv2 + ML-KEM). Check the CISA PQC product-categories list."]
    stages = [
        Stage("observe", "Inventory clients and ask the vendor", "# no config change",
              "Get the vendor's PQC roadmap in writing (version and date)", _OBSERVE_EXIT),
        Stage("hybrid", "Upgrade firmware and enable the hybrid group", "# vendor-specific setting",
              "openssl s_client -connect HOST:443 -tls1_3 -groups X25519MLKEM768 </dev/null", _HYBRID_EXIT),
        Stage("enforce", "PQC-only (optional)", "# vendor-specific setting", "test old clients", _ENFORCE_EXIT),
    ]
    return where, pre, stages, ["If no release is planned, apply interim protection and budget replacement."]


def _wireguard() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["/etc/wireguard/<interface>.conf, one [Peer] section per peer (both ends)"]
    pre = [("Any WireGuard version: the PresharedKey option is part of the protocol. For automatic post-quantum PSK "
           "rotation, Rosenpass (Classic McEliece + ML-KEM) runs next to WireGuard.")]
    stages = [
        Stage("observe", "List peers and check which already use a PSK",
              "wg show <interface> preshared-keys", "Peers showing '(none)' have no post-quantum protection", _OBSERVE_EXIT),
        Stage("hybrid", "Add a random preshared key per peer (interim PQ protection)",
              "wg genpsk > peerA.psk            # 256-bit random, one per peer pair\n"
              "[Peer]\nPublicKey = <peer public key>\nPresharedKey = <contents of peerA.psk>",
              "wg show <interface> preshared-keys   # every peer shows a key",
              "Every peer has a unique PSK, distributed out-of-band, with a rotation owner."),
        Stage("enforce", "Automate rotation",
              "Run Rosenpass (or an equivalent PQ key exchange) to rotate PresharedKey automatically",
              "Check the PSK changes on schedule", "No static PSK older than the rotation period."),
    ]
    notes = [("The PSK is mixed into the WireGuard handshake, so recorded traffic stays safe even if X25519 is broken, as long as the "
             "PSK itself was never exposed. Record it in the inventory as key_exchange `X25519+PSK`.")]
    return where, pre, stages, notes


def _macsec() -> tuple[list[str], list[str], list[Stage], list[str]]:
    where = ["Switch / router MACsec policy (cipher suite, MKA key source)",
             "RADIUS server for 802.1X EAP-TLS (e.g. FreeRADIUS mods-available/eap, tls-config tls-common)",
             "Supplicants (wpa_supplicant / OS 802.1X settings)"]
    pre = ["Data protection is symmetric: use GCM-AES-256 or GCM-AES-XPN-256.",
           ("Static CAK (preshared, 256-bit) is already quantum-resistant; EAP-TLS-derived keys need EAP-TLS 1.3 (RFC 9190) "
           "with a hybrid ML-KEM group on the RADIUS server and supplicants (OpenSSL 3.5+ based, or vendor PQC release).")]
    stages = [
        Stage("observe", "Map how each link gets its keys",
              "# For each MACsec link: cipher suite, key source (static CAK vs 802.1X EAP-TLS), EAP-TLS version",
              "Switch 'show macsec' / MKA session output; RADIUS logs for TLS version", _OBSERVE_EXIT),
        Stage("hybrid", "Strong cipher + PQ-safe key source",
              "cipher suite: GCM-AES-XPN-256\n"
              '# 802.1X: FreeRADIUS eap { tls-config tls-common { tls_min_version = "1.2"  tls_max_version = "1.3" } }\n'
              "# and let OpenSSL 3.5+ offer X25519MLKEM768 (remove any ecdh_curve that lists only classical curves)\n"
              "# Interim for critical links that cannot do EAP-TLS 1.3 + ML-KEM: random 256-bit static CAK, rotated",
              "RADIUS debug (radiusd -X) shows TLS 1.3 and the negotiated group; MKA sessions up on GCM-AES-XPN-256",
              _HYBRID_EXIT),
        Stage("enforce", "EAP-TLS 1.3 only", 'tls_min_version = "1.3"   # after all supplicants support it',
              "Re-authenticate a sample of old and new endpoints", _ENFORCE_EXIT),
    ]
    notes = [("Check the switch vendor's PQC roadmap for MKA / EAP-TLS 1.3 with ML-KEM (several network vendors announce it "
             "for 2026); the exact FreeRADIUS settings depend on its version and OpenSSL build: verify on yours.")]
    return where, pre, stages, notes


_PLATFORMS = {"nginx": _nginx, "apache": _apache, "haproxy": _haproxy, "openssl": _openssl, "windows": _windows,
              "java": _java, "openssh": _openssh, "strongswan": _strongswan, "appliance": _appliance,
              "wireguard": _wireguard, "macsec": _macsec}

_DEFAULT_PLATFORM = {"ssh": "openssh", "vpn": "appliance", "iot": "appliance", "macsec": "macsec",
                     "network_device": "appliance"}


def needs_playbook(r: AssetRisk) -> bool:
    kex_open = any(c.role in (Role.KEY_EXCHANGE, Role.PROTOCOL) and not c.status.is_ready
                   and c.status != QuantumStatus.UNKNOWN for c in r.asset.components)
    return kex_open or any(i.severity == "high" for i in r.asset.tls_issues)


def build_playbook(r: AssetRisk) -> Playbook | None:
    a = r.asset
    if not needs_playbook(r) or a.type in ("database", "storage", "certificate", "pki", "code_signing"):
        return None
    wireguard = any(c.family == "WireGuard" for c in a.components)
    platform = a.platform or ("wireguard" if wireguard else None) or _DEFAULT_PLATFORM.get(a.type) or "openssl"
    builder = _PLATFORMS.get(platform, _appliance)
    where, pre, stages, notes = builder()
    stages = [stages[0], VISIBILITY_STAGE, *stages[1:]]
    notes = list(notes) + _COMMON_NOTES
    if not a.platform:
        notes.insert(0, f"No `platform` set for this system: showing {platform}. Add `platform:` to the inventory for exact steps.")
    for issue in a.tls_issues:
        if issue.severity == "high":
            notes.append(f"Fix first: {issue.detail} {issue.fix}")
    if a.type == "vpn" and platform in ("strongswan", "appliance"):
        notes.append("Interim option while ML-KEM is not available on both peers: mix a post-quantum preshared key (PPK, "
                     "RFC 8784) into IKEv2 if the VPN supports it; record it as key_exchange `<group>+PPK`.")
    if a.hardware_pqc_support == "no":
        notes.append("Inventory says this hardware cannot do PQC: see the hardware replacement plan in roadmap.md.")
    if a.legacy_clients:
        notes.append("Known legacy clients to handle in the observe stage: " + "; ".join(a.legacy_clients) + ".")
    return Playbook(a.id, a.name, platform, where, pre, stages, notes, a.legacy_clients)


def build_playbooks(risks: list[AssetRisk]) -> list[Playbook]:
    return [p for r in risks if (p := build_playbook(r))]


def playbooks_markdown(playbooks: list[Playbook], organization: str) -> str:
    lines = [f"# Remediation playbook: {organization}", "",
             ("Where to change the crypto on each system, in four stages: **observe** (find clients that would break), "
              "**visibility** (make sure security monitoring survives PQC), **hybrid** (offer X25519MLKEM768 first with a "
              "classical fallback), **enforce** (PQC-only, optional)."),
             "Systems are listed highest risk first. Test every change in staging before production.", ""]
    for p in playbooks:
        lines += [f"## {p.asset_name} (`{p.asset_id}`): {p.platform}", "", "**Where to change it**", ""]
        lines += [f"- {w}" for w in p.where]
        lines += ["", "**Prerequisites**", ""] + [f"- {x}" for x in p.prerequisites]
        for i, s in enumerate(p.stages, 1):
            lines += ["", f"**Stage {i}: {s.title}** (`{s.key}`)", "", "```", s.config, "```", "",
                      f"Verify: `{s.verify}`" if "\n" not in s.verify else "Verify:\n\n```\n" + s.verify + "\n```",
                      "", f"Move on when: {s.exit_when}"]
        if p.notes:
            lines += ["", "**Notes**", ""] + [f"- {n}" for n in p.notes]
        lines.append("")
    if not playbooks:
        lines.append("_No system needs a key-exchange change._")
    return "\n".join(lines) + "\n"
