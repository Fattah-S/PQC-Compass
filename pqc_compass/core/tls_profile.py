"""TLS configuration profile: offered protocol versions, cipher suites and key-exchange groups.

A system's TLS strength depends on *everything it is willing to negotiate*, not just
what a modern client happens to get. This module parses cipher-suite names (OpenSSL
or IANA style), flags weak configuration (cipher-suite hygiene) and turns the profile
into classifier components so it feeds the same risk score and roadmap.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .classifier import Classification, QuantumStatus, Role, classify

HYBRID_GROUPS = ("X25519MLKEM768", "SECP256R1MLKEM768", "SECP384R1MLKEM1024")


@dataclass(frozen=True)
class Suite:
    name: str
    kex: str          # ECDHE, DHE, RSA, PSK, TLS13 (negotiated separately via groups) ...
    auth: str
    cipher: str       # normalised for the classifier, e.g. AES-128-GCM, 3DES, RC4
    mac: str
    pfs: bool
    weaknesses: tuple[str, ...]


@dataclass(frozen=True)
class TlsIssue:
    severity: str     # high | medium | info
    code: str
    detail: str
    fix: str


@dataclass
class TlsProfile:
    versions: list[str] = field(default_factory=list)
    cipher_suites: list[str] = field(default_factory=list)
    groups: list[str] = field(default_factory=list)   # in server preference order when known
    source: str = "manual"
    # Web PKI hardening (None = not checked). HSTS header value ("" = header missing),
    # CAA records ([] = none published), number of Certificate Transparency SCTs, HPKP header seen.
    hsts: str | None = None
    caa: list[str] | None = None
    ct_scts: int | None = None
    hpkp: bool = False

    @property
    def suites(self) -> list[Suite]:
        return [parse_suite(s) for s in self.cipher_suites]

    def components(self) -> list[Classification]:
        """Classifier components derived from the profile (deduplicated by role + name)."""
        out: dict[tuple[Role, str], Classification] = {}

        def add(alg: str, role: Role) -> None:
            c = classify(alg, role)
            out.setdefault((role, c.name), c)

        for v in self.versions:
            add(v, Role.PROTOCOL)
        for g in self.groups:
            add(g, Role.KEY_EXCHANGE)
        for s in self.suites:
            if s.kex == "RSA":
                add("RSA-2048 key transport", Role.KEY_EXCHANGE)
            elif s.kex == "ECDH":
                add("ECDH static (no forward secrecy)", Role.KEY_EXCHANGE)
            elif s.kex == "DH":
                add("DH static (no forward secrecy)", Role.KEY_EXCHANGE)
            elif s.kex == "DHE" and not self.groups:
                add("DHE-2048", Role.KEY_EXCHANGE)
            elif s.kex == "ECDHE" and not self.groups:
                add("ECDHE-P256", Role.KEY_EXCHANGE)
            if s.cipher:
                add(s.cipher, Role.CIPHER)
        return list(out.values())

    def issues(self) -> list[TlsIssue]:
        issues: list[TlsIssue] = []
        norm_versions = {_norm_version(v) for v in self.versions}
        for v in ("SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1"):
            if v in norm_versions:
                issues.append(TlsIssue("high", "legacy-protocol", f"{v} is offered.",
                                       f"Disable {v}; allow only TLS 1.2 and TLS 1.3."))
        if norm_versions and "TLS 1.3" not in norm_versions:
            issues.append(TlsIssue("high", "no-tls13", "TLS 1.3 is not offered, so hybrid ML-KEM cannot be negotiated.",
                                   "Enable TLS 1.3 (required for US agencies by 2 Jan 2030)."))
        for s in self.suites:
            for w in s.weaknesses:
                sev = "medium" if w in ("no forward secrecy", "CBC mode with HMAC-SHA1") else "high"
                issues.append(TlsIssue(sev, "weak-suite", f"{s.name}: {w}.", "Remove it from the cipher-suite list."))
        groups = [g.upper().replace("_", "") for g in self.groups]
        if groups:
            hybrid = [g for g in groups if g in HYBRID_GROUPS or "MLKEM" in g]
            if not hybrid:
                issues.append(TlsIssue("high", "no-pqc-group", "No hybrid ML-KEM key-exchange group is offered.",
                                       "Offer X25519MLKEM768 first, with X25519 as fallback (see remediation playbook)."))
            elif groups[0] not in hybrid and self.source != "probe":
                issues.append(TlsIssue("medium", "pqc-not-preferred", f"Hybrid group offered but {self.groups[0]} is preferred.",
                                       "Put X25519MLKEM768 first in the group list."))
            if hybrid and len(hybrid) == len(groups):
                issues.append(TlsIssue("info", "pqc-only", "Only ML-KEM groups are offered (enforced).",
                                       "Confirm no legacy clients still need classical X25519 / P-256."))
            elif hybrid:
                classical = [g for g in self.groups if g.upper().replace("_", "") not in hybrid]
                issues.append(TlsIssue(
                    "info", "classical-fallback",
                    f"Classical groups are still accepted ({', '.join(classical)}): clients that do not offer ML-KEM "
                    "get a classical-only key exchange (exposed to harvest-now-decrypt-later). TLS 1.3 signs the "
                    "handshake, so an attacker cannot force this downgrade today; once a quantum computer can forge the "
                    "certificate's RSA/ECDSA signature, accepting classical groups allows an active downgrade.",
                    "After the hybrid stage, when the observe logs show no legacy clients, remove classical groups "
                    "(enforce stage) and move the certificate to ML-DSA."))
        if norm_versions & {"TLS 1.0", "TLS 1.1", "SSLv3"} and "TLS 1.3" in norm_versions:
            issues.append(TlsIssue("medium", "version-downgrade",
                                   "Old protocol versions are accepted next to TLS 1.3, so clients can be pushed down "
                                   "to weak versions by failed-handshake fallback.",
                                   "Disable TLS 1.0/1.1; until then make sure TLS_FALLBACK_SCSV (RFC 7507) is honoured."))
        issues += self.web_pki_issues()
        return issues

    def web_pki_issues(self) -> list[TlsIssue]:
        """HSTS, CAA, Certificate Transparency: prevention and detection around the certificate and protocol."""
        out: list[TlsIssue] = []
        if self.hsts is not None:
            h = self.hsts.lower()
            m = re.search(r"max-age\s*=\s*\"?(\d+)", h)
            if not h.strip():
                out.append(TlsIssue("medium", "no-hsts", "No HSTS header: a first visit over http:// can be "
                                    "downgraded or stripped to plain HTTP.",
                                    "Send Strict-Transport-Security: max-age=31536000; includeSubDomains "
                                    "(add preload once every subdomain is HTTPS)."))
            elif not m or int(m.group(1)) < 15552000:
                out.append(TlsIssue("medium", "hsts-weak", f"HSTS max-age is too short ({self.hsts}).",
                                    "Use max-age of at least 6 months, ideally 31536000 (1 year)."))
            elif "includesubdomains" not in h:
                out.append(TlsIssue("info", "hsts-no-subdomains", "HSTS does not cover subdomains.",
                                    "Add includeSubDomains once all subdomains serve HTTPS; then consider preload."))
        if self.caa is not None and not self.caa:
            out.append(TlsIssue("medium", "no-caa", "No CAA DNS record: any public CA may issue certificates for "
                                "this domain.",
                                'Publish CAA records naming only your CAs, e.g. `0 issue "your-ca.example"` and '
                                '`0 iodef "mailto:security@your-domain"`.'))
        if self.ct_scts == 0:
            out.append(TlsIssue("medium", "no-ct", "The certificate carries no Certificate Transparency SCTs: browsers "
                                "may reject it and mis-issuance is harder to detect.",
                                "Use a publicly trusted CA that logs to CT, and monitor CT logs (e.g. crt.sh) for your "
                                "domains."))
        if self.hpkp:
            out.append(TlsIssue("medium", "hpkp-obsolete", "HPKP (Public-Key-Pins) header is sent. HPKP is deprecated "
                                "and removed from browsers; pins can lock users out during a certificate or PQC "
                                "algorithm change.",
                                "Remove the Public-Key-Pins header; rely on CAA + Certificate Transparency monitoring."))
        return out


INSPECTION_MODES = ("none", "inline", "passive")


def inspection_issues(insp: dict | None) -> list[TlsIssue]:
    """TLS inspection in front of a system: does it see the traffic, and will it survive (not strip) ML-KEM?

    ``tls_inspection: {mode: none|inline|passive, pqc_support: yes|update|no|unknown, decrypt_mirror: bool}``
    """
    if not insp:
        return []
    mode = insp.get("mode", "none")
    pqc = insp.get("pqc_support", "unknown")
    mirror = bool(insp.get("decrypt_mirror"))
    out: list[TlsIssue] = []
    if mode == "none":
        out.append(TlsIssue("info", "no-inspection", "No TLS inspection: the IPS, antivirus and application-control "
                            "features of the firewall do not see this encrypted traffic.",
                            "Where policy and law allow, inspect with an inline device that supports ML-KEM, or log at "
                            "the TLS termination point and on endpoints (EDR) instead."))
    elif mode == "passive":
        out.append(TlsIssue("medium", "passive-decryption", "Inspection relies on passive decryption with the server "
                            "key: it already fails with ECDHE (forward secrecy) and cannot work with ML-KEM.",
                            "Move to an inline inspection device that supports ML-KEM and, if IDS/NDR tools need the "
                            "cleartext, feed them through its decrypt mirror port."))
    elif mode == "inline":
        if pqc in ("no", "update"):
            out.append(TlsIssue("high" if pqc == "no" else "medium", "inspection-strips-pqc",
                                "The inline TLS inspection device does not negotiate ML-KEM"
                                + (" without a firmware update" if pqc == "update" else "")
                                + ": it will downgrade connections to classical key exchange (or break hybrid handshakes).",
                                "Get the vendor's ML-KEM release (both client and server side) before the hybrid stage; "
                                "until then, bypass inspection for PQC-enabled destinations only with SOC sign-off."))
        elif pqc == "unknown":
            out.append(TlsIssue("medium", "inspection-pqc-unknown", "ML-KEM support of the inline TLS inspection "
                                "device is unknown.", "Ask the vendor and test a hybrid handshake through it in staging."))
        if not mirror:
            out.append(TlsIssue("info", "no-decrypt-mirror", "Decrypted traffic is not mirrored to IDS/NDR tools.",
                                "If passive security tools need cleartext, enable the inspection device's decrypt "
                                "mirror port instead of giving them server private keys."))
    return out


def _norm_version(v: str) -> str:
    n = v.upper().replace("V", "").replace("_", ".").replace(" ", "")
    m = re.search(r"TLS1\.?([0-3])", n)
    if m:
        return f"TLS 1.{m.group(1)}"
    if "SSL3" in n:
        return "SSLv3"
    if "SSL2" in n:
        return "SSLv2"
    return v


_CIPHER_PATTERNS = (
    (r"NULL", "NULL"), (r"RC4", "RC4"), (r"3DES|DES-CBC3|DES_EDE", "3DES"), (r"(^|[-_])DES([-_]|$)", "DES"),
    (r"RC2", "RC2"), (r"IDEA", "IDEA"), (r"SEED", "SEED"),
    (r"AES[-_]?256[-_]GCM|AES256-GCM", "AES-256-GCM"), (r"AES[-_]?128[-_]GCM|AES128-GCM", "AES-128-GCM"),
    (r"AES[-_]?256[-_]CCM|AES256-CCM", "AES-256-CCM"), (r"AES[-_]?128[-_]CCM|AES128-CCM", "AES-128-CCM"),
    (r"CHACHA20", "ChaCha20-Poly1305"),
    (r"AES[-_]?256", "AES-256-CBC"), (r"AES[-_]?128", "AES-128-CBC"),
    (r"CAMELLIA[-_]?256", "CAMELLIA-256"), (r"CAMELLIA[-_]?128", "CAMELLIA-128"), (r"ARIA", "ARIA"),
)


def parse_suite(name: str) -> Suite:
    """Parse an OpenSSL (``ECDHE-RSA-AES128-GCM-SHA256``) or IANA (``TLS_ECDHE_RSA_WITH_...``) suite name."""
    n = name.strip().upper()
    tls13 = bool(re.fullmatch(r"TLS_(AES_\d+_GCM|AES_128_CCM(_8)?|CHACHA20_POLY1305)_SHA\d+", n))
    if tls13:
        kex, auth = "TLS13", "cert"
    else:
        head = n.split("_WITH_")[0] if "_WITH_" in n else n
        if re.search(r"ECDHE|EECDH|AECDH", head):
            kex = "ECDHE"
        elif re.search(r"DHE|EDH|^ADH", head) and "ECDH" not in head:
            kex = "DHE"
        elif re.search(r"ECDH", head):
            kex = "ECDH"   # static ECDH, no forward secrecy
        elif re.search(r"(^|[-_])DH([-_]|$)", head):
            kex = "DH"
        elif "PSK" in head:
            kex = "PSK"
        else:
            kex = "RSA"
        auth = "ECDSA" if "ECDSA" in head else "anon" if re.search(r"ANON|ADH|AECDH|-NULL-", head) else "RSA"
    cipher = next((c for pat, c in _CIPHER_PATTERNS if re.search(pat, n)), "")
    mac = "AEAD" if any(x in cipher for x in ("GCM", "CCM", "ChaCha")) else (
        "SHA1" if re.search(r"(SHA|SHA1)$", n) else "SHA384" if n.endswith("SHA384") else "SHA256" if n.endswith("SHA256")
        else "MD5" if n.endswith("MD5") else "")
    pfs = kex in ("ECDHE", "DHE", "TLS13")
    w: list[str] = []
    if "EXP" in n:
        w.append("export-grade cipher")
    if cipher in ("NULL", "RC4", "3DES", "DES", "RC2", "IDEA") or not cipher:
        w.append(f"insecure cipher {cipher or 'unknown'}")
    if auth == "anon":
        w.append("anonymous key exchange (no authentication)")
    if mac == "MD5":
        w.append("MD5 MAC")
    if not pfs and kex != "PSK":
        w.append("no forward secrecy")
    if mac == "SHA1" and "CBC" in cipher:
        w.append("CBC mode with HMAC-SHA1")
    return Suite(name, kex, auth, cipher, mac, pfs, tuple(w))


def parse_profile(data: dict | None) -> TlsProfile | None:
    if not data:
        return None

    def lst(key: str) -> list[str]:
        v = data.get(key) or []
        return [str(x) for x in (v if isinstance(v, list) else [v])]

    caa = data.get("caa")
    ct = data.get("ct_scts")
    return TlsProfile(versions=lst("versions"), cipher_suites=lst("cipher_suites"), groups=lst("groups"),
                      source=str(data.get("source", "manual")),
                      hsts=None if data.get("hsts") is None else ("" if data["hsts"] is False else str(data["hsts"])),
                      caa=None if caa is None else lst("caa"), ct_scts=None if ct is None else int(ct),
                      hpkp=bool(data.get("hpkp", False)))


def ready_share(profile: TlsProfile) -> float:
    comps = profile.components()
    return sum(c.status in (QuantumStatus.RESISTANT, QuantumStatus.HYBRID) for c in comps) / len(comps) if comps else 0.0
