"""Rule-based quantum-vulnerability classifier.

This module is the *ground truth* of PQC-Compass: deterministic rules only.
Every classification is derived from a static rule table that cites the
standard it comes from (NIST IR 8547 final, FIPS 203/204/205, SP 800-208,
SP 800-131A). If an algorithm string cannot be matched, it is reported as
UNKNOWN so a human reviews it, instead of being guessed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class QuantumStatus(str, Enum):
    """How an algorithm stands against a cryptographically relevant quantum computer."""

    BROKEN = "broken"          # already insecure today, quantum or not (MD5, SHA-1, RC4, 3DES, RSA-1024, TLS 1.0)
    VULNERABLE = "vulnerable"  # secure today, broken by Shor's algorithm (RSA, ECC, DH)
    HYBRID = "hybrid"          # classical + PQC combined (e.g. X25519MLKEM768)
    RESISTANT = "resistant"    # quantum-resistant (ML-KEM, ML-DSA, SLH-DSA, AES-256, SHA-384 ...)
    UNKNOWN = "unknown"        # not recognised: needs human review

    @property
    def is_ready(self) -> bool:
        return self in (QuantumStatus.RESISTANT, QuantumStatus.HYBRID)


class Role(str, Enum):
    """The job an algorithm does inside a system. Drives risk and roadmap phase."""

    PROTOCOL = "protocol"
    KEY_EXCHANGE = "key_exchange"
    SIGNATURE = "signature"
    CIPHER = "cipher"
    HASH = "hash"
    MAC = "mac"


#: Roles whose compromise exposes *confidentiality* -> harvest-now-decrypt-later applies.
CONFIDENTIALITY_ROLES = {Role.KEY_EXCHANGE, Role.CIPHER, Role.PROTOCOL}


@dataclass(frozen=True)
class Classification:
    raw: str
    role: Role
    name: str                      # normalised display name, e.g. "RSA-2048"
    family: str                    # e.g. "RSA", "ECDH", "ML-KEM", "AES"
    primitive: str                 # CycloneDX primitive: kem, signature, key-agree, pke, ae, block-cipher, hash, mac, other
    status: QuantumStatus
    nist_quantum_level: int        # CycloneDX nistQuantumSecurityLevel (0 = not quantum-safe)
    reason: str
    recommendation: str
    references: tuple[str, ...] = field(default_factory=tuple)
    parameter: str | None = None   # key size / parameter set identifier
    curve: str | None = None


REF_IR8547 = "NIST IR 8547 (final, Oct 2026): quantum-vulnerable public-key algorithms deprecated after 2030, disallowed after 2035"
REF_FIPS203 = "FIPS 203 (ML-KEM)"
REF_FIPS204 = "FIPS 204 (ML-DSA)"
REF_FIPS205 = "FIPS 205 (SLH-DSA)"
REF_SP800208 = "NIST SP 800-208 (LMS / XMSS stateful hash-based signatures)"
REF_SP800131A = "NIST SP 800-131A (transitioning cryptographic algorithms and key lengths)"
REF_SP80052 = "NIST SP 800-52 Rev.2 / OMB M-26-15 (TLS 1.3 required by 2 Jan 2030)"

_KEX_REC = ("Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 "
            "(FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers.")
_SIG_REC = ("Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS "
            "(SP 800-208) for long-lived roots and firmware signing.")


def _num(text: str) -> int | None:
    m = re.search(r"(\d{3,5})", text)
    return int(m.group(1)) if m else None


def _norm(text: str) -> str:
    return re.sub(r"[\s_]+", "-", text.strip().upper())


# --------------------------------------------------------------------------------------
# Individual rule functions. Each returns a Classification or None (no match).
# Order matters: PQC & hybrid are matched before classical families.
# --------------------------------------------------------------------------------------

REF_RFC8784 = "RFC 8784 (mixing post-quantum preshared keys into IKEv2)"
_PSK = r"PSK|PPK|PRE-?SHARED|STATIC-?CAK"


def _pqc(raw: str, n: str, role: Role) -> Classification | None:
    if re.search(r"(X25519|X448|ECDHE?|DHE?|MODP|P-?256|P-?384)[-+/A-Z0-9]*(\+|-|WITH-)(" + _PSK + ")", n):
        return Classification(raw, role, raw.strip(), "PSK-hybrid", "key-agree", QuantumStatus.HYBRID, 5,
                              "Classical key exchange mixed with a post-quantum preshared key: stays confidential if the "
                              "PSK is high-entropy and never recorded.",
                              "Good interim protection. Rotate PSKs, keep them out of tickets/configs in clear, and move "
                              "to ML-KEM key exchange when both ends support it.", (REF_RFC8784,))
    if re.search(r"\bSIKE|\bSIDH|SIKEP\d+", n):
        return Classification(raw, role, raw.strip(), "SIKE", "kem", QuantumStatus.BROKEN, 0,
                              "Isogeny-based PQC candidate broken in 2022 by a classical key-recovery attack "
                              "(Castryck-Decru): a laptop recovers the key in hours.",
                              "Remove now. Use ML-KEM-768 (FIPS 203), hybrid X25519MLKEM768 during transition.",
                              (REF_FIPS203, "Castryck & Decru, An efficient key recovery attack on SIDH, 2022"))
    if re.search(r"RAINBOW", n):
        return Classification(raw, role, raw.strip(), "Rainbow", "signature", QuantumStatus.BROKEN, 0,
                              "Multivariate PQC signature broken in 2022 (Beullens): keys recovered in a weekend on a laptop.",
                              "Remove now. Use ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205).",
                              (REF_FIPS204, "Beullens, Breaking Rainbow takes a weekend on a laptop, 2022"))
    if re.search(r"SNTRUP\d*.*X25519|X25519.*SNTRUP", n):
        return Classification(raw, role, raw.strip(), "NTRU Prime", "kem", QuantumStatus.HYBRID, 1,
                              "Hybrid Streamlined NTRU Prime + X25519 (OpenSSH default 9.0-9.8): stays secure if either part "
                              "holds. NTRU Prime is not a NIST standard.",
                              "Keep for now; prefer mlkem768x25519-sha256 (OpenSSH 9.9+, NIST-standardised ML-KEM).",
                              ("OpenSSH 9.0 / 9.9 release notes",))
    m = re.search(r"(CLASSIC-?)?MCELIECE-?(\d{6,7})?", n)
    if m:
        p = m.group(2) or "6688128"
        lvl = 1 if p.startswith("348") else 3 if p.startswith("460") else 5
        return Classification(raw, role, f"Classic-McEliece-{p}", "Classic McEliece", "kem", QuantumStatus.RESISTANT, lvl,
                              "Code-based KEM with decades of cryptanalysis; not a NIST FIPS (ISO standardisation in "
                              "progress); very large public keys (hundreds of KB to ~1 MB).",
                              "Acceptable where key size is not a problem (static keys, backups); ML-KEM remains the default.",
                              (REF_IR8547,), parameter=p)
    if re.search(r"FRODO", n):
        return Classification(raw, role, raw.strip(), "FrodoKEM", "kem", QuantumStatus.RESISTANT, 3,
                              "Conservative unstructured-lattice KEM; not a NIST FIPS (ISO standardisation in progress).",
                              "Acceptable where policy requires it; ML-KEM remains the default.", (REF_IR8547,))
    hybrid = re.search(r"(X25519|X448|P-?256|P-?384|SECP\d+R1).*(ML-?KEM|MLKEM|KYBER)|(ML-?KEM|MLKEM|KYBER).*(X25519|X448|P-?256|P-?384)", n)
    if hybrid:
        return Classification(raw, role, raw.strip(), "ML-KEM", "kem", QuantumStatus.HYBRID, 3,
                              "Hybrid key establishment: stays secure if either the classical or the PQC part holds.",
                              "Keep. Target pure ML-KEM once policy and interoperability allow.",
                              (REF_FIPS203, "IETF draft-ietf-tls-ecdhe-mlkem"))
    m = re.search(r"(ML-?KEM|MLKEM|KYBER)-?(512|768|1024)?", n)
    if m:
        p = m.group(2) or "768"
        lvl = {"512": 1, "768": 3, "1024": 5}[p]
        return Classification(raw, role, f"ML-KEM-{p}", "ML-KEM", "kem", QuantumStatus.RESISTANT, lvl,
                              "NIST-standardised post-quantum KEM.", "Keep. ML-KEM-768 is the NIST default; CNSA 2.0 requires ML-KEM-1024.",
                              (REF_FIPS203,), parameter=p)
    m = re.search(r"(ML-?DSA|DILITHIUM)-?(44|65|87|2|3|5)?", n)
    if m:
        p = {"2": "44", "3": "65", "5": "87"}.get(m.group(2) or "65", m.group(2) or "65")
        lvl = {"44": 2, "65": 3, "87": 5}[p]
        return Classification(raw, role, f"ML-DSA-{p}", "ML-DSA", "signature", QuantumStatus.RESISTANT, lvl,
                              "NIST-standardised post-quantum signature.", "Keep.", (REF_FIPS204,), parameter=p)
    m = re.search(r"(SLH-?DSA|SPHINCS\+?)[-A-Z]*?(128|192|256)?", n)
    if m:
        p = m.group(2) or "128"
        lvl = {"128": 1, "192": 3, "256": 5}[p]
        return Classification(raw, role, raw.strip().upper(), "SLH-DSA", "signature", QuantumStatus.RESISTANT, lvl,
                              "NIST-standardised stateless hash-based signature.", "Keep. Good fit for long-lived roots of trust.",
                              (REF_FIPS205,), parameter=p)
    if re.search(r"FN-?DSA|FALCON", n):
        return Classification(raw, role, "FN-DSA", "FN-DSA", "signature", QuantumStatus.RESISTANT, 1,
                              "Lattice signature selected by NIST; FIPS still being finalised.",
                              "Usable for pilots; confirm FIPS status before production.", (REF_IR8547,))
    if re.search(r"\bHQC", n):
        return Classification(raw, role, "HQC", "HQC", "kem", QuantumStatus.RESISTANT, 1,
                              "Backup PQC KEM selected by NIST (March 2025); FIPS in development.",
                              "Usable for pilots; ML-KEM remains the primary choice.", (REF_IR8547,))
    if re.search(r"\b(LMS|HSS|XMSS)", n):
        return Classification(raw, role, raw.strip().upper(), "LMS/XMSS", "signature", QuantumStatus.RESISTANT, 5,
                              "Stateful hash-based signature approved for firmware/code signing.",
                              "Keep. Make sure signing state is managed (never reuse a one-time key).", (REF_SP800208,))
    return None


def _protocol(raw: str, n: str, role: Role) -> Classification | None:
    if re.search(r"EAP-?TLS", n):
        v = "1.3" if re.search(r"1\.?3", n) else "1.2"
        if v == "1.3":
            return Classification(raw, role, "EAP-TLS 1.3", "EAP-TLS", "other", QuantumStatus.RESISTANT, 0,
                                  "EAP-TLS 1.3 (RFC 9190) can negotiate hybrid ML-KEM; safety depends on the RADIUS server's groups.",
                                  "Keep; enable X25519MLKEM768 on the RADIUS server and supplicants.", ("RFC 9190",), parameter="1.3")
        return Classification(raw, role, "EAP-TLS 1.2", "EAP-TLS", "other", QuantumStatus.VULNERABLE, 0,
                              "EAP-TLS over TLS 1.2 cannot negotiate hybrid ML-KEM, so MACsec/802.1X keys derived from it are exposed.",
                              "Move RADIUS and supplicants to EAP-TLS 1.3 (RFC 9190) with X25519MLKEM768.", ("RFC 9190",),
                              parameter="1.2")
    if re.search(r"SSL-?V?[23]|SSL[23]", n):
        return Classification(raw, role, raw.strip(), "SSL", "other", QuantumStatus.BROKEN, 0,
                              "SSL 2.0/3.0 are broken today.", "Disable immediately; move to TLS 1.3.", (REF_SP80052,))
    m = re.search(r"TLS-?V?(1)\.?([0-3])", n)
    if m:
        minor = m.group(2)
        name = f"TLS 1.{minor}"
        if minor in ("0", "1"):
            return Classification(raw, role, name, "TLS", "other", QuantumStatus.BROKEN, 0,
                                  f"{name} is deprecated (RFC 8996).", "Disable; move to TLS 1.3.", (REF_SP80052,), parameter=f"1.{minor}")
        if minor == "2":
            return Classification(raw, role, name, "TLS", "other", QuantumStatus.VULNERABLE, 0,
                                  "TLS 1.2 cannot negotiate the standard hybrid PQC key exchange.",
                                  "Upgrade to TLS 1.3 so hybrid ML-KEM groups can be enabled (required for US agencies by 2 Jan 2030).",
                                  (REF_SP80052,), parameter="1.2")
        return Classification(raw, role, name, "TLS", "other", QuantumStatus.RESISTANT, 0,
                              "TLS 1.3 supports hybrid PQC key exchange (quantum safety depends on the negotiated group).",
                              "Keep; make sure a hybrid ML-KEM group is enabled and preferred.", (REF_SP80052,), parameter="1.3")
    m = re.search(r"IKE-?V?([12])", n)
    if m:
        v = m.group(1)
        if v == "1":
            return Classification(raw, role, "IKEv1", "IKE", "other", QuantumStatus.BROKEN, 0,
                                  "IKEv1 is deprecated (RFC 9395).", "Move to IKEv2 with ML-KEM (RFC 9370 multiple key exchanges).", ())
        return Classification(raw, role, "IKEv2", "IKE", "other", QuantumStatus.RESISTANT, 0,
                              "IKEv2 supports additional PQC key exchanges (RFC 9370).",
                              "Keep; enable an ML-KEM additional key exchange.", ("RFC 9370",))
    if re.search(r"^SSH(-?V?2(\.0)?)?$", n):  # the protocol, not host-key names such as ssh-ed25519
        return Classification(raw, role, "SSH", "SSH", "other", QuantumStatus.RESISTANT, 0,
                              "SSH protocol itself is fine; quantum safety depends on the key exchange.",
                              "Use mlkem768x25519-sha256 or sntrup761x25519-sha512 key exchange (OpenSSH 9.9+).", ())
    if re.search(r"MACSEC|MKA", n):
        return Classification(raw, role, "MACsec", "MACsec", "other", QuantumStatus.RESISTANT, 0,
                              "MACsec data protection is symmetric (GCM-AES); quantum safety depends on how the CAK is "
                              "obtained (static PSK vs EAP-TLS).",
                              "Use GCM-AES-256 / GCM-AES-XPN-256; with 802.1X use EAP-TLS 1.3 + ML-KEM.", ("IEEE 802.1AE",))
    if re.search(r"WIREGUARD", n):
        return Classification(raw, role, "WireGuard", "WireGuard", "other", QuantumStatus.VULNERABLE, 0,
                              "WireGuard uses X25519 only; a pre-shared key is needed for quantum resistance.",
                              "Add a PQC-derived pre-shared key (e.g. Rosenpass) or move to a PQC-capable VPN.", ())
    return None


def _classical_public_key(raw: str, n: str, role: Role) -> Classification | None:
    if re.search(r"ED25519|ED448|EDDSA", n):
        curve = "Ed448" if "448" in n else "Ed25519"
        return Classification(raw, role, curve, "EdDSA", "signature", QuantumStatus.VULNERABLE, 0,
                              "EdDSA (elliptic curve) is broken by Shor's algorithm.", _SIG_REC, (REF_IR8547,), curve=curve)
    if re.search(r"X25519|X448|CURVE25519", n):
        curve = "x448" if "448" in n else "x25519"
        return Classification(raw, role, curve.upper(), "ECDH", "key-agree", QuantumStatus.VULNERABLE, 0,
                              "Elliptic-curve key agreement is broken by Shor's algorithm (harvest-now-decrypt-later risk).",
                              _KEX_REC, (REF_IR8547,), curve=curve)
    if re.search(r"ECDSA", n):
        curve = _curve(n)
        return Classification(raw, role, f"ECDSA-{curve}" if curve else "ECDSA", "ECDSA", "signature", QuantumStatus.VULNERABLE, 0,
                              "ECDSA is broken by Shor's algorithm.", _SIG_REC, (REF_IR8547,), curve=curve)
    if re.search(r"ECDHE?|ECMQV|^EC-|SECP|P-?256|P-?384|P-?521|PRIME256", n):
        curve = _curve(n)
        return Classification(raw, role, f"ECDH-{curve}" if curve else "ECDH", "ECDH", "key-agree", QuantumStatus.VULNERABLE, 0,
                              "Elliptic-curve key agreement is broken by Shor's algorithm (harvest-now-decrypt-later risk).",
                              _KEX_REC, (REF_IR8547,), curve=curve)
    if re.search(r"^SSH-RSA$|SSH-RSA-CERT", n):
        return Classification(raw, role, "ssh-rsa (RSA/SHA-1)", "RSA", "signature", QuantumStatus.BROKEN, 0,
                              "ssh-rsa signs with SHA-1, which is broken for signatures (disabled by default since "
                              "OpenSSH 8.8); RSA itself is also broken by Shor's algorithm.",
                              "Remove ssh-rsa; use rsa-sha2-512 or ssh-ed25519 now and plan ML-DSA host keys. " + _SIG_REC,
                              (REF_SP800131A, REF_IR8547))
    if re.search(r"\bDSA|SSH-DSS", n):
        return Classification(raw, role, "DSA", "DSA", "signature", QuantumStatus.BROKEN, 0,
                              "DSA is no longer approved for signature generation (FIPS 186-5).", _SIG_REC, (REF_SP800131A,))
    if re.search(r"\bDHE?\b|DIFFIE|FFDHE|MODP|^DH-?\d", n):
        g = re.search(r"GROUP(\d+)", n)  # SSH names: diffie-hellman-group14-sha256 is the 2048-bit MODP group 14
        bits = ({1: 1024, 2: 1024, 5: 1536, 14: 2048, 15: 3072, 16: 4096, 17: 6144, 18: 8192}.get(int(g.group(1)), 2048)
                if g else 2048 if "EXCHANGE" in n else _num(n) or 2048)
        status = QuantumStatus.BROKEN if bits < 2048 else QuantumStatus.VULNERABLE
        return Classification(raw, role, f"DH-{bits}", "FFDH", "key-agree", status, 0,
                              "Finite-field Diffie-Hellman is broken by Shor's algorithm" + (" and too short today." if bits < 2048 else "."),
                              _KEX_REC, (REF_IR8547,), parameter=str(bits))
    if re.search(r"RSA", n):
        m = re.search(r"RSA[-A-Z]*?(\d{3,5})", n)
        bits = int(m.group(1)) if m else 2048
        prim = "signature" if role == Role.SIGNATURE else "pke"
        if bits < 2048:
            return Classification(raw, role, f"RSA-{bits}", "RSA", prim, QuantumStatus.BROKEN, 0,
                                  f"RSA-{bits} is below the 112-bit classical minimum.",
                                  "Replace now. " + (_SIG_REC if role == Role.SIGNATURE else _KEX_REC),
                                  (REF_SP800131A, REF_IR8547), parameter=str(bits))
        return Classification(raw, role, f"RSA-{bits}", "RSA", prim, QuantumStatus.VULNERABLE, 0,
                              "RSA is broken by Shor's algorithm at any key size.",
                              _SIG_REC if role == Role.SIGNATURE else _KEX_REC, (REF_IR8547,), parameter=str(bits))
    return None


def _curve(n: str) -> str | None:
    for pat, name in ((r"P-?256|SECP256R1|PRIME256V1", "P-256"), (r"P-?384|SECP384R1", "P-384"),
                      (r"P-?521|SECP521R1", "P-521"), (r"SECP256K1", "secp256k1"), (r"BRAINPOOL", "brainpool")):
        if re.search(pat, n):
            return name
    return None


def _psk(raw: str, n: str, role: Role) -> Classification | None:
    if not re.search(_PSK, n):
        return None
    m = re.search(r"(\d{2,4})", n)
    bits = int(m.group(1)) if m else None
    if bits is not None and bits < 128:
        return Classification(raw, role, raw.strip(), "PSK", "other", QuantumStatus.BROKEN, 0,
                              "Preshared key too short.", "Use a random key of at least 256 bits.", (REF_RFC8784,))
    return Classification(raw, role, raw.strip(), "PSK", "other", QuantumStatus.RESISTANT, 5,
                          "Symmetric preshared key: not broken by Shor's algorithm if it is random (256-bit) and never recorded.",
                          "Keep as interim protection; make sure it is random 256-bit, rotated, and not reused across peers.",
                          (REF_RFC8784,), parameter=str(bits) if bits else None)


def _symmetric(raw: str, n: str, role: Role) -> Classification | None:
    m = re.search(r"GCM-AES-(XPN-)?(128|256)", n)
    if m:  # MACsec cipher suites (IEEE 802.1AE)
        bits = m.group(2)
        return Classification(raw, role, raw.strip().upper(), "AES", "ae", QuantumStatus.RESISTANT, 5 if bits == "256" else 1,
                              f"MACsec AES-{bits}-GCM cipher suite.",
                              "Keep." if bits == "256" else "Acceptable; CNSA 2.0 and long-lived data call for GCM-AES-XPN-256.",
                              ("IEEE 802.1AE",), parameter=bits)
    if re.search(r"RC4|ARCFOUR|\bDES\b|3DES|TDES|TRIPLE-?DES|DES-?EDE|RC2|BLOWFISH|\bNULL\b", n):
        return Classification(raw, role, raw.strip().upper(), "legacy-cipher", "block-cipher", QuantumStatus.BROKEN, 0,
                              "Legacy cipher, insecure today.", "Replace with AES-256-GCM or ChaCha20-Poly1305.", (REF_SP800131A,))
    m = re.search(r"AES-?(128|192|256)?(-?(GCM|CCM|CBC|CTR|XTS|ECB|KW|SIV))?", n)
    if m:
        bits = m.group(1) or "128"
        mode = m.group(3)
        name = f"AES-{bits}" + (f"-{mode}" if mode else "")
        lvl = {"128": 1, "192": 3, "256": 5}[bits]
        prim = "ae" if mode in ("GCM", "CCM", "SIV") else "block-cipher"
        if mode == "ECB":
            return Classification(raw, role, name, "AES", prim, QuantumStatus.BROKEN, lvl,
                                  "ECB mode leaks plaintext patterns.", "Use AES-256-GCM.", (REF_SP800131A,), parameter=bits)
        if bits == "128":
            return Classification(raw, role, name, "AES", prim, QuantumStatus.RESISTANT, lvl,
                                  "AES-128 stays approved; Grover's algorithm only halves the effective strength.",
                                  "Acceptable. Prefer AES-256 for data that must stay secret for 10+ years or for CNSA 2.0.",
                                  (REF_IR8547,), parameter=bits)
        return Classification(raw, role, name, "AES", prim, QuantumStatus.RESISTANT, lvl,
                              f"AES-{bits} is considered quantum-resistant.", "Keep.", (REF_IR8547,), parameter=bits)
    if re.search(r"CHACHA20", n):
        return Classification(raw, role, "ChaCha20-Poly1305", "ChaCha20", "ae", QuantumStatus.RESISTANT, 5,
                              "256-bit symmetric cipher, quantum-resistant.", "Keep.", ())
    if re.search(r"ASCON", n):
        return Classification(raw, role, "Ascon", "Ascon", "ae", QuantumStatus.RESISTANT, 1,
                              "Lightweight AEAD approved in NIST SP 800-232.", "Keep.", ("NIST SP 800-232",))
    if re.search(r"CAMELLIA|ARIA|SM4", n):
        return Classification(raw, role, raw.strip().upper(), "block-cipher", "block-cipher", QuantumStatus.RESISTANT, 1,
                              "Modern block cipher; not NIST-approved but not quantum-broken.",
                              "Acceptable outside FIPS scope; prefer AES-256 for long-lived data.", ())
    return None


def _hash(raw: str, n: str, role: Role) -> Classification | None:
    if re.search(r"MD5|MD4|SHA-?1\b|SHA1$|SHA-?1[^0-9]|RIPEMD", n) and not re.search(r"SHA-?1(28|60)", n):
        return Classification(raw, role, raw.strip().upper(), "legacy-hash", "hash", QuantumStatus.BROKEN, 0,
                              "Collision attacks exist today.", "Replace with SHA-256/384 or SHA-3.", (REF_SP800131A,))
    m = re.search(r"SHA-?3-?(224|256|384|512)|SHA-?(224|256|384|512)|SHA2-?(256|384|512)|SHAKE-?(128|256)|BLAKE2|HMAC", n)
    if m:
        bits = next((g for g in m.groups() if g), "256")
        lvl = {"224": 1, "256": 2, "384": 4, "512": 5, "128": 2}.get(bits, 2)
        prim = "mac" if "HMAC" in n else "hash"
        return Classification(raw, role, raw.strip().upper(), "SHA-2/3" if "SHA" in n else raw.strip(), prim,
                              QuantumStatus.RESISTANT, lvl, "Hash functions are not materially weakened by quantum computers.",
                              "Keep." if bits != "224" else "Prefer SHA-256 or stronger.", (REF_IR8547,), parameter=bits)
    return None


_RULES = (_pqc, _protocol, _classical_public_key, _psk, _symmetric, _hash)


def classify(algorithm: str, role: Role | str) -> Classification:
    """Classify one algorithm string as used in a given role.

    >>> classify("RSA-2048", "signature").status
    <QuantumStatus.VULNERABLE: 'vulnerable'>
    """
    role = Role(role)
    raw = str(algorithm)
    n = _norm(raw)
    for rule in _RULES:
        result = rule(raw, n, role)
        if result is not None:
            return result
    return Classification(raw, role, raw.strip(), "unknown", "other", QuantumStatus.UNKNOWN, 0,
                          "Algorithm not recognised by the rule table.",
                          "Review manually and add a rule (or correct the inventory entry).", ())
