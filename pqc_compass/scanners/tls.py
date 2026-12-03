"""Live TLS probe using only the Python standard library (plus 'cryptography' for the certificate key).

Reports the negotiated protocol version, cipher suite and the server certificate key.
Note: Python's ssl module does not expose the negotiated key-exchange group, so
the key exchange is inferred (TLS 1.3 without a known hybrid group is recorded as
X25519, the common default). Use testssl.sh for a full cipher/group enumeration.
"""

from __future__ import annotations

import socket
import ssl

from .certs import describe_public_key


def probe(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inventory crypto, we do not judge trust here
    with socket.create_connection((host, port), timeout=timeout) as sock, ctx.wrap_socket(sock, server_hostname=host) as tls:
        version = tls.version() or "unknown"
        cipher_name, _, _ = tls.cipher() or ("unknown", None, None)
        der = tls.getpeercert(binary_form=True)

    crypto: dict[str, list[str]] = {"protocol": [version.replace("TLSv", "TLS ")]}
    if version == "TLSv1.3":
        crypto["key_exchange"] = ["X25519 (inferred)"]
        bulk = cipher_name.replace("TLS_", "")
    else:
        kex = cipher_name.split("-")[0] if "-" in cipher_name else "RSA"
        crypto["key_exchange"] = [{"ECDHE": "ECDHE-P256 (inferred)", "DHE": "DHE-2048 (inferred)"}.get(kex, "RSA-2048 key transport")]
        bulk = cipher_name
    crypto["cipher"] = [_cipher_from_suite(bulk)]
    if der:
        try:
            from cryptography import x509

            cert = x509.load_der_x509_certificate(der)
            crypto["signature"] = [describe_public_key(cert.public_key())]
        except ImportError:
            pass
    return {
        "id": f"tls-{host}-{port}".replace(".", "-"),
        "name": f"{host}:{port}",
        "type": "tls_endpoint",
        "exposure": "internet",
        "data_lifetime_years": 5,
        "crypto_agility": "medium",
        "criticality": "medium",
        "notes": f"Probed live; negotiated {version} {cipher_name}. Key exchange is inferred: confirm the group (hybrid or not) with testssl.sh. Review data lifetime and criticality.",
        "crypto": crypto,
    }


def _cipher_from_suite(suite: str) -> str:
    s = suite.upper().replace("_", "-")
    for pat, name in (("AES-256-GCM", "AES-256-GCM"), ("AES256-GCM", "AES-256-GCM"), ("AES-128-GCM", "AES-128-GCM"),
                      ("AES128-GCM", "AES-128-GCM"), ("CHACHA20", "ChaCha20-Poly1305"), ("AES256", "AES-256-CBC"),
                      ("AES128", "AES-128-CBC"), ("3DES", "3DES"), ("DES-CBC3", "3DES"), ("RC4", "RC4")):
        if pat in s:
            return name
    return suite
