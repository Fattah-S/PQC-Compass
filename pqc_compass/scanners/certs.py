"""Parse local X.509 certificates (PEM/DER) into inventory entries. Works fully offline."""

from __future__ import annotations

from pathlib import Path


def _require_cryptography():
    try:
        from cryptography import x509  # noqa: F401
    except ImportError as exc:  # pragma: no cover - depends on environment
        raise RuntimeError("Certificate scanning needs the 'cryptography' package: pip install 'pqc-compass[scan]'") from exc


def describe_public_key(key) -> str:
    from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA-{key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA-{key.curve.name}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA-{key.key_size}"
    return type(key).__name__


def _load_all(path: Path):
    from cryptography import x509

    data = path.read_bytes()
    if b"-----BEGIN CERTIFICATE-----" in data:
        return x509.load_pem_x509_certificates(data)
    return [x509.load_der_x509_certificate(data)]


def scan_cert_path(path: str | Path) -> list[dict]:
    """Return one inventory asset per certificate found under ``path`` (file or directory)."""
    _require_cryptography()
    root = Path(path)
    files = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.suffix.lower() in {".pem", ".crt", ".cer", ".der"})
    assets = []
    for f in files:
        try:
            certs = _load_all(f)
        except ValueError:
            continue
        for i, cert in enumerate(certs):
            sig_hash = cert.signature_hash_algorithm.name.upper() if cert.signature_hash_algorithm else None
            crypto = {"signature": [describe_public_key(cert.public_key())]}
            if sig_hash:
                crypto["hash"] = [sig_hash.replace("SHA", "SHA-") if sig_hash.startswith("SHA") and "-" not in sig_hash else sig_hash]
            not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
            assets.append({
                "id": f"cert-{f.stem}-{i}" if len(certs) > 1 else f"cert-{f.stem}",
                "name": cert.subject.rfc4514_string() or f.name,
                "type": "certificate",
                "exposure": "internal",
                "data_lifetime_years": 1,
                "crypto_agility": "medium",
                "criticality": "medium",
                "notes": f"Discovered in {f}; expires {not_after.date().isoformat()}. Review exposure and criticality.",
                "crypto": crypto,
            })
    return assets
