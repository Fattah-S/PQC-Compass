import datetime as dt

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from pqc_compass.core import parse_inventory
from pqc_compass.scanners.certs import scan_cert_path


def test_scan_cert_file_produces_valid_inventory(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test.example")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    assets = scan_cert_path(tmp_path)
    assert assets[0]["crypto"]["signature"] == ["ECDSA-secp256r1"]
    inv = parse_inventory({"organization": "T", "assets": assets})
    assert inv.assets[0].components[0].status.value == "vulnerable"
