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


def test_tls_probe_against_local_server(tmp_path):
    import shutil
    import socket
    import subprocess
    import time

    import pytest

    from pqc_compass.scanners.tls import probe

    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl CLI not available")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run([exe, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "1",
                    "-subj", "/CN=lab"], check=True, capture_output=True)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    srv = subprocess.Popen([exe, "s_server", "-accept", str(port), "-cert", crt, "-key", key, "-www", "-quiet",
                            "-cipher", "ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:@SECLEVEL=0"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        asset = probe("127.0.0.1", port)
    finally:
        srv.terminate()
    tls = asset["tls"]
    assert "TLS 1.2" in tls["versions"] and "TLS 1.3" in tls["versions"]
    assert "AES128-SHA" in tls["cipher_suites"]
    inv = parse_inventory({"organization": "T", "assets": [asset]})
    codes = {i.code for i in inv.assets[0].tls_issues}
    assert "weak-suite" in codes
    assert tls["hsts"] == "" and "no-hsts" in codes   # s_server -www answers HTTP without HSTS
    assert tls["ct_scts"] == 0 and "no-ct" in codes   # self-signed lab certificate
    assert "caa" not in tls                            # IP address: CAA not applicable
