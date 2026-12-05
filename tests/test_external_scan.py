"""Outside-in scanning (SSH, IKEv2, SMTP STARTTLS, domain discovery) against local fake servers,
and the current / transition split of findings."""

import json
import shutil
import socket
import ssl
import struct
import subprocess
import threading

import pytest

from pqc_compass.core import parse_inventory
from pqc_compass.core.risk_engine import assess
from pqc_compass.scanners import domain, ike, ssh, tls


def _listener(kind=socket.SOCK_STREAM):
    s = socket.socket(socket.AF_INET, kind)
    s.bind(("127.0.0.1", 0))
    if kind == socket.SOCK_STREAM:
        s.listen()
    return s, s.getsockname()[1]


def _name_list(items):
    raw = ",".join(items).encode()
    return struct.pack(">I", len(raw)) + raw


def _fake_ssh(kex):
    srv, port = _listener()

    def run():
        conn, _ = srv.accept()
        with conn:
            conn.sendall(b"SSH-2.0-OpenSSH_9.9\r\n")
            conn.recv(256)
            lists = [kex, ["ssh-ed25519", "rsa-sha2-512"], ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
                     ["aes256-gcm@openssh.com"], ["hmac-sha2-256-etm@openssh.com"], ["hmac-sha2-256-etm@openssh.com"],
                     ["none"], ["none"], [], []]
            payload = bytes([20]) + b"\0" * 16 + b"".join(_name_list(x) for x in lists) + b"\0" + b"\0" * 4
            pad = 8 - (len(payload) + 5) % 8 + 8
            conn.sendall(struct.pack(">IB", len(payload) + pad + 1, pad) + payload + b"\0" * pad)
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return port


def test_ssh_probe_reads_kexinit():
    port = _fake_ssh(["mlkem768x25519-sha256", "curve25519-sha256", "ext-info-s"])
    asset = ssh.probe("127.0.0.1", port)
    assert asset["crypto"]["key_exchange"] == ["mlkem768x25519-sha256"] and asset["platform"] == "openssh"
    inv = parse_inventory({"organization": "T", "assets": [asset]})
    kex = [c for c in inv.assets[0].components if c.role.value == "key_exchange"]
    assert kex[0].status.value == "hybrid"
    sig = {c.name: c.status.value for c in inv.assets[0].components if c.role.value == "signature"}
    assert sig["Ed25519"] == "vulnerable"            # host keys are not quantum-safe
    classical = ssh.probe("127.0.0.1", _fake_ssh(["curve25519-sha256", "diffie-hellman-group14-sha256"]))
    assert classical["crypto"]["key_exchange"] == ["curve25519-sha256", "diffie-hellman-group14-sha256"]


def _fake_ike(choose_mlkem=True, demand_group=None):
    srv, port = _listener(socket.SOCK_DGRAM)

    def run():
        for _ in range(2):
            data, addr = srv.recvfrom(65535)
            hdr = data[:8] + b"\x11" * 8
            sa_len = struct.unpack(">H", data[30:32])[0]
            ke_group = struct.unpack(">H", data[28 + sa_len + 4:28 + sa_len + 6])[0]
            if demand_group and ke_group != demand_group:
                n = struct.pack(">BBHBBH", 0, 0, 10, 0, 0, 17) + struct.pack(">H", demand_group)
                srv.sendto(hdr + struct.pack(">BBBBII", 41, 0x20, 34, 0x20, 0, 28 + len(n)) + n, addr)
                continue
            ts = [ike._transform(1, 20, struct.pack(">HH", 0x800E, 256)), ike._transform(2, 5), ike._transform(4, ke_group)]
            if choose_mlkem:
                ts.append(ike._transform(6, 36))
            ts[-1] = bytes([0]) + ts[-1][1:]
            body = b"".join(ts)
            prop = struct.pack(">BBHBBBB", 0, 0, 8 + len(body), 1 if choose_mlkem else 2, 1, 0, len(ts)) + body
            sa = struct.pack(">BBH", 0, 0, 4 + len(prop)) + prop
            srv.sendto(hdr + struct.pack(">BBBBII", 33, 0x20, 34, 0x20, 0, 28 + len(sa)) + sa, addr)
            break
        srv.close()

    threading.Thread(target=run, daemon=True).start()
    return port


def test_ike_probe_detects_mlkem_and_follows_invalid_ke():
    pq = ike.probe("127.0.0.1", _fake_ike(True))
    assert pq["crypto"]["key_exchange"] == ["X25519+ML-KEM-768"]
    classical = ike.probe("127.0.0.1", _fake_ike(False, demand_group=19))
    assert classical["crypto"]["key_exchange"] == ["ECP-256"]
    statuses = {c.status.value for c in parse_inventory({"organization": "T", "assets": [pq]}).assets[0].components
                if c.role.value == "key_exchange"}
    assert statuses == {"hybrid"}
    srv, port = _listener(socket.SOCK_DGRAM)   # silent gateway
    try:
        assert ike.probe("127.0.0.1", port, timeout=0.5) is None
    finally:
        srv.close()


def test_smtp_starttls_probe(tmp_path):
    exe = shutil.which("openssl")
    if not exe:
        pytest.skip("openssl CLI not available")
    key, crt = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run([exe, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", key,
                    "-out", crt, "-days", "1", "-subj", "/CN=mx"], check=True, capture_output=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    srv, port = _listener()
    stop = threading.Event()

    def serve():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                continue
            try:
                conn.settimeout(3)
                conn.sendall(b"220 mx ESMTP\r\n")
                f = conn.makefile("rb")
                f.readline()
                conn.sendall(b"250-mx\r\n250 STARTTLS\r\n")
                f.readline()
                conn.sendall(b"220 go ahead\r\n")
                with ctx.wrap_socket(conn, server_side=True) as t:
                    t.recv(1)
            except (OSError, ssl.SSLError):
                pass
            finally:
                conn.close()

    th = threading.Thread(target=serve, daemon=True)
    th.start()
    try:
        asset = tls.probe("127.0.0.1", port, timeout=3, enumerate_suites=False, groups=False, web_pki=False,
                          starttls="smtp")
    finally:
        stop.set()
        th.join(2)
        srv.close()
    assert asset["type"] == "email" and "TLS 1.3" in asset["tls"]["versions"]
    assert asset["crypto"]["signature"] == ["ECDSA-secp256r1"]


def test_domain_discovery_and_scan_with_fakes():
    ct = json.dumps([{"name_value": "www.example.test\n*.example.test"}, {"name_value": "vpn.example.test"},
                     {"name_value": "other.invalid"}])
    resolvable = {"example.test", "www.example.test", "vpn.example.test"}
    calls = []
    res = domain.scan_domain("Example.test", fetch=lambda _u: ct, resolve=lambda h: h in resolvable,
                             is_open=lambda h, p: calls.append((h, p)) or False)
    assert res.hosts[0] == "example.test" and set(res.hosts) == resolvable
    assert ("example.test", 22) in calls and ("www.example.test", 443) in calls
    assert any(s.startswith("vpn.example.test:500 ike") for s in res.skipped)   # nothing listens on UDP 500 here
    inv = res.inventory()
    assert inv["organization"]["name"] == "example.test" and "Not visible from outside" in inv["organization"]["notes"]


def test_findings_split_current_and_transition():
    data = {"organization": {"name": "T", "assessment_date": "2026-12-01"},
            "assets": [{"id": "a", "name": "a", "owner": "o", "type": "tls_endpoint", "exposure": "internet",
                        "data_lifetime_years": 10, "crypto_agility": "low", "criticality": "high",
                        "crypto": {"protocol": "TLS 1.0", "key_exchange": "RSA-2048", "cipher": "3DES",
                                   "signature": "ECDSA-P256", "hash": "FOO-HASH"}},
                       {"id": "ca", "name": "ca", "owner": "o", "type": "pki", "exposure": "internal",
                        "data_lifetime_years": 1, "crypto_agility": "high", "criticality": "low",
                        "crypto": {"signature": "RSA-4096"}}]}
    a = assess(parse_inventory(data))
    kinds = {(f.asset_id, f.algorithm): (f.kind, f.urgency) for r in a.risks for f in r.findings}
    assert kinds[("a", "No forward secrecy")] == ("current", "")
    assert kinds[("a", "3DES")][0] == "current"
    assert kinds[("a", "RSA-2048")] == ("transition", "P1")           # confidentiality with HNDL
    assert kinds[("a", "ECDSA-P-256")] == ("transition", "P2")        # high-risk system
    assert kinds[("ca", "RSA-4096")] == ("transition", "P1")          # trust anchor
    assert any(k == ("review", "") for k in kinds.values())
    assert a.summary()["findings_current"] == a.finding_counts()["current"] >= 3
