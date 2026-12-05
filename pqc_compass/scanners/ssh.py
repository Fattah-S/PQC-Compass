"""SSH probe: which key exchange, host-key and cipher algorithms a server offers.

SSH servers announce their algorithm lists in the first binary packet (SSH_MSG_KEXINIT, RFC 4253
section 7.1), before any key is exchanged. The probe sends a version banner, reads that packet and
disconnects: no login is attempted. A server is post-quantum ready when it offers a hybrid key
exchange (mlkem768x25519-sha256, or sntrup761x25519-sha512 which is not a NIST algorithm).
"""

from __future__ import annotations

import socket
import struct

PQ_KEX = ("mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
          "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384")
# kex names that are protocol extensions, not algorithms
_PSEUDO = ("ext-info-s", "kex-strict-s-v00@openssh.com", "ext-info-c", "kex-strict-c-v00@openssh.com")
FIELDS = ("kex", "host_key", "cipher_c2s", "cipher_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connection closed during SSH handshake")
        buf += chunk
    return buf


def parse_kexinit(payload: bytes) -> dict[str, list[str]]:
    if not payload or payload[0] != 20:
        raise ValueError("not an SSH_MSG_KEXINIT packet")
    pos, out = 17, {}  # message code + 16-byte cookie
    for field in FIELDS:
        (n,) = struct.unpack(">I", payload[pos:pos + 4])
        out[field] = [x for x in payload[pos + 4:pos + 4 + n].decode("ascii", "replace").split(",") if x]
        pos += 4 + n
    return out


def read_kexinit(host: str, port: int = 22, timeout: float = 5.0) -> tuple[str, dict[str, list[str]]]:
    """Return (server banner, algorithm lists)."""
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(b"SSH-2.0-pqc-compass-scanner\r\n")
        banner, buf = "", b""
        while not banner:
            chunk = sock.recv(1024)
            if not chunk:
                raise ConnectionError("no SSH banner")
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                if line.startswith(b"SSH-"):
                    banner = line.decode("ascii", "replace").strip()
                    break
        if len(buf) < 5:
            buf += _recv_exact(sock, 5 - len(buf))
        (length,) = struct.unpack(">I", buf[:4])
        if not 0 < length < 65536:
            raise ValueError("unexpected SSH packet length")
        rest = buf[4:]
        if len(rest) < length:
            rest += _recv_exact(sock, length - len(rest))
        padding = rest[0]
        return banner, parse_kexinit(rest[1:length - padding])


def probe(host: str, port: int = 22, timeout: float = 5.0) -> dict:
    banner, algs = read_kexinit(host, port, timeout)
    kex = [k for k in algs["kex"] if k not in _PSEUDO]
    pq = [k for k in kex if k in PQ_KEX or k.startswith("mlkem")]
    notes = [f"Scanned live: {banner}."]
    if pq:
        notes.append(f"Offers post-quantum hybrid key exchange ({', '.join(pq)}); classical fallback still offered: "
                     + ", ".join(k for k in kex if k not in pq) + ".")
        kex_record = pq
    else:
        notes.append("No post-quantum key exchange offered: needs OpenSSH 9.9+ (mlkem768x25519-sha256) or equivalent.")
        kex_record = kex
    ciphers = sorted(set(algs["cipher_s2c"]) | set(algs["cipher_c2s"]))
    macs = sorted(set(algs["mac_s2c"]) | set(algs["mac_c2s"]))
    return {
        "id": f"ssh-{host}-{port}".replace(".", "-"),
        "name": f"{host}:{port} (SSH)",
        "type": "ssh",
        "exposure": "internet",
        "data_lifetime_years": 5,
        "crypto_agility": "high" if pq else "medium",
        "criticality": "medium",
        "platform": "openssh" if "OpenSSH" in banner else None,
        "notes": " ".join(notes) + " Review exposure, data lifetime and criticality.",
        "crypto": {"protocol": ["SSH-2"], "key_exchange": kex_record, "signature": algs["host_key"],
                   "cipher": ciphers, **({"mac": macs} if macs else {})},
    }
