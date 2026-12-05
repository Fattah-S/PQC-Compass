"""IKEv2 probe: does a VPN gateway accept an ML-KEM additional key exchange (RFC 9370)?

The probe sends one IKE_SA_INIT (RFC 7296) with two proposals: the first adds an ML-KEM-768
"Additional Key Exchange 1" transform, the second is classical. The responder picks one (or asks
for another group with INVALID_KE_PAYLOAD, which is followed once). The exchange stops there: no
authentication, no tunnel. Many gateways only answer known peers; no answer is reported as
"not verifiable from outside", never as "classical".

IANA IKEv2 parameters: transform types 1 ENCR, 2 PRF, 4 KE, 6 ADDKE1; KE IDs 14 MODP-2048, 19-21
ECP-256/384/521, 31 Curve25519, 35-37 ML-KEM-512/768/1024; notify 14 NO_PROPOSAL_CHOSEN, 17 INVALID_KE_PAYLOAD.
"""

from __future__ import annotations

import os
import socket
import struct

GROUPS = {2: ("MODP-1024", 128), 14: ("MODP-2048", 256), 15: ("MODP-3072", 384), 19: ("ECP-256", 64),
          20: ("ECP-384", 96), 21: ("ECP-521", 132), 31: ("X25519", 32)}
MLKEM = {35: "ML-KEM-512", 36: "ML-KEM-768", 37: "ML-KEM-1024"}


def _transform(ttype: int, tid: int, attrs: bytes = b"", last: bool = False) -> bytes:
    return struct.pack(">BBHBBH", 0 if last else 3, 0, 8 + len(attrs), ttype, 0, tid) + attrs


def _proposal(num: int, group: int, addke: bool, last: bool) -> bytes:
    ts = [_transform(1, 20, struct.pack(">HH", 0x800E, 256)), _transform(2, 5), _transform(4, group)]
    if addke:
        ts.append(_transform(6, 36))
    ts[-1] = ts[-1][:0] + bytes([0]) + ts[-1][1:]  # mark the last transform
    body = b"".join(ts)
    return struct.pack(">BBHBBBB", 0 if last else 2, 0, 8 + len(body), num, 1, 0, len(ts)) + body


def build_sa_init(group: int = 31, spi: bytes | None = None) -> bytes:
    spi = spi or os.urandom(8)
    sa_body = _proposal(1, group, True, False) + _proposal(2, group, False, True)
    sa = struct.pack(">BBH", 34, 0, 4 + len(sa_body)) + sa_body
    ke_data = os.urandom(GROUPS[group][1])
    ke = struct.pack(">BBHHH", 40, 0, 8 + len(ke_data), group, 0) + ke_data
    nonce = os.urandom(32)
    nonce_p = struct.pack(">BBH", 0, 0, 4 + len(nonce)) + nonce
    payloads = sa + ke + nonce_p
    return spi + b"\0" * 8 + struct.pack(">BBBBII", 33, 0x20, 34, 0x08, 0, 28 + len(payloads)) + payloads


def parse_response(data: bytes) -> dict:
    """Return {"proposal": n, "group": id, "addke": [ids]} or {"notify": type, "data": bytes}."""
    if len(data) < 28 or data[18] != 34:
        raise ValueError("not an IKE_SA_INIT response")
    nxt, pos = data[16], 28
    out: dict = {}
    while nxt and pos + 4 <= len(data):
        this = nxt
        nxt, _, plen = struct.unpack(">BBH", data[pos:pos + 4])
        body = data[pos + 4:pos + plen]
        if this == 41 and len(body) >= 4:  # Notify
            spi_size, ntype = body[1], struct.unpack(">H", body[2:4])[0]
            if ntype < 16384:  # error types
                return {"notify": ntype, "data": body[4 + spi_size:]}
        if this == 33 and len(body) >= 8:  # SA: the chosen proposal
            out["proposal"] = body[4]
            tpos = 8 + body[6]
            while tpos + 8 <= len(body):
                _, _, tlen, ttype, _, tid = struct.unpack(">BBHBBH", body[tpos:tpos + 8])
                if ttype == 4:
                    out["group"] = tid
                elif 6 <= ttype <= 12 and tid:
                    out.setdefault("addke", []).append(tid)
                tpos += tlen
        pos += plen
    return out


def exchange(host: str, port: int = 500, timeout: float = 4.0, group: int = 31) -> dict | None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        for _ in range(2):  # follow one INVALID_KE_PAYLOAD
            s.sendto(build_sa_init(group), (host, port))
            try:
                data, _ = s.recvfrom(65535)
            except (TimeoutError, OSError):
                return None
            resp = parse_response(data)
            if resp.get("notify") == 17 and len(resp["data"]) >= 2:
                wanted = struct.unpack(">H", resp["data"][:2])[0]
                if wanted in GROUPS and wanted != group:
                    group = wanted
                    continue
            return resp
    return None


def probe(host: str, port: int = 500, timeout: float = 4.0) -> dict | None:
    """Inventory entry, or None when the gateway does not answer (not verifiable from outside)."""
    resp = exchange(host, port, timeout)
    if resp is None:
        return None
    base = {"id": f"ike-{host}-{port}".replace(".", "-"), "name": f"{host}:{port} (IKEv2)", "type": "vpn",
            "exposure": "internet", "data_lifetime_years": 5, "crypto_agility": "medium", "criticality": "medium"}
    if "notify" in resp:
        return {**base, "crypto": {"protocol": ["IKEv2"]},
                "notes": (f"IKEv2 answered with error notify {resp['notify']} (14 = no proposal chosen: AES-GCM-256 / "
                          "SHA2-256 / X25519 not accepted). Algorithms not determined; record them from the configuration.")}
    group = GROUPS.get(resp.get("group", 0), (f"group-{resp.get('group')}", 0))[0]
    pq = [MLKEM[i] for i in resp.get("addke", []) if i in MLKEM]
    kex = f"{group}+{pq[0]}" if pq else group
    note = ("Accepts an ML-KEM additional key exchange (RFC 9370)." if pq
            else "Chose the classical proposal: no ML-KEM additional key exchange (RFC 9370).")
    return {**base, "notes": f"Scanned live (IKE_SA_INIT only). {note} Review exposure and criticality.",
            "crypto": {"protocol": ["IKEv2"], "key_exchange": [kex], "cipher": ["AES-256-GCM"]}}
