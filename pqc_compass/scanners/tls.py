"""Live TLS scanner: which protocol versions, cipher suites and key-exchange groups an endpoint accepts.

A server is only as strong as the weakest thing it will negotiate, so the scanner
enumerates instead of recording one handshake:

* **versions**: one handshake per version (SSL 3.0 is not testable with modern OpenSSL);
* **cipher suites (TLS 1.0-1.2)**: one handshake per suite the local OpenSSL knows;
  for TLS 1.3 the negotiated suite is recorded. Suites the local OpenSSL no longer
  ships (3DES, RC4, export on OpenSSL 3.x) cannot be offered by this client, so their
  absence is not proof: use testssl.sh for a complete legacy sweep;
* **groups**: one ``openssl s_client -groups G`` handshake per group, including
  X25519MLKEM768. Needs the ``openssl`` CLI; PQC groups need OpenSSL 3.5+. Groups the
  local CLI cannot test are reported as untested, never guessed.

* **web PKI**: HSTS / HPKP response headers (one HTTPS GET of /), Certificate
  Transparency SCTs embedded in the certificate, and CAA DNS records (needs ``dig``;
  skipped for IP addresses). Missing ones become findings.

Only scan systems you are authorised to test. The output is an inventory entry with a
``tls:`` block, so the findings flow into classification, risk and the roadmap.
"""

from __future__ import annotations

import http.client
import ipaddress
import shutil
import socket
import ssl
import subprocess
import warnings

from .certs import describe_public_key

_VERSIONS = (
    ("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ("TLS 1.2", ssl.TLSVersion.TLSv1_2), ("TLS 1.3", ssl.TLSVersion.TLSv1_3),
)
CANDIDATE_GROUPS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024",
                    "X25519", "prime256v1", "secp384r1", "secp521r1", "X448", "ffdhe2048", "ffdhe3072")


def _ctx(min_v=None, max_v=None, ciphers: str | None = "ALL:COMPLEMENTOFALL:@SECLEVEL=0") -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we inventory crypto, we do not judge trust here
    if ciphers:
        try:
            ctx.set_ciphers(ciphers)
        except ssl.SSLError:
            pass
    with warnings.catch_warnings():  # probing deprecated versions is the point here
        warnings.simplefilter("ignore", DeprecationWarning)
        if min_v:
            ctx.minimum_version = min_v
        if max_v:
            ctx.maximum_version = max_v
    return ctx


def _smtp_starttls(sock: socket.socket) -> None:
    """Plain SMTP up to STARTTLS (RFC 3207), so the TLS probes run on a mail server."""
    f = sock.makefile("rb")

    def reply() -> str:
        while True:
            line = f.readline(1024).decode("ascii", "replace")
            if not line:
                raise ConnectionError("SMTP server closed the connection")
            if line[3:4] != "-":
                return line

    if not reply().startswith("220"):
        raise ConnectionError("no SMTP greeting")
    sock.sendall(b"EHLO pqc-compass.invalid\r\n")
    reply()
    sock.sendall(b"STARTTLS\r\n")
    if not reply().startswith("220"):
        raise ConnectionError("STARTTLS not offered")


def _handshake(host: str, port: int, ctx: ssl.SSLContext, timeout: float, starttls: str | None = None):
    with socket.create_connection((host, port), timeout=timeout) as sock:
        if starttls == "smtp":
            _smtp_starttls(sock)
        with ctx.wrap_socket(sock, server_hostname=host) as tls:
            return tls.version(), tls.cipher(), tls.getpeercert(binary_form=True)


def probe_versions(host: str, port: int, timeout: float = 5.0, starttls: str | None = None) -> list[str]:
    offered = []
    for name, v in _VERSIONS:
        try:
            _handshake(host, port, _ctx(v, v), timeout, starttls)
            offered.append(name)
        except (ssl.SSLError, OSError, ValueError):
            continue
    return offered


def probe_tls12_suites(host: str, port: int, versions: list[str], timeout: float = 5.0,
                       starttls: str | None = None) -> list[str]:
    """Return accepted TLS 1.0-1.2 suites (OpenSSL names)."""
    legacy = [v for n, v in _VERSIONS if n in versions and n != "TLS 1.3"]
    if not legacy:
        return []
    candidates = sorted({c["name"] for c in _ctx().get_ciphers() if c.get("protocol") != "TLSv1.3"})
    accepted = []
    for name in candidates:
        try:
            _handshake(host, port, _ctx(min(legacy), max(legacy), name), timeout, starttls)
            accepted.append(name)
        except (ssl.SSLError, OSError, ValueError):
            continue
    return accepted


def probe_groups(host: str, port: int, timeout: float = 8.0, openssl: str | None = None,
                 starttls: str | None = None) -> tuple[list[str], list[str]]:
    """Return (accepted, untested) key-exchange groups using the openssl CLI."""
    exe = openssl or shutil.which("openssl")
    if not exe:
        return [], list(CANDIDATE_GROUPS)
    accepted, untested = [], []
    for g in CANDIDATE_GROUPS:
        try:
            proc = subprocess.run([exe, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-groups", g,
                                   *(["-starttls", starttls] if starttls else [])],
                                  input=b"", capture_output=True, timeout=timeout, check=False)
        except (subprocess.TimeoutExpired, OSError):
            untested.append(g)
            continue
        out = proc.stdout.decode(errors="replace") + proc.stderr.decode(errors="replace")
        if "Error with command" in out or "Call to SSL_CONF_cmd" in out or "unknown group" in out.lower():
            untested.append(g)  # local openssl does not know this group (e.g. ML-KEM on OpenSSL < 3.5)
        elif "Cipher is (NONE)" not in out and ("Server Temp Key" in out or "Negotiated TLS1.3 group" in out
                                                  or "Peer Temp Key" in out or "Cipher is" in out):
            accepted.append(g)
    return accepted, untested


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def probe_headers(host: str, port: int, timeout: float = 5.0) -> tuple[str | None, bool]:
    """Return (HSTS header value or "" if absent, HPKP header present). (None, False) if not HTTP."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we only read headers; certificate trust is out of scope here
    conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
    try:
        conn.request("GET", "/", headers={"User-Agent": "pqc-compass-scanner"})
        resp = conn.getresponse()
        resp.read(65536)
        return resp.getheader("Strict-Transport-Security") or "", bool(resp.getheader("Public-Key-Pins"))
    except (OSError, http.client.HTTPException, ssl.SSLError):
        return None, False
    finally:
        conn.close()


def count_scts(der: bytes) -> int | None:
    try:
        from cryptography import x509
    except ImportError:
        return None
    cert = x509.load_der_x509_certificate(der)
    try:
        return len(cert.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps).value)
    except x509.ExtensionNotFound:
        return 0


def lookup_caa(host: str, timeout: float = 5.0, dig: str | None = None) -> list[str] | None:
    """CAA records that apply to ``host`` (closest ancestor with records wins, RFC 8659). None = could not check."""
    if _is_ip(host):
        return None
    dig = dig or shutil.which("dig")
    if not dig:
        return None
    labels = host.rstrip(".").split(".")
    for i in range(len(labels) - 1):
        name = ".".join(labels[i:])
        try:
            out = subprocess.run([dig, "+short", "+time=3", "CAA", name], capture_output=True, text=True,
                                 timeout=timeout, check=False)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if out.returncode != 0:
            return None
        records = [line.strip() for line in out.stdout.splitlines() if line.strip() and " issue" in f" {line}"]
        if records:
            return records
    return []


def probe(host: str, port: int = 443, timeout: float = 5.0, enumerate_suites: bool = True,
          groups: bool = True, web_pki: bool = True, starttls: str | None = None) -> dict:
    """``starttls="smtp"`` probes a mail server (port 25 or 587) after the SMTP STARTTLS command."""
    version, cipher, der = _handshake(host, port, _ctx(ciphers=None), timeout, starttls)
    versions = probe_versions(host, port, timeout, starttls)
    suites = probe_tls12_suites(host, port, versions, timeout, starttls) if enumerate_suites else []
    if version == "TLSv1.3" and cipher:
        suites.append(cipher[0])
    accepted, untested = probe_groups(host, port, starttls=starttls) if groups else ([], [])

    crypto: dict[str, list[str]] = {}
    if der:
        try:
            from cryptography import x509

            crypto["signature"] = [describe_public_key(x509.load_der_x509_certificate(der).public_key())]
        except ImportError:
            pass
    notes = [f"Scanned live: default handshake {version} {cipher[0] if cipher else ''}.",
             "Legacy suites missing from the local OpenSSL (3DES, RC4, export) were not tested."]
    if untested:
        notes.append("Groups not testable with the local openssl CLI: " + ", ".join(untested)
                     + " (PQC groups need OpenSSL 3.5+).")
    tls: dict = {"source": "probe", "versions": versions, "cipher_suites": suites}
    if accepted:
        tls["groups"] = accepted
    if web_pki and not starttls:
        hsts, hpkp = probe_headers(host, port, timeout)
        if hsts is not None:
            tls["hsts"], tls["hpkp"] = hsts, hpkp
        scts = count_scts(der) if der else None
        if scts is not None:
            tls["ct_scts"] = scts
            if scts == 0:
                notes.append("No SCTs embedded in the certificate (SCTs sent via the TLS extension or OCSP were not checked).")
        caa = lookup_caa(host)
        if caa is not None:
            tls["caa"] = caa
        elif not _is_ip(host):
            notes.append("CAA not checked (needs the dig command).")
    return {
        "id": f"{'smtp' if starttls else 'tls'}-{host}-{port}".replace(".", "-"),
        "name": f"{host}:{port}" + (" (mail, STARTTLS)" if starttls else ""),
        "type": "email" if starttls else "tls_endpoint",
        "exposure": "internet",
        "data_lifetime_years": 5,
        "crypto_agility": "medium",
        "criticality": "medium",
        "notes": " ".join(notes) + " Review exposure, data lifetime, criticality and set platform.",
        "crypto": crypto,
        "tls": tls,
    }
