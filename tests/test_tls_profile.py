import pytest

from pqc_compass.core import assess, parse_inventory
from pqc_compass.core.tls_profile import TlsProfile, parse_suite


@pytest.mark.parametrize("name,kex,cipher,pfs,weak", [
    ("ECDHE-RSA-AES128-GCM-SHA256", "ECDHE", "AES-128-GCM", True, ()),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE", "AES-256-GCM", True, ()),
    ("TLS_AES_256_GCM_SHA384", "TLS13", "AES-256-GCM", True, ()),
    ("TLS_CHACHA20_POLY1305_SHA256", "TLS13", "ChaCha20-Poly1305", True, ()),
    ("AES128-SHA", "RSA", "AES-128-CBC", False, ("no forward secrecy", "CBC mode with HMAC-SHA1")),
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", "RSA", "3DES", False, ("insecure cipher 3DES",)),
    ("DES-CBC3-SHA", "RSA", "3DES", False, ("insecure cipher 3DES",)),
    ("RC4-MD5", "RSA", "RC4", False, ("insecure cipher RC4", "MD5 MAC")),
    ("EXP-RC4-MD5", "RSA", "RC4", False, ("export-grade cipher",)),
    ("DHE-RSA-AES256-SHA", "DHE", "AES-256-CBC", True, ("CBC mode with HMAC-SHA1",)),
    ("ADH-AES128-SHA", "DHE", "AES-128-CBC", True, ("anonymous key exchange (no authentication)",)),
])
def test_parse_suite(name, kex, cipher, pfs, weak):
    s = parse_suite(name)
    assert (s.kex, s.cipher, s.pfs) == (kex, cipher, pfs)
    for w in weak:
        assert w in s.weaknesses
    if not weak:
        assert s.weaknesses == ()


def test_issues_for_legacy_server():
    p = TlsProfile(versions=["TLS 1.0", "TLS 1.2"], cipher_suites=["AES128-SHA", "DES-CBC3-SHA"], groups=["X25519"])
    codes = {i.code for i in p.issues()}
    assert {"legacy-protocol", "no-tls13", "weak-suite", "no-pqc-group"} <= codes


def test_hybrid_server_has_no_high_issues():
    p = TlsProfile(versions=["TLS 1.3"], cipher_suites=["TLS_AES_256_GCM_SHA384"], groups=["X25519MLKEM768", "X25519"])
    assert not [i for i in p.issues() if i.severity == "high"]


def test_pqc_not_preferred_and_pqc_only():
    assert "pqc-not-preferred" in {i.code for i in TlsProfile(groups=["X25519", "X25519MLKEM768"]).issues()}
    assert "pqc-only" in {i.code for i in TlsProfile(groups=["X25519MLKEM768"]).issues()}


def test_tls_profile_feeds_classification_and_score():
    def inv(tls):
        return parse_inventory({"organization": "T", "assets": [{
            "id": "w", "type": "tls_endpoint", "exposure": "internet", "crypto": {"signature": "ML-DSA-65"}, "tls": tls}]})
    weak = assess(inv({"versions": ["TLS 1.0", "TLS 1.3"], "cipher_suites": ["DES-CBC3-SHA"], "groups": ["X25519"]}))
    strong = assess(inv({"versions": ["TLS 1.3"], "cipher_suites": ["TLS_AES_256_GCM_SHA384"], "groups": ["X25519MLKEM768"]}))
    names = {c.name for c in weak.risks[0].asset.components}
    assert {"TLS 1.0", "X25519", "3DES"} <= names
    assert weak.risks[0].score > 0 and strong.risks[0].score == 0
