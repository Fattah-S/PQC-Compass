import pytest

from pqc_compass.core.classifier import QuantumStatus as Q
from pqc_compass.core.classifier import Role, classify


@pytest.mark.parametrize("alg,role,status", [
    ("RSA-2048", "signature", Q.VULNERABLE),
    ("RSA-4096", "key_exchange", Q.VULNERABLE),
    ("RSA-1024", "signature", Q.BROKEN),
    ("SHA256withRSA", "signature", Q.VULNERABLE),
    ("ECDSA-P256", "signature", Q.VULNERABLE),
    ("Ed25519", "signature", Q.VULNERABLE),
    ("ECDHE-P256", "key_exchange", Q.VULNERABLE),
    ("ECDHE-RSA", "key_exchange", Q.VULNERABLE),
    ("X25519", "key_exchange", Q.VULNERABLE),
    ("DH-1024", "key_exchange", Q.BROKEN),
    ("DHE-2048", "key_exchange", Q.VULNERABLE),
    ("X25519MLKEM768", "key_exchange", Q.HYBRID),
    ("mlkem768x25519-sha256", "key_exchange", Q.HYBRID),
    ("ECDH-P384+ML-KEM-768", "key_exchange", Q.HYBRID),
    ("ML-KEM-768", "key_exchange", Q.RESISTANT),
    ("Kyber1024", "key_exchange", Q.RESISTANT),
    ("ML-DSA-65", "signature", Q.RESISTANT),
    ("SLH-DSA-SHA2-128s", "signature", Q.RESISTANT),
    ("LMS", "signature", Q.RESISTANT),
    ("AES-256-GCM", "cipher", Q.RESISTANT),
    ("AES-128-GCM", "cipher", Q.RESISTANT),
    ("AES-128-ECB", "cipher", Q.BROKEN),
    ("3DES", "cipher", Q.BROKEN),
    ("RC4", "cipher", Q.BROKEN),
    ("ChaCha20-Poly1305", "cipher", Q.RESISTANT),
    ("SHA-1", "hash", Q.BROKEN),
    ("MD5", "hash", Q.BROKEN),
    ("SHA-256", "hash", Q.RESISTANT),
    ("SHA3-512", "hash", Q.RESISTANT),
    ("TLS 1.0", "protocol", Q.BROKEN),
    ("TLS 1.2", "protocol", Q.VULNERABLE),
    ("TLS 1.3", "protocol", Q.RESISTANT),
    ("IKEv1", "protocol", Q.BROKEN),
    ("IKEv2", "protocol", Q.RESISTANT),
    ("totally-made-up", "cipher", Q.UNKNOWN),
    ("X25519+PSK", "key_exchange", Q.HYBRID),
    ("ECDH-P384+PPK", "key_exchange", Q.HYBRID),
    ("PSK-256", "key_exchange", Q.RESISTANT),
    ("PSK-64", "key_exchange", Q.BROKEN),
    ("EAP-TLS 1.2", "protocol", Q.VULNERABLE),
    ("EAP-TLS 1.3", "protocol", Q.RESISTANT),
    ("MACsec", "protocol", Q.RESISTANT),
    ("GCM-AES-XPN-256", "cipher", Q.RESISTANT),
    ("WireGuard", "protocol", Q.VULNERABLE),
])
def test_classification(alg, role, status):
    assert classify(alg, role).status == status


def test_quantum_levels_follow_parameter_sets():
    assert classify("ML-KEM-512", "key_exchange").nist_quantum_level == 1
    assert classify("ML-KEM-1024", "key_exchange").nist_quantum_level == 5
    assert classify("RSA-4096", "signature").nist_quantum_level == 0


def test_every_non_ready_result_has_a_recommendation():
    for alg in ["RSA-2048", "ECDHE-P256", "3DES", "TLS 1.2", "unknown-thing"]:
        c = classify(alg, Role.KEY_EXCHANGE)
        assert c.recommendation
