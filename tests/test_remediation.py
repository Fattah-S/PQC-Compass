import pytest

from pqc_compass.core import assess, parse_inventory
from pqc_compass.core.remediation import build_playbooks


def _risks(**asset):
    base = {"id": "a", "type": "tls_endpoint", "exposure": "internet", "crypto": {"key_exchange": "ECDHE-P256"}}
    base.update(asset)
    return assess(parse_inventory({"organization": "T", "assets": [base]})).risks


@pytest.mark.parametrize("platform,needle", [
    ("nginx", "ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1"),
    ("apache", "SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1"),
    ("haproxy", "curves X25519MLKEM768:X25519:P-256"),
    ("openssl", "Groups = X25519MLKEM768:X25519:prime256v1"),
    ("windows", 'Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0'),
    ("java", "-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1"),
    ("openssh", "KexAlgorithms mlkem768x25519-sha256"),
    ("strongswan", "ke1_mlkem768"),
])
def test_platform_snippets(platform, needle):
    [pb] = build_playbooks(_risks(platform=platform))
    assert [s.key for s in pb.stages] == ["observe", "visibility", "hybrid", "enforce"]
    assert needle in pb.stages[2].config
    assert pb.where and pb.prerequisites


def test_windows_policy_path_and_registry():
    [pb] = build_playbooks(_risks(platform="windows"))
    where = " ".join(pb.where)
    assert "SSL Configuration Settings > ECC Curve Order" in where and "SSL Cipher Suite Order" in where
    assert "HKLM\\SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002" in where


def test_no_playbook_when_quantum_safe():
    assert build_playbooks(_risks(crypto={"key_exchange": "X25519MLKEM768"})) == []


def test_default_platform_and_legacy_clients_noted():
    [pb] = build_playbooks(_risks(legacy_clients=["Java 8 partner job"]))
    assert pb.platform == "openssl"
    notes = " ".join(pb.notes)
    assert "No `platform` set" in notes and "Java 8 partner job" in notes


def test_visibility_stage_covers_inspection_and_passive_decryption():
    [pb] = build_playbooks(_risks(platform="nginx"))
    vis = pb.stages[1].config
    assert "TLS inspection" in vis and "Passive decryption" in vis and "X25519MLKEM768" in vis
