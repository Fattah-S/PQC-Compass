from pqc_compass.core import assess, parse_inventory
from pqc_compass.core.hardware import budget_by_year, build_hardware_plan
from pqc_compass.core.remediation import build_playbooks


def _assess(*assets):
    base = {"type": "network_device", "exposure": "partner", "crypto_agility": "low", "criticality": "high",
            "data_lifetime_years": 10, "crypto": {"key_exchange": "ECDHE-P256"}}
    return assess(parse_inventory({"organization": {"name": "T", "assessment_date": "2026-12-03"},
                                   "assets": [{**base, **a} for a in assets]}))


def _plan(**asset):
    return build_hardware_plan(_assess({"id": "d", **asset}))


def test_replacement_status_follows_end_of_support():
    assert _plan(hardware_pqc_support="no", end_of_support="2028-06-30")[0].status == "on-track"
    late = _plan(hardware_pqc_support="no", end_of_support="2032-01-01")[0]
    assert late.status == "at-risk" and late.due == "2029-12-31"
    assert _plan(hardware_pqc_support="no", end_of_support="2025-01-01")[0].status == "out-of-support"


def test_signature_only_gets_later_deadline():
    [item] = _plan(hardware_pqc_support="no", crypto={"signature": "ECDSA-P256"})
    assert item.needed_by == "2031-12-31"


def test_update_unknown_yes_and_ready():
    assert _plan(hardware_pqc_support="update")[0].status == "on-track"
    assert _plan()[0].status == "ask-vendor"            # network_device with no status recorded
    assert _plan(hardware_pqc_support="yes")[0].status == "verify"      # claimed, not checked
    assert _plan(hardware_pqc_support="yes", pqc_support_verified="yes") == []
    assert _plan(hardware_pqc_support="no", crypto={"key_exchange": "ML-KEM-768"}) == []


def test_budget_by_year_and_interim_trigger():
    a = _assess({"id": "a", "hardware_pqc_support": "no", "end_of_support": "2028-03-01", "replacement_cost": 1000},
                {"id": "b", "hardware_pqc_support": "no", "replacement_cost": 500, "crypto_agility": "high"})
    assert budget_by_year(build_hardware_plan(a)) == {"2028": 1000.0, "2029": 500.0}
    b = next(r for r in a.risks if r.asset.id == "b")
    assert b.needs_interim      # hardware cannot do PQC -> interim protection even with high agility


def test_wireguard_psk_and_ikev2_ppk_guidance():
    wg = _assess({"id": "wg", "type": "vpn", "crypto_agility": "hardcoded",
                  "crypto": {"protocol": "WireGuard", "key_exchange": "X25519"}}).risks[0]
    assert "PresharedKey" in " ".join(wg.interim_controls)
    [pb] = build_playbooks([wg])
    assert pb.platform == "wireguard" and "wg genpsk" in pb.stages[2].config
    ike = _assess({"id": "v", "type": "vpn", "crypto": {"protocol": "IKEv2", "key_exchange": "ECDH-P384"}}).risks[0]
    assert "RFC 8784" in " ".join(ike.interim_controls)
    assert "RFC 8784" in " ".join(build_playbooks([ike])[0].notes)
    fixed = _assess({"id": "wg", "type": "vpn", "crypto": {"protocol": "WireGuard", "key_exchange": "X25519+PSK"}}).risks[0]
    assert fixed.score == 0 and fixed.readiness == 1.0


def test_macsec_playbook():
    r = _assess({"id": "m", "type": "macsec",
                 "crypto": {"protocol": ["MACsec", "EAP-TLS 1.2"], "key_exchange": "ECDHE-P256", "cipher": "GCM-AES-128"}}).risks[0]
    [pb] = build_playbooks([r])
    assert pb.platform == "macsec"
    assert "GCM-AES-XPN-256" in pb.stages[2].config and "EAP-TLS 1.3" in " ".join(pb.prerequisites)
