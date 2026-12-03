from pqc_compass.core.agility import org_agility
from pqc_compass.core.classifier import QuantumStatus, classify
from pqc_compass.core.inventory import load_inventory, parse_inventory
from pqc_compass.core.risk_engine import assess
from pqc_compass.core.roadmap_gen import build_roadmap
from pqc_compass.core.tls_profile import inspection_issues, parse_profile


def codes(issues):
    return {i.code for i in issues}


def test_web_pki_findings():
    p = parse_profile({"versions": ["TLS 1.3"], "hsts": False, "caa": [], "ct_scts": 0, "hpkp": True})
    assert {"no-hsts", "no-caa", "no-ct", "hpkp-obsolete"} <= codes(p.issues())
    good = parse_profile({"versions": ["TLS 1.3"], "hsts": "max-age=31536000; includeSubDomains; preload",
                          "caa": ['0 issue "ca.example"'], "ct_scts": 3})
    assert not codes(good.web_pki_issues())
    short = parse_profile({"hsts": "max-age=300"})
    assert codes(short.web_pki_issues()) == {"hsts-weak"}
    assert not parse_profile({"versions": ["TLS 1.3"]}).web_pki_issues()  # not checked = no finding


def test_downgrade_findings():
    p = parse_profile({"versions": ["TLS 1.0", "TLS 1.3"], "groups": ["X25519MLKEM768", "X25519"]})
    c = codes(p.issues())
    assert "version-downgrade" in c and "classical-fallback" in c
    assert "classical-fallback" not in codes(parse_profile({"versions": ["TLS 1.3"], "groups": ["X25519MLKEM768"]}).issues())


def test_inspection_findings():
    assert codes(inspection_issues({"mode": "inline", "pqc_support": "no", "decrypt_mirror": True})) == {"inspection-strips-pqc"}
    assert "no-decrypt-mirror" in codes(inspection_issues({"mode": "inline", "pqc_support": "yes"}))
    assert codes(inspection_issues({"mode": "passive"})) == {"passive-decryption"}
    assert codes(inspection_issues({"mode": "none"})) == {"no-inspection"}
    assert inspection_issues(None) == []


def test_inspection_in_inventory_and_roadmap(example_path):
    a = assess(load_inventory(example_path))
    bank = next(r for r in a.risks if r.asset.id == "online-banking")
    assert {"no-hsts", "no-caa", "inspection-pqc-unknown"} <= codes(bank.asset.tls_issues)
    phases = {p.key: p for p in build_roadmap(a)}
    assert any(i.role == "tls-config" and "HSTS" in i.current for i in phases["quick-wins"].items)
    assert any(i.role == "tls-inspection" for i in phases["key-establishment"].items)


def test_yaml_yes_is_accepted():
    inv = parse_inventory({"organization": {"name": "T"}, "assets": [{
        "id": "a", "type": "tls_endpoint", "crypto": {"protocol": "TLS 1.3"},
        "tls_inspection": {"mode": "inline", "pqc_support": True}}]})
    assert inv.assets[0].tls_inspection["pqc_support"] == "yes"


def test_pqc_families():
    assert classify("SIKEp434", "key_exchange").status == QuantumStatus.BROKEN
    assert classify("Rainbow-I", "signature").status == QuantumStatus.BROKEN
    assert classify("sntrup761x25519-sha512", "key_exchange").status == QuantumStatus.HYBRID
    mc = classify("Classic-McEliece-348864", "key_exchange")
    assert mc.status == QuantumStatus.RESISTANT and mc.family == "Classic McEliece" and mc.nist_quantum_level == 1
    assert classify("FrodoKEM-976", "key_exchange").status == QuantumStatus.RESISTANT


def test_single_family_note(example_later_path):
    ag = org_agility(assess(load_inventory(example_later_path)))
    assert set(ag.pqc_bases) - {"symmetric"} == {"lattice"}
    assert any("one hard problem" in n for n in ag.notes)
    inv = parse_inventory({"organization": {"name": "T"}, "assets": [
        {"id": "a", "type": "tls_endpoint", "crypto": {"key_exchange": "X25519MLKEM768"}},
        {"id": "b", "type": "code_signing", "crypto": {"signature": "SLH-DSA-SHA2-128s"}},
        {"id": "c", "type": "application", "crypto": {"key_exchange": "SIKEp434"}}]})
    ag2 = org_agility(assess(inv))
    assert not any("one hard problem" in n for n in ag2.notes)
    assert any("Broken PQC" in n for n in ag2.notes)
