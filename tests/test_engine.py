import datetime as dt
from pathlib import Path

import pytest

from pqc_compass.core import InventoryError, RiskConfig, assess, build_roadmap, load_inventory, parse_inventory

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "nile_bank.yaml"


def _inv(**overrides):
    asset = {"id": "a", "name": "A", "type": "tls_endpoint", "exposure": "internet", "data_lifetime_years": 10,
             "crypto_agility": "medium", "criticality": "high", "crypto": {"key_exchange": "ECDHE-P256"}}
    asset.update(overrides)
    return parse_inventory({"organization": {"name": "T", "assessment_date": "2026-12-03"}, "assets": [asset]})


def test_quantum_safe_asset_scores_zero():
    r = assess(_inv(crypto={"key_exchange": "ML-KEM-768", "cipher": "AES-256-GCM"})).risks[0]
    assert r.score == 0 and r.priority == "none" and r.readiness == 1.0


def test_exposure_and_lifetime_raise_score():
    base = assess(_inv(exposure="internal", data_lifetime_years=1)).risks[0].score
    assert assess(_inv(exposure="internet", data_lifetime_years=1)).risks[0].score > base
    assert assess(_inv(exposure="internal", data_lifetime_years=20)).risks[0].score > base


def test_signature_only_scores_below_key_exchange():
    kex = assess(_inv(crypto={"key_exchange": "ECDHE-P256"})).risks[0].score
    sig = assess(_inv(crypto={"signature": "ECDSA-P256"})).risks[0].score
    assert sig < kex


def test_mosca_inequality():
    # 2026 -> horizon 9y; 10y data + 2y migration > 9 -> at risk
    assert assess(_inv()).risks[0].mosca_at_risk
    assert not assess(_inv(data_lifetime_years=1, crypto_agility="high")).risks[0].mosca_at_risk
    # signatures do not create harvest-now-decrypt-later risk
    assert not assess(_inv(crypto={"signature": "RSA-2048"})).risks[0].mosca_at_risk


def test_crqc_year_is_configurable():
    near = assess(_inv(data_lifetime_years=1), RiskConfig(crqc_year=2030)).risks[0].score
    far = assess(_inv(data_lifetime_years=1), RiskConfig(crqc_year=2045)).risks[0].score
    assert near > far


def test_invalid_inventory_lists_all_errors():
    with pytest.raises(InventoryError) as exc:
        parse_inventory({"assets": [{"id": "x", "exposure": "moon", "crypto": {"telepathy": "RSA"}}]})
    msg = str(exc.value)
    assert "exposure" in msg and "telepathy" in msg


def test_example_assessment_and_roadmap():
    inv = load_inventory(EXAMPLE)
    a = assess(inv)
    assert inv.assessment_date == dt.date(2026, 12, 3)
    assert a.risks == sorted(a.risks, key=lambda r: -r.score)
    phases = build_roadmap(a)
    assert [p.key for p in phases] == ["foundation", "quick-wins", "interim-protection", "key-establishment", "data-and-agility", "signatures-pki"]
    assert all(0 <= p.progress_pct <= 100 for p in phases)
    # every broken component is a quick-win work item
    quick = {(i.asset_id, i.current) for i in phases[1].items if i.role != "tls-config"}
    broken = {(r.asset.id, c.name) for r in a.risks for c in r.asset.components if c.status.value == "broken"}
    assert broken == quick


def test_progress_improves_after_migration():
    before = assess(load_inventory(EXAMPLE))
    after = assess(load_inventory(ROOT / "examples" / "nile_bank_2027-06.yaml"))
    assert after.readiness_pct > before.readiness_pct
    assert after.risk_reduction_pct > before.risk_reduction_pct


def test_interim_controls_for_hard_to_migrate_systems():
    r = assess(_inv(crypto_agility="hardcoded", exposure="partner", type="application",
                    crypto={"protocol": "TLS 1.2", "key_exchange": "RSA-2048"})).risks[0]
    assert r.needs_interim and not r.interim_applied
    text = " ".join(r.interim_controls)
    assert "Isolate" in text and "gateway" in text and "tunnel" in text


def test_no_interim_for_easy_or_safe_systems():
    assert not assess(_inv(crypto_agility="high", data_lifetime_years=1)).risks[0].needs_interim
    assert not assess(_inv(crypto_agility="hardcoded", crypto={"key_exchange": "ML-KEM-768"})).risks[0].needs_interim


def test_applied_controls_move_interim_phase_but_not_score():
    before = assess(_inv(crypto_agility="hardcoded"))
    after = assess(_inv(crypto_agility="hardcoded", compensating_controls=["Own VLAN"]))
    assert before.risks[0].score == after.risks[0].score
    p_before = next(p for p in build_roadmap(before) if p.key == "interim-protection")
    p_after = next(p for p in build_roadmap(after) if p.key == "interim-protection")
    assert p_before.progress_pct == 0 and p_after.progress_pct == 100 and not p_after.items


def test_no_forward_secrecy_raises_score_and_is_explained():
    pfs = assess(_inv(crypto_agility="high", data_lifetime_years=1, exposure="internal",
                      crypto={"key_exchange": "ECDHE-P256"})).risks[0]
    static = assess(_inv(crypto_agility="high", data_lifetime_years=1, exposure="internal",
                         crypto={"key_exchange": "RSA-2048"})).risks[0]
    assert static.no_pfs and not pfs.no_pfs
    assert static.score > pfs.score
    assert static.findings[0].algorithm == "No forward secrecy"
    assert "quantum" in static.findings[0].recommendation


def test_static_suites_in_tls_profile_mean_no_pfs():
    r = assess(_inv(crypto={"signature": "ML-DSA-65"},
                    tls={"versions": ["TLS 1.2"], "cipher_suites": ["AES256-GCM-SHA384"]})).risks[0]
    assert r.no_pfs


def test_pfs_only_applies_to_session_systems():
    assert not assess(_inv(type="database", crypto={"key_exchange": "RSA-2048"})).risks[0].no_pfs
