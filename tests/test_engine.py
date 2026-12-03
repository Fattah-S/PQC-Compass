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
    assert [p.key for p in phases] == ["foundation", "quick-wins", "key-establishment", "data-and-agility", "signatures-pki"]
    assert all(0 <= p.progress_pct <= 100 for p in phases)
    # every broken component is a quick-win work item
    quick = {(i.asset_id, i.current) for i in phases[1].items}
    broken = {(r.asset.id, c.name) for r in a.risks for c in r.asset.components if c.status.value == "broken"}
    assert broken == quick


def test_progress_improves_after_migration():
    before = assess(load_inventory(EXAMPLE))
    after = assess(load_inventory(ROOT / "examples" / "nile_bank_2027-06.yaml"))
    assert after.readiness_pct > before.readiness_pct
    assert after.risk_reduction_pct > before.risk_reduction_pct
