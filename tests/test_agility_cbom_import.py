import json

import pytest

from pqc_compass.core.agility import LEVELS, org_agility
from pqc_compass.core.cbom_import import CbomError, cbom_to_inventory_dict, parse_any
from pqc_compass.core.inventory import load_inventory, parse_inventory
from pqc_compass.core.risk_engine import assess
from pqc_compass.reporting.cbom import build_cbom


def test_cbom_round_trip_reproduces_scores(example_path):
    a = assess(load_inventory(example_path))
    text = json.dumps(build_cbom(a))
    b = assess(parse_any(text, "cbom.json"))
    assert {r.asset.id: r.score for r in a.risks} == {r.asset.id: r.score for r in b.risks}


def test_foreign_cbom_with_defaults():
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.6", "metadata": {"component": {"name": "Acme"}},
           "components": [
               {"type": "application", "bom-ref": "app", "name": "Billing"},
               {"type": "cryptographic-asset", "bom-ref": "a1", "name": "RSA-2048",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}}},
               {"type": "cryptographic-asset", "bom-ref": "a2", "name": "AES-128-GCM",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "ae"}}},
               {"type": "cryptographic-asset", "bom-ref": "p1", "name": "tls",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.2"}}},
               {"type": "cryptographic-asset", "bom-ref": "orphan", "name": "SHA-1",
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}}}],
           "dependencies": [{"ref": "app", "dependsOn": ["a1", "a2", "p1"]}]}
    inv = cbom_to_inventory_dict(bom)
    assert inv["organization"]["name"] == "Acme"
    billing = inv["assets"][0]
    assert billing["crypto"]["key_exchange"] == ["RSA-2048"]
    assert billing["crypto"]["protocol"] == ["TLS 1.2"]
    assert "default business context" in billing["notes"]
    assert inv["assets"][1]["crypto"]["hash"] == ["SHA-1"]  # unassigned group
    parse_inventory(inv)


def test_not_a_cbom():
    with pytest.raises(CbomError):
        cbom_to_inventory_dict({"bomFormat": "SPDX"})


def test_agility_levels(example_path, tmp_path):
    a = assess(load_inventory(example_path))
    one = org_agility(a, [{"assessment_date": a.inventory.assessment_date.isoformat()}])
    assert 0 <= one.score <= 100
    assert one.level in LEVELS and one.level < 5  # level 5 needs 2+ runs
    assert one.next_level
    worst = one.assets[0]
    assert worst.score == min(x.score for x in one.assets) and worst.blockers


def test_agility_improves_with_progress(example_path, example_later_path):
    a1 = assess(load_inventory(example_path))
    a2 = assess(load_inventory(example_later_path))
    h1 = [{"assessment_date": a1.inventory.assessment_date.isoformat()}]
    first = org_agility(a1, h1)
    second = org_agility(a2, h1 + [{"assessment_date": a2.inventory.assessment_date.isoformat()}])
    assert second.score > first.score
    assert second.level >= first.level
