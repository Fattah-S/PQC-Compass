"""Test plan, vendor questionnaire and crypto policy."""

import pytest
from openpyxl import load_workbook

from pqc_compass.core.inventory import InventoryError, load_inventory, parse_inventory
from pqc_compass.core.risk_engine import assess
from pqc_compass.core.testplan import build_test_plan, plan_markdown
from pqc_compass.core.vendors import assess_vendors
from pqc_compass.reporting.documents import (
    QUESTIONS,
    crypto_policy_markdown,
    vendor_questionnaire_markdown,
    write_vendor_questionnaire_xlsx,
)


def _one(**asset):
    data = {"organization": {"name": "T", "assessment_date": "2026-12-01"},
            "assets": [{"id": "x", "name": "x", "type": "tls_endpoint", "owner": "o", **asset}]}
    return assess(parse_inventory(data))


def test_applicable_tests_and_readiness():
    sym = build_test_plan(_one(crypto={"cipher": "AES-256-GCM"}))[0]
    assert not sym.in_scope and sym.next_test.startswith("Not needed")
    tls = build_test_plan(_one(crypto={"protocol": "TLS 1.3", "key_exchange": "X25519", "signature": "ECDSA-P256"},
                               pqc_tests={"interop": "passed", "performance": "fail", "rollback": "n/a"}))[0]
    assert [t.key for t in tls.tests] == ["interop", "performance", "rollback", "module", "negotiation", "signatures"]
    assert tls.passed == 2 and tls.failed == 1 and not tls.ready_to_switch
    assert tls.next_test == "Performance and size (failed: fix and retest)"
    done = build_test_plan(_one(crypto={"key_exchange": "X25519"},
                                pqc_tests=dict.fromkeys(("interop", "performance", "rollback", "module",
                                                         "negotiation"), "passed")))[0]
    assert done.ready_to_switch and done.next_test == "Ready to switch"
    with pytest.raises(InventoryError):
        _one(crypto={"key_exchange": "X25519"}, pqc_tests={"interop": "maybe"})


def test_example_documents(tmp_path):
    a = assess(load_inventory("examples/nile_bank_2027-06.yaml"))
    plans = build_test_plan(a)
    assert sum(p.ready_to_switch for p in plans) == 2
    assert "ready to switch" in plan_markdown(plans, "Nile")
    vendors = assess_vendors(a)
    md = vendor_questionnaire_markdown(a, vendors)
    assert all(f"## {v.name}" in md for v in vendors) and "CMVP" in md
    wb = load_workbook(write_vendor_questionnaire_xlsx(a, vendors, tmp_path / "q.xlsx"))
    assert len(wb.sheetnames) == len(vendors)
    ws = wb[wb.sheetnames[0]]
    assert ws.cell(row=5 + len(QUESTIONS) - 1, column=2).value == QUESTIONS[-1][0]
    policy = crypto_policy_markdown(a)
    assert a.regulation.key_establishment.isoformat() in policy and "FIPS 203" in policy and "Exceptions" in policy


def test_pipeline_writes_documents(example_path, tmp_path):
    from pqc_compass.pipeline import run
    files = run(example_path, tmp_path / "o").files
    for key in ("test_plan_md", "test_plan_json", "vendor_questionnaire_md", "vendor_questionnaire_xlsx",
                "crypto_policy_md"):
        assert files[key].exists() and files[key].stat().st_size > 500, key
