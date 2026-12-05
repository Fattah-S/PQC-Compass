"""Live Excel assessment: structure, and (with LibreOffice installed) recalculated results equal the engine's."""

import datetime as dt
import re
import shutil
import subprocess
import warnings

import pytest
from openpyxl import load_workbook

from pqc_compass.cli import main
from pqc_compass.core.agility import asset_agility, org_agility
from pqc_compass.core.breaksim import simulate
from pqc_compass.core.inventory import load_inventory
from pqc_compass.core.risk_engine import assess
from pqc_compass.core.testplan import build_test_plan
from pqc_compass.core.vendors import assess_vendors
from pqc_compass.reporting.workbook import CYCLES, build_workbook, cycle_for

NEWER_FUNCTIONS = re.compile(r"(?<![A-Z.])(IFS|SWITCH|TEXTJOIN|FILTER|XLOOKUP|LET|SORT|UNIQUE)\(")
SOFFICE = shutil.which("soffice") or shutil.which("libreoffice")


def test_blank_template_structure(tmp_path):
    wb = load_workbook(build_workbook(tmp_path / "t.xlsx"))
    assert wb.sheetnames == ["Start here", "Dashboard", "Lists", "Settings", "Algorithms", "Vendors", "Systems", "Crypto",
                             "Results", "Test plan"]
    assert wb["Lists"].sheet_state == "hidden"
    assert wb["Systems"]["A5"].value is None
    assert wb["Crypto"]["D5"].value.startswith("=IF(")           # status is a formula, not a value
    assert "nist_i2" in wb["Results"]["AU5"].value and "nist_g5" in wb["Results"]["AU5"].value
    assert wb.calculation.fullCalcOnLoad
    assert len(wb["Dashboard"]._charts) == 4
    names = set(wb.defined_names)
    assert {"alg_key", "cr_sys", "res_score", "crqc_year", "nist_g5", "nist_i2"} <= names
    # every formula avoids functions that older Excel or LibreOffice lack
    for ws in wb.worksheets:
        for row in ws.iter_rows(min_row=1, max_row=8):
            for c in row:
                if isinstance(c.value, str) and c.value.startswith("="):
                    assert not NEWER_FUNCTIONS.search(c.value), c.value


def test_prefilled_from_inventory(example_path, tmp_path):
    inv = load_inventory(example_path)
    wb = load_workbook(build_workbook(tmp_path / "p.xlsx", inv))
    sy, cr = wb["Systems"], wb["Crypto"]
    assert sy["A5"].value == inv.assets[0].id
    assert sum(1 for r in sy.iter_rows(min_row=5, max_col=1, values_only=True) if r[0]) == len(inv.assets)
    assert sum(1 for r in cr.iter_rows(min_row=5, max_col=1, values_only=True) if r[0]) == \
        sum(len(a.components) for a in inv.assets)
    keys = {r[0].value for r in wb["Algorithms"].iter_rows(min_row=5, max_col=1)}
    assert keys  # algorithm table generated from the rule engine


def test_cycle_for():
    d = dt.date(2027, 6, 3)
    assert cycle_for([], d) == CYCLES[0]
    assert cycle_for([dt.date(2026, 12, 3)], d) == CYCLES[1]
    assert cycle_for([dt.date(2025, 1, 1)], d) == CYCLES[2]


def test_cli_and_pipeline(example_path, tmp_path):
    assert main(["workbook", str(example_path), "-o", str(tmp_path / "w.xlsx")]) == 0
    assert (tmp_path / "w.xlsx").stat().st_size > 10000
    from pqc_compass.pipeline import run
    assert run(example_path, tmp_path / "out").files["assessment_xlsx"].exists()


def _recalculate(src, out_dir):
    subprocess.run([SOFFICE, "--headless", "--convert-to", "xlsx:Calc MS Excel 2007 XML", "--outdir", str(out_dir), str(src)],
                   check=True, capture_output=True, timeout=180)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return load_workbook(out_dir / src.name, data_only=True)


@pytest.mark.skipif(SOFFICE is None, reason="LibreOffice not installed")
@pytest.mark.parametrize("fixture,previous", [("example_path", None), ("example_later_path", dt.date(2026, 12, 3))])
def test_recalculated_results_match_engine(fixture, previous, request, tmp_path):
    inv = load_inventory(request.getfixturevalue(fixture))
    cycle = cycle_for([previous] if previous else [], inv.assessment_date)
    wb = _recalculate(build_workbook(tmp_path / "w.xlsx", inv, cycle), tmp_path / "out")
    a = assess(inv)
    rows = {r[0]: r for r in wb["Results"].iter_rows(min_row=5, max_row=204, max_col=40, values_only=True) if r[0]}
    for r in a.risks:
        x = rows[r.asset.id]
        # Python rounds binary floats half-to-even, spreadsheets round half-up: allow one step of 0.1
        assert x[9] == pytest.approx(r.score, abs=0.11), r.asset.id
        assert x[10] == r.priority, r.asset.id
        assert x[3] == r.risk_level, r.asset.id
        assert x[11] == pytest.approx(round(100 * r.readiness, 1), abs=0.11), r.asset.id
        assert x[12] == ("yes" if r.mosca_at_risk else "no"), r.asset.id
        assert x[19] == pytest.approx(asset_agility(r, inv.vendor(r.asset.vendor)).score, abs=0.11), r.asset.id
        assert x[28] == int(r.critical) and x[29] == int(r.asymmetric_ready), r.asset.id
        needed = x[30].date() if isinstance(x[30], dt.datetime) else x[30]
        assert (needed or "") == (r.needed_by or ""), r.asset.id
        assert x[31] == ("yes" if r.deadline_at_risk else "no"), r.asset.id
        assert (x[32] or "") == "; ".join(r.blockers), r.asset.id
    d = wb["Dashboard"]
    m = {d[f"Q{i}"].value: d[f"R{i}"].value for i in range(5, 36)}
    history = ([{"assessment_date": previous.isoformat()}] if previous else []) + \
        [{"assessment_date": inv.assessment_date.isoformat()}]
    oa = org_agility(a, history)
    sim, rsa = simulate(a, "crqc"), simulate(a, "rsa")
    assert m["readiness"] == pytest.approx(a.readiness_pct, abs=0.01)
    assert m["crit_ready"] == pytest.approx(a.critical_readiness_pct, abs=0.01)
    assert m["weighted_ready"] == pytest.approx(a.weighted_readiness_pct, abs=0.11)
    assert m["blockers"] == len(a.critical_blockers)
    assert m["deadline_risk"] == sum(r.deadline_at_risk for r in a.risks)
    assert m["risk_removed"] == pytest.approx(a.risk_reduction_pct, abs=0.11)
    assert m["sys_ready"] == pytest.approx(a.assets_ready_pct, abs=0.01)
    assert m["hndl"] == sum(r.mosca_at_risk for r in a.risks)
    assert m["agility"] == pytest.approx(oa.score, abs=0.11)
    assert m["level"] == oa.level
    assert m["ttr_q"] == sim.time_to_recover_days and m["ttr_r"] == rsa.time_to_recover_days
    assert m["crit72"] == pytest.approx(sim.critical_in_72h_pct, abs=0.01)
    assert m["recover"] == pytest.approx(sim.recoverability, abs=0.001)
    assert m["hit_q"] == len(sim.broken) and m["hit_r"] == len(rsa.broken)
    vendors = assess_vendors(a)
    xv = {r[0]: (r[8], r[10]) for r in wb["Vendors"].iter_rows(min_row=5, max_col=12, values_only=True) if r[0]}
    for v in vendors:
        rating, needed = xv[v.name]
        needed = needed.date().isoformat() if isinstance(needed, dt.datetime) else (needed or None)
        assert (rating, needed) == (v.rating, v.needed_by), v.name
    assert m["vend_high"] == sum(v.rating == "high" for v in vendors)
    plans = {p.asset_id: p for p in build_test_plan(a)}
    tp = {r[0]: r for r in wb["Test plan"].iter_rows(min_row=5, max_row=204, max_col=15, values_only=True) if r[0]}
    for sid, p in plans.items():
        x = tp[sid]
        statuses = {t.key: t.status for t in p.tests}
        got = {k: v for k, v in zip(("interop", "performance", "rollback", "module", "negotiation", "signatures"), x[4:10])
               if v}
        assert got == statuses, sid
        assert (x[10], x[11], x[13], x[14]) == (len(p.tests), p.passed, "yes" if p.ready_to_switch else "no",
                                                 p.next_test), sid
    assert m["tests_ready"] == sum(p.ready_to_switch for p in plans.values())
    fc = a.finding_counts()
    assert m["findings_current"] == fc["current"] and m["findings_p1"] == fc["P1"]
    assert m["tests_scope"] == sum(p.in_scope for p in plans.values())


@pytest.mark.skipif(SOFFICE is None, reason="LibreOffice not installed")
def test_blank_template_has_no_errors(tmp_path):
    wb = _recalculate(build_workbook(tmp_path / "b.xlsx"), tmp_path / "out")
    for ws in wb.worksheets:
        for row in ws.iter_rows(values_only=True):
            assert not any(isinstance(v, str) and v.startswith("#") for v in row), ws.title
    assert wb["Dashboard"]["R14"].value == 0
