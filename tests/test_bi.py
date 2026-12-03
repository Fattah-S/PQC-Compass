import csv
import io

from openpyxl import load_workbook

from pqc_compass.pipeline import run
from pqc_compass.reporting.bi import TABLES


def test_bi_outputs(example_path, tmp_path):
    res = run(example_path, tmp_path)
    for t in TABLES:
        assert (tmp_path / "bi" / f"{t}.csv").exists()
    rows = list(csv.DictReader(io.StringIO((tmp_path / "bi" / "systems.csv").read_text())))
    assert len(rows) == 12 and rows[0]["organization"] == "Nile Example Bank"
    assert {"risk_score", "priority", "agility_score", "readiness_pct"} <= set(rows[0])
    sim = list(csv.DictReader(io.StringIO((tmp_path / "bi" / "simulation_summary.csv").read_text())))
    assert {r["scenario"] for r in sim} == {"crqc", "rsa", "ecc", "lattice", "sha256"}
    wb = load_workbook(res.files["xlsx"])
    assert wb.sheetnames[:3] == ["Summary", "Inventory", "Crypto components"]
    inv = wb["Inventory"]
    assert inv.auto_filter.ref and inv.freeze_panes == "A2"
    assert inv.max_row == 13
    assert "Vendors" in wb.sheetnames and "Journey" in wb.sheetnames
