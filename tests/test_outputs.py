import json
from pathlib import Path

from pqc_compass.cli import main
from pqc_compass.pipeline import run

ROOT = Path(__file__).resolve().parents[1]


def test_full_run_writes_all_outputs(tmp_path):
    hist = tmp_path / "history.json"
    run(ROOT / "examples" / "nile_bank.yaml", tmp_path / "a", history_path=hist)
    res = run(ROOT / "examples" / "nile_bank_2027-06.yaml", tmp_path / "b", history_path=hist)
    for f in res.files.values():
        assert f.exists() and f.stat().st_size > 0
    history = json.loads(hist.read_text())
    assert [h["assessment_date"] for h in history] == ["2026-12-03", "2027-06-03"]
    assert "Readiness trend" in res.files["dashboard"].read_text()


def test_cbom_is_valid_cyclonedx_1_7(tmp_path):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    res = run(ROOT / "examples" / "nile_bank.yaml", tmp_path)
    doc = res.files["cbom"].read_text()
    assert JsonStrictValidator(SchemaVersion.V1_7).validate_str(doc) is None
    bom = json.loads(doc)
    crypto = [c for c in bom["components"] if c["type"] == "cryptographic-asset"]
    assert crypto and all("cryptoProperties" in c for c in crypto)
    assert len(bom["dependencies"]) == 12


def test_cli_assess_and_fail_under(tmp_path, capsys):
    ex = str(ROOT / "examples" / "nile_bank.yaml")
    assert main(["assess", ex, "-o", str(tmp_path)]) == 0
    assert "Quantum readiness" in capsys.readouterr().out
    assert main(["assess", ex, "-o", str(tmp_path), "--fail-under", "99"]) == 3


def test_cli_init(tmp_path):
    dest = tmp_path / "inv.yaml"
    assert main(["init", str(dest)]) == 0
    assert main(["assess", str(dest), "-o", str(tmp_path / "out")]) == 0


def test_template_copies_are_identical():
    assert (ROOT / "templates" / "manual_input.yaml").read_text() == \
        (ROOT / "pqc_compass" / "data" / "manual_input.yaml").read_text()


def test_bundled_examples_match_repo_examples():
    for name in ("nile_bank.yaml", "nile_bank_2027-06.yaml"):
        assert (ROOT / "examples" / name).read_text() == (ROOT / "pqc_compass" / "data" / "examples" / name).read_text()
