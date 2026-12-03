from pqc_compass.core.agility import org_agility
from pqc_compass.core.breaksim import SCENARIOS, emergency_playbook_markdown, simulate, simulate_all
from pqc_compass.core.inventory import load_inventory, parse_inventory
from pqc_compass.core.risk_engine import assess
from pqc_compass.core.vendors import assess_vendors


def _a(path):
    return assess(load_inventory(path))


def test_crqc_scenario(example_path):
    sim = simulate(_a(example_path), "crqc")
    hit = {s.asset_id for s in sim.broken}
    assert "online-banking" in hit and "atm-firmware" in hit
    atm = next(s for s in sim.broken if s.asset_id == "atm-firmware")
    assert atm.hardcoded and atm.days >= 180 and atm.wave == "beyond 90 days"
    ssh = next(s for s in sim.broken if s.asset_id == "admin-ssh")
    assert ssh.days == 2 and ssh.wave == "72 hours"
    assert sim.time_to_recover_days == max(sim.by_owner.values())
    assert 0 <= sim.recoverability <= 1


def test_hybrid_survives_lattice_break(example_later_path):
    sim = simulate(_a(example_later_path), "lattice")
    impacts = {s.asset_id: s.impact for s in sim.systems}
    assert impacts["online-banking"] == "degraded"       # X25519MLKEM768 keeps its classical half
    assert all(s.days == 0 for s in sim.systems if s.impact == "degraded")


def test_progress_shortens_recovery(example_path, example_later_path):
    before, after = simulate(_a(example_path), "crqc"), simulate(_a(example_later_path), "crqc")
    assert len(after.broken) < len(before.broken)


def test_every_scenario_and_playbook(example_path):
    sims = simulate_all(_a(example_path))
    assert set(sims) == set(SCENARIOS)
    md = emergency_playbook_markdown(sims["crqc"])
    for text in ("## Roles", "Hour 0-4", "## Systems in order", "## Will fail the 72-hour target", "Tabletop"):
        assert text in md


def test_vendor_risk(example_path, example_later_path):
    v1 = {v.name: v for v in assess_vendors(_a(example_path))}
    assert v1["Example Networks"].rating == "high"
    assert any("contract clauses" in a for a in v1["Example Payments Vendor"].actions)
    v2 = {v.name: v for v in assess_vendors(_a(example_later_path))}
    assert any("after this system's deadline" in i for i in v2["Example Payments Vendor"].issues)
    assert v2["Example SaaS"].rating == "low"


def test_unlisted_vendor_and_delay():
    inv = parse_inventory({"organization": {"name": "T"}, "assets": [
        {"id": "x", "type": "application", "vendor": "Acme", "crypto_agility": "high", "criticality": "high",
         "crypto": {"key_exchange": "RSA-2048"}}]})
    vs = assess_vendors(assess(inv))
    assert vs[0].name == "Acme" and "not assessed" in vs[0].issues[0]
    sim = simulate(assess(inv), "rsa")
    assert sim.broken[0].days == 2 + 30   # high agility + unknown vendor roadmap


def test_recoverability_feeds_agility(example_path):
    ag = org_agility(_a(example_path))
    assert "recoverability" in ag.process
