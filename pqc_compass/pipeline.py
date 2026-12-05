"""End-to-end run: inventory -> classification -> risk -> roadmap -> reports."""

from __future__ import annotations

import datetime as dt
import json
from dataclasses import dataclass
from pathlib import Path

from .core.agility import OrgAgility, org_agility
from .core.breaksim import SimulationResult, emergency_playbook_markdown, simulate_all
from .core.cbom_import import load_any
from .core.hardware import HardwareItem, budget_by_year, build_hardware_plan, hardware_markdown
from .core.inventory import Inventory
from .core.remediation import Playbook, build_playbooks, playbooks_markdown
from .core.risk_engine import Assessment, RiskConfig, assess
from .core.roadmap_gen import Phase, build_roadmap
from .core.testplan import build_test_plan, plan_markdown
from .core.vendors import VendorRisk, assess_vendors, vendor_markdown
from .reporting.bi import build_tables, write_csvs, write_xlsx, zip_tables
from .reporting.cbom import build_cbom
from .reporting.dashboard import write_dashboard
from .reporting.documents import crypto_policy_markdown, vendor_questionnaire_markdown, write_vendor_questionnaire_xlsx
from .reporting.executive import executive_summary
from .reporting.workbook import build_workbook, cycle_for
from .reporting.writers import update_history, write_risk_register, write_roadmap


@dataclass
class RunResult:
    assessment: Assessment
    phases: list[Phase]
    playbooks: list[Playbook]
    hardware: list[HardwareItem]
    agility: OrgAgility
    simulations: dict[str, SimulationResult]
    vendors: list[VendorRisk]
    summary_text: str
    files: dict[str, Path]


def summary_markdown(assessment: Assessment, phases: list[Phase], text: str,
                     hardware: list[HardwareItem] | None = None, agility: OrgAgility | None = None,
                     sims: dict[str, SimulationResult] | None = None, vendors: list[VendorRisk] | None = None) -> str:
    s = assessment.summary()
    hardware = hardware or []
    replace = [h for h in hardware if h.support == "no"]
    budget = sum(h.cost or 0 for h in replace)
    rows = "\n".join(f"| {k} | {v} |" for k, v in s["status_counts"].items())
    return f"""# PQC readiness summary: {s['organization']}

Assessment date: {s['assessment_date']}

| Metric | Value |
|---|---|
| Quantum readiness (components) | **{s['readiness_pct']}%** |
| Crypto-agility (end goal) | {f"**{agility.score}/100**, level {agility.level} {agility.level_name}" if agility else "n/a"} |
| Quantum risk removed | {s['risk_reduction_pct']}% |
| Systems fully quantum-ready | {s['assets_ready_pct']}% |
| Systems at harvest-now-decrypt-later risk | {s['mosca_at_risk_assets']} |
| Systems without forward secrecy | {s['no_forward_secrecy_assets']} |
| Findings exploitable today (current) | {s['findings_current']} |
| Quantum transition findings P1 / P2 / P3 | {' / '.join(str(assessment.finding_counts()[k]) for k in ('P1', 'P2', 'P3'))} |
| Hardware to replace / update / ask vendor | {len(replace)} / {sum(h.support == 'update' for h in hardware)} / {sum(h.support == 'unknown' for h in hardware)} |
| Replacement budget (recorded costs) | {budget:,.0f} |
| Total risk score | {s['total_risk_score']} |

## Executive summary

{text}

{_agility_md(agility)}
{_break_md(sims, vendors)}
## Forward secrecy vs harvest-now-decrypt-later

- **No forward secrecy** (static RSA key exchange): anyone who records the traffic and later gets the server's private
  key can decrypt it, today or years later. That is also the only case where passive decryption with the server key works.
- **Forward secrecy** (ECDHE/DHE): each session uses a throw-away key, so a stolen server key does not open old traffic
  and passive decryption stops working. But ECDHE is elliptic-curve: a quantum computer can solve each recorded key
  exchange, so traffic recorded today is still exposed.
- **Hybrid ML-KEM** (X25519MLKEM768): keeps forward secrecy and resists quantum attack. This is the target state.

## Crypto status

| Status | Components |
|---|---|
{rows}

See `roadmap.md` for the phased plan, `remediation.md` for where to change each system, `test_plan.md` for what to
prove before switching, `vendor_questionnaire.md` / `.xlsx` for suppliers, `crypto_policy.md` for a draft policy, and
`dashboard.html` for the visual report.
"""


def _agility_md(ag: OrgAgility | None) -> str:
    if ag is None:
        return ""
    lines = ["## Crypto-agility", "", f"Level {ag.level} of 5, **{ag.level_name}**: {ag.level_meaning}", ""]
    if ag.next_level:
        lines += [f"Next level: {ag.next_level}", ""]
    if ag.top_blockers:
        lines += ["Top blockers:", ""] + [f"- {b} ({c} system(s))" for b, c in ag.top_blockers] + [""]
    for n in ag.notes:
        lines += [f"> {n}", ""]
    return "\n".join(lines)


def _break_md(sims: dict[str, SimulationResult] | None, vendors: list[VendorRisk] | None) -> str:
    lines: list[str] = []
    if sims:
        lines += ["## Prepare for the break", "", "If an algorithm broke today (see `emergency_playbook.md`):", "",
                  "| Scenario | Systems hit | Time to recover | Critical fixed in 72 h |", "|---|---|---|---|"]
        lines += [f"| {s.scenario.title} | {len(s.broken)} | {s.time_to_recover_days} days | {s.critical_in_72h_pct}% |"
                  for s in sims.values()]
        lines.append("")
    risky = [v for v in vendors or [] if v.rating == "high"]
    if risky:
        lines += [f"High-risk vendors: {', '.join(v.name for v in risky)} (see roadmap.md, third-party section).", ""]
    return "\n".join(lines)


def _read_history(path: Path) -> list[dict]:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    except json.JSONDecodeError:
        return []


def run(inventory: Inventory | str | Path, out_dir: str | Path, config: RiskConfig | None = None,
        history_path: str | Path | None = None) -> RunResult:
    inv = inventory if isinstance(inventory, Inventory) else load_any(inventory)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    assessment = assess(inv, config)
    phases = build_roadmap(assessment)
    text = executive_summary(assessment, phases)

    files: dict[str, Path] = {}
    cbom_path = out / "cbom.cdx.json"
    cbom_path.write_text(json.dumps(build_cbom(assessment), indent=2), encoding="utf-8")
    files["cbom"] = cbom_path
    files["risk_register_csv"], files["risk_register_json"] = write_risk_register(assessment, out)
    files["roadmap_md"], files["roadmap_json"] = write_roadmap(assessment, phases, out)
    hardware = build_hardware_plan(assessment)
    vendors = assess_vendors(assessment)
    with files["roadmap_md"].open("a", encoding="utf-8") as fh:
        fh.write("\n".join(hardware_markdown(hardware) + vendor_markdown(vendors)) + "\n")
    files["vendor_risk_json"] = out / "vendor_risk.json"
    files["vendor_risk_json"].write_text(json.dumps([v.to_dict() for v in vendors], indent=2), encoding="utf-8")
    sims = simulate_all(assessment)
    files["break_simulation_json"] = out / "break_simulation.json"
    files["break_simulation_json"].write_text(json.dumps({k: v.to_dict() for k, v in sims.items()}, indent=2),
                                              encoding="utf-8")
    files["emergency_playbook_md"] = out / "emergency_playbook.md"
    files["emergency_playbook_md"].write_text(emergency_playbook_markdown(sims["crqc"]), encoding="utf-8")
    files["hardware_plan_json"] = out / "hardware_plan.json"
    files["hardware_plan_json"].write_text(json.dumps({"items": [h.to_dict() for h in hardware],
                                                       "budget_by_year": budget_by_year(hardware)}, indent=2), encoding="utf-8")
    tests = build_test_plan(assessment)
    files["test_plan_md"] = out / "test_plan.md"
    files["test_plan_md"].write_text(plan_markdown(tests, inv.organization), encoding="utf-8")
    files["test_plan_json"] = out / "test_plan.json"
    files["test_plan_json"].write_text(json.dumps([t.to_dict() for t in tests], indent=2), encoding="utf-8")
    files["vendor_questionnaire_md"] = out / "vendor_questionnaire.md"
    files["vendor_questionnaire_md"].write_text(vendor_questionnaire_markdown(assessment, vendors), encoding="utf-8")
    files["vendor_questionnaire_xlsx"] = write_vendor_questionnaire_xlsx(assessment, vendors, out / "vendor_questionnaire.xlsx")
    files["crypto_policy_md"] = out / "crypto_policy.md"
    files["crypto_policy_md"].write_text(crypto_policy_markdown(assessment), encoding="utf-8")
    playbooks = build_playbooks(assessment.risks)
    files["remediation_md"] = out / "remediation.md"
    files["remediation_md"].write_text(playbooks_markdown(playbooks, inv.organization), encoding="utf-8")
    files["remediation_json"] = out / "remediation.json"
    files["remediation_json"].write_text(json.dumps([p.to_dict() for p in playbooks], indent=2), encoding="utf-8")
    prev = [h for h in _read_history(Path(history_path)) if h.get("assessment_date") != inv.assessment_date.isoformat()] \
        if history_path else []
    agility = org_agility(assessment, prev + [{"assessment_date": inv.assessment_date.isoformat()}])
    files["agility_json"] = out / "agility.json"
    files["agility_json"].write_text(json.dumps(agility.to_dict(), indent=2), encoding="utf-8")
    history = update_history(assessment, phases, Path(history_path), agility) if history_path else []
    files["dashboard"] = write_dashboard(assessment, phases, out, history, hardware, agility, sims, vendors)
    tables = build_tables(assessment, phases, hardware, agility, sims, vendors,
                          history or [{**assessment.summary(), "agility_score": agility.score, "agility_level": agility.level}])
    files["bi_csv_dir"] = write_csvs(tables, out / "bi")
    files["bi_zip"] = out / "bi-data.zip"
    files["bi_zip"].write_bytes(zip_tables(tables))
    s_ = assessment.summary()
    files["xlsx"] = write_xlsx(tables, out / "results.xlsx", {
        "Organization": s_["organization"], "Assessment date": s_["assessment_date"],
        "Quantum readiness, components (%)": s_["readiness_pct"],
        "Critical systems ready (%)": s_["critical_readiness_pct"], "Risk-weighted readiness (%)": s_["weighted_readiness_pct"],
        "Critical blockers": s_["critical_blockers"], "Quantum risk removed (%)": s_["risk_reduction_pct"],
        "Threat horizon (CRQC year, scenario)": f"{assessment.regulation.crqc_year} ({assessment.regulation.crqc_scenario})",
        "Regulatory profile": assessment.regulation.profile.name,
        "Crypto-agility score": agility.score, "Maturity level": f"{agility.level} {agility.level_name}",
        "Systems": s_["assets"], "Systems at HNDL risk": s_["mosca_at_risk_assets"],
        "Time to recover if RSA/ECC broke (days)": sims["crqc"].time_to_recover_days,
        "High-risk vendors": sum(v.rating == "high" for v in vendors)})
    prev_dates = [dt.date.fromisoformat(h["assessment_date"]) for h in prev if h.get("assessment_date")]
    files["assessment_xlsx"] = build_workbook(out / "assessment.xlsx", inv, cycle_for(prev_dates, inv.assessment_date),
                                              assessment.config.crqc_year)
    files["summary"] = out / "summary.md"
    files["summary"].write_text(summary_markdown(assessment, phases, text, hardware, agility, sims, vendors), encoding="utf-8")
    if history_path:
        files["history"] = Path(history_path)
    return RunResult(assessment, phases, playbooks, hardware, agility, sims, vendors, text, files)
