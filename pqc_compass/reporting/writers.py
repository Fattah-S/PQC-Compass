"""Risk register, roadmap and summary writers, plus run history for progress tracking."""

from __future__ import annotations

import csv
import datetime as dt
import json
from pathlib import Path

from ..core.risk_engine import Assessment
from ..core.roadmap_gen import Phase

REGISTER_FIELDS = [
    "rank", "asset_id", "name", "type", "owner", "priority", "risk_level", "score", "worst_status", "readiness_pct",
    "mosca_at_risk", "exposure", "data_lifetime_years", "crypto_agility", "criticality", "open_findings", "top_action",
    "interim_controls", "compensating_controls_applied", "platform", "tls_issues",
]


def write_risk_register(assessment: Assessment, out_dir: Path) -> tuple[Path, Path]:
    rows = []
    for rank, r in enumerate(assessment.risks, 1):
        d = r.to_dict()
        rows.append({
            "rank": rank, **{k: d[k] for k in REGISTER_FIELDS if k in d},
            "open_findings": "; ".join(f"[{f.urgency or f.kind}] {f.role}:{f.algorithm} ({f.status})" for f in r.findings),
            "top_action": r.findings[0].recommendation if r.findings else "No action: quantum-ready",
            "interim_controls": " | ".join(r.interim_controls),
            "compensating_controls_applied": " | ".join(r.asset.compensating_controls),
            "platform": r.asset.platform or "",
            "tls_issues": " | ".join(f"[{i.severity}] {i.detail}" for i in r.asset.tls_issues),
        })
    csv_path = out_dir / "risk_register.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=REGISTER_FIELDS)
        w.writeheader()
        w.writerows(rows)
    json_path = out_dir / "risk_register.json"
    json_path.write_text(json.dumps({
        "summary": assessment.summary(),
        "config": assessment.config.__dict__,
        "regulation": assessment.regulation.to_dict() if assessment.regulation else None,
        "assets": [r.to_dict() for r in assessment.risks],
    }, indent=2), encoding="utf-8")
    return csv_path, json_path


def roadmap_markdown(assessment: Assessment, phases: list[Phase]) -> str:
    inv = assessment.inventory
    lines = [
        f"# PQC migration roadmap: {inv.organization}",
        "",
        (f"Assessment date: {inv.assessment_date.isoformat()} · Readiness: **{assessment.readiness_pct}%** of components, "
        f"**{assessment.critical_readiness_pct}%** of critical systems, **{assessment.weighted_readiness_pct}%** "
        f"risk-weighted · Risk removed: **{assessment.risk_reduction_pct}%**"),
        "",
    ]
    reg = assessment.regulation
    if reg:
        lines += [(f"Targets follow the **{reg.profile.name}** profile ({reg.profile.status}) with risk appetite "
                   f"{reg.risk_appetite}. Threat horizon for Mosca's inequality: quantum computer assumed in "
                   f"{reg.crqc_year} ({reg.crqc_scenario} scenario). These are separate inputs: the threat estimate "
                   "does not move regulatory dates and vice versa."), ""]
        lines += [f"- {n}" for n in reg.notes] + ([""] if reg.notes else [])
    if assessment.critical_blockers:
        lines += ["**Critical blockers**", "", "| System | Needed by | Why |", "|---|---|---|"]
        lines += [f"| {r.asset.name} (`{r.asset.id}`) | {r.needed_by.isoformat() if r.needed_by else '—'} | "
                  f"{'; '.join(r.blockers)} |" for r in assessment.critical_blockers] + [""]
    lines += [
        "| Phase | Target | Progress | Open items |",
        "|---|---|---|---|",
    ]
    for p in phases:
        lines.append(f"| {p.number}. {p.title} | {p.target} | {p.progress_pct}% ({p.ready}/{p.in_scope}) | {len(p.items)} |")
    for p in phases:
        lines += ["", f"## Phase {p.number}: {p.title}", "", f"**Goal:** {p.goal}", "",
                  f"**Target:** {p.target} · **Progress:** {p.progress_pct}% · **Exit criteria:** {p.exit_criteria}",
                  "", "**Requirements**", ""]
        lines += [f"- [ ] {req}" for req in p.requirements]
        if p.items:
            lines += ["", "**Work items (highest risk first)**", "",
                      "| # | Asset | Owner | Priority | Current | Action |", "|---|---|---|---|---|---|"]
            for i, it in enumerate(p.items, 1):
                lines.append(f"| {i} | {it.asset_name} (`{it.asset_id}`) | {it.owner or '—'} | {it.priority} ({it.score}) | "
                             f"{it.role}: {it.current} | {it.action} |")
        else:
            lines += ["", "_No open work items in this phase._"]
    return "\n".join(lines) + "\n"


def write_roadmap(assessment: Assessment, phases: list[Phase], out_dir: Path) -> tuple[Path, Path]:
    md = out_dir / "roadmap.md"
    md.write_text(roadmap_markdown(assessment, phases), encoding="utf-8")
    js = out_dir / "roadmap.json"
    js.write_text(json.dumps([p.to_dict() for p in phases], indent=2), encoding="utf-8")
    return md, js


def update_history(assessment: Assessment, phases: list[Phase], history_path: Path, agility=None) -> list[dict]:
    """Append this run to the history file so progress can be tracked over re-runs.

    A re-run on the same assessment date replaces that date's entry.
    """
    history: list[dict] = []
    if history_path.exists():
        try:
            history = json.loads(history_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            history = []
    s = assessment.summary()
    entry = {
        "assessment_date": s["assessment_date"],
        "recorded_at": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat(),
        "readiness_pct": s["readiness_pct"],
        "critical_readiness_pct": s["critical_readiness_pct"],
        "weighted_readiness_pct": s["weighted_readiness_pct"],
        "critical_blockers": s["critical_blockers"],
        "assets_ready_pct": s["assets_ready_pct"],
        "risk_reduction_pct": s["risk_reduction_pct"],
        "total_risk_score": s["total_risk_score"],
        "status_counts": s["status_counts"],
        "phase_progress": {p.key: p.progress_pct for p in phases},
    }
    if agility is not None:
        entry["agility_score"] = agility.score
        entry["agility_level"] = agility.level
    history = [h for h in history if h.get("assessment_date") != entry["assessment_date"]]
    history.append(entry)
    history.sort(key=lambda h: h["assessment_date"])
    history_path.parent.mkdir(parents=True, exist_ok=True)
    history_path.write_text(json.dumps(history, indent=2), encoding="utf-8")
    return history
