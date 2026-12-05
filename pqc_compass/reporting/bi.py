"""BI-ready exports: tidy tables (CSV), an Excel workbook, and the same tables over the web API.

Every table is "tidy": one row per entity, stable snake_case column names, and the
``organization`` and ``assessment_date`` columns on every row, so files from several
assessments can simply be appended in Power BI, Tableau or Excel. The schema is
documented in ``docs/bi/schema.md``; columns are only ever added, never renamed.
"""

from __future__ import annotations

import csv
import io
import zipfile
from pathlib import Path

SCHEMA_VERSION = "1"
TABLES = ("systems", "components", "findings", "tls_issues", "phases", "work_items", "hardware", "vendors",
          "simulation_summary", "simulation", "agility", "history")


def build_tables(assessment, phases, hardware=None, agility=None, sims=None, vendors=None,
                 history: list[dict] | None = None) -> dict[str, list[dict]]:
    inv = assessment.inventory
    base = {"organization": inv.organization, "assessment_date": inv.assessment_date.isoformat()}
    ag_by_id = {a.asset_id: a for a in (agility.assets if agility else [])}
    t: dict[str, list[dict]] = {k: [] for k in TABLES}
    for r in assessment.risks:
        a = r.asset
        ag = ag_by_id.get(a.id)
        t["systems"].append({
            **base, "asset_id": a.id, "name": a.name, "type": a.type, "owner": a.owner or "", "exposure": a.exposure,
            "criticality": a.criticality, "crypto_agility": a.crypto_agility, "platform": a.platform or "",
            "vendor": a.vendor or "", "data_lifetime_years": a.data_lifetime_years, "risk_score": r.score,
            "priority": r.priority, "risk_level": r.risk_level,
            "impact_confidentiality": a.impact_confidentiality or "", "impact_integrity": a.impact_integrity or "",
            "readiness_pct": round(r.readiness * 100, 1), "worst_status": r.worst_status.value,
            "hndl_at_risk": r.mosca_at_risk, "no_forward_secrecy": r.no_pfs,
            "agility_score": ag.score if ag else None, "interim_needed": r.needs_interim, "interim_applied": r.interim_applied,
            "hardware_pqc_support": a.hardware_pqc_support or "", "pqc_support_verified": a.pqc_support_verified,
            "critical": r.critical, "needed_by": r.needed_by.isoformat() if r.needed_by else "",
            "deadline_at_risk": r.deadline_at_risk, "blockers": "; ".join(r.blockers),
            "end_of_support": a.end_of_support.isoformat() if a.end_of_support else "",
            "tls_issue_count": sum(i.severity != "info" for i in a.tls_issues)})
        for c in a.components:
            t["components"].append({**base, "asset_id": a.id, "role": c.role.value, "algorithm": c.name, "family": c.family,
                                    "status": c.status.value, "quantum_ready": c.status.is_ready,
                                    "nist_level": c.nist_quantum_level})
        for f in r.findings:
            t["findings"].append({**base, "asset_id": a.id, "role": f.role, "algorithm": f.algorithm, "status": f.status,
                                  "kind": f.kind, "urgency": f.urgency, "recommendation": f.recommendation})
        for i in a.tls_issues:
            t["tls_issues"].append({**base, "asset_id": a.id, "severity": i.severity, "code": i.code, "detail": i.detail,
                                    "fix": i.fix})
    for p in phases:
        t["phases"].append({**base, "phase": p.number, "phase_key": p.key, "title": p.title, "target": p.target,
                            "progress_pct": p.progress_pct, "in_scope": p.in_scope, "done": p.ready,
                            "open_items": len(p.items)})
        for w in p.items:
            t["work_items"].append({**base, "phase": p.number, "phase_key": p.key, "asset_id": w.asset_id,
                                    "owner": w.owner or "", "role": w.role, "current": w.current, "status": w.status,
                                    "action": w.action, "risk_score": w.score, "priority": w.priority})
    for h in hardware or []:
        t["hardware"].append({**base, **{k: v for k, v in h.to_dict().items() if k != "asset_name"}})
    for v in vendors or []:
        prof = v.to_dict().get("profile", {})
        t["vendors"].append({**base, "vendor": v.name, "rating": v.rating, "systems": ";".join(v.systems),
                             "system_count": len(v.systems), "needed_by": v.needed_by or "", "max_risk_score": v.max_score,
                             "pqc_roadmap": prof.get("pqc_roadmap", ""), "pqc_available": prof.get("pqc_available") or "",
                             "agility_commitment": prof.get("agility_commitment", ""),
                             "support_until": prof.get("support_until") or "",
                             "contract_renewal": prof.get("contract_renewal") or "", "assessed": prof.get("assessed", False),
                             "issues": " ".join(v.issues), "actions": " ".join(v.actions)})
    for key, s in (sims or {}).items():
        t["simulation_summary"].append({**base, "scenario": key, "title": s.scenario.title, "systems_hit": len(s.broken),
                                        "degraded": len(s.systems) - len(s.broken), "unaffected": s.unaffected,
                                        "time_to_recover_days": s.time_to_recover_days,
                                        "critical_fixed_72h_pct": s.critical_in_72h_pct, "recoverability": s.recoverability})
        for x in s.systems:
            t["simulation"].append({**base, "scenario": key, "asset_id": x.asset_id, "owner": x.owner,
                                    "criticality": x.criticality, "impact": x.impact, "days": x.days, "wave": x.wave,
                                    "hardcoded": x.hardcoded, "action": x.action})
    if agility:
        t["agility"].append({**base, "agility_score": agility.score, "level": agility.level, "level_name": agility.level_name,
                             "next_level": agility.next_level or "", **{f"process_{k}": v for k, v in agility.process.items()},
                             "pqc_bases": ";".join(f"{k}:{v}" for k, v in agility.pqc_bases.items())})
    for h in history or []:
        t["history"].append({"organization": inv.organization, "assessment_date": h.get("assessment_date"),
                             "readiness_pct": h.get("readiness_pct"), "risk_reduction_pct": h.get("risk_reduction_pct"),
                             "critical_readiness_pct": h.get("critical_readiness_pct"),
                             "weighted_readiness_pct": h.get("weighted_readiness_pct"),
                             "assets_ready_pct": h.get("assets_ready_pct"), "total_risk_score": h.get("total_risk_score"),
                             "agility_score": h.get("agility_score"), "agility_level": h.get("agility_level")})
    return t


def to_csv(rows: list[dict]) -> str:
    buf = io.StringIO()
    if rows:
        cols = list(dict.fromkeys(k for r in rows for k in r))
        w = csv.DictWriter(buf, fieldnames=cols, lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({k: ("true" if v is True else "false" if v is False else v) for k, v in r.items()})
    return buf.getvalue()


def write_csvs(tables: dict[str, list[dict]], out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    for name, rows in tables.items():
        (out_dir / f"{name}.csv").write_text(to_csv(rows), encoding="utf-8")
    return out_dir


def zip_tables(tables: dict[str, list[dict]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, rows in tables.items():
            z.writestr(f"{name}.csv", to_csv(rows))
    return buf.getvalue()


# -- Excel ---------------------------------------------------------------------------------------
_FILL = {
    "critical": "F4C7C3", "high": "FBD9B5", "medium": "FFF2B3", "low": "D5ECD9", "none": "E8EAE9",
    "broken": "F4C7C3", "vulnerable": "FBD9B5", "unknown": "E8EAE9", "hybrid": "CDEBE7", "resistant": "D5ECD9",
    "72 hours": "D5ECD9", "30 days": "CDEBE7", "90 days": "FFF2B3", "beyond 90 days": "F4C7C3",
    "at-risk": "FBD9B5", "out-of-support": "F4C7C3", "on-track": "D5ECD9", "ask-vendor": "FFF2B3",
}
_COLOR_COLS = {"priority", "worst_status", "status", "rating", "wave", "severity"}
SHEETS = (("Inventory", "systems"), ("Crypto components", "components"), ("Risk register", "findings"),
          ("TLS issues", "tls_issues"), ("Roadmap phases", "phases"), ("Roadmap items", "work_items"),
          ("Hardware", "hardware"), ("Vendors", "vendors"), ("Simulation summary", "simulation_summary"),
          ("Simulation", "simulation"), ("Journey", "history"))


def write_xlsx(tables: dict[str, list[dict]], path: Path, summary: dict | None = None) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = "Summary"
    head = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="1F5F8B")
    ws["A1"] = "PQC-Compass results"
    ws["A1"].font = Font(bold=True, size=14)
    row = 3
    for k, v in (summary or {}).items():
        ws.cell(row=row, column=1, value=k).font = Font(bold=True)
        ws.cell(row=row, column=2, value=v)
        row += 1
    ws.cell(row=row + 1, column=1, value="Each sheet is a filterable table; the same data is in the CSV files "
                                         f"(schema version {SCHEMA_VERSION}, see docs/bi/schema.md).")
    ws.column_dimensions["A"].width = 42
    ws.column_dimensions["B"].width = 40
    for title, key in SHEETS:
        rows = tables.get(key) or []
        sh = wb.create_sheet(title)
        if not rows:
            sh["A1"] = "No data for this assessment."
            continue
        cols = list(dict.fromkeys(k for r in rows for k in r))
        for j, c in enumerate(cols, 1):
            cell = sh.cell(row=1, column=j, value=c)
            cell.font, cell.fill = head, head_fill
        for i, r in enumerate(rows, 2):
            for j, c in enumerate(cols, 1):
                v = r.get(c)
                cell = sh.cell(row=i, column=j, value=v)
                if c in _COLOR_COLS and isinstance(v, str) and v in _FILL:
                    cell.fill = PatternFill("solid", fgColor=_FILL[v])
                if isinstance(v, str) and len(v) > 60:
                    cell.alignment = Alignment(wrap_text=True, vertical="top")
        for j, c in enumerate(cols, 1):
            longest = max([len(str(c))] + [len(str(r.get(c, ""))) for r in rows[:200]])
            sh.column_dimensions[get_column_letter(j)].width = min(60, max(10, longest + 2))
        sh.freeze_panes = "A2"
        sh.auto_filter.ref = f"A1:{get_column_letter(len(cols))}{len(rows) + 1}"
    wb.save(path)
    return path
