"""Deterministic executive summary (no model, no network): every sentence comes from computed results."""

from __future__ import annotations

from ..core.risk_engine import Assessment
from ..core.roadmap_gen import Phase


def _facts(assessment: Assessment, phases: list[Phase], top: int = 8) -> dict:
    s = assessment.summary()
    return {
        "summary": s,
        "top_risks": [
            {"system": r.asset.name, "type": r.asset.type, "priority": r.priority, "score": r.score,
             "hndl_at_risk": r.mosca_at_risk,
             "findings": [f"{f.role}: {f.algorithm} ({f.status})" for f in r.findings]}
            for r in assessment.risks[:top] if r.score > 0
        ],
        "phases": [{"phase": p.title, "target": p.target, "progress_pct": p.progress_pct, "open_items": len(p.items)}
                   for p in phases],
    }


def executive_summary(assessment: Assessment, phases: list[Phase]) -> str:
    """Deterministic executive summary built only from the rule-based results."""
    f = _facts(assessment, phases, top=3)
    s = f["summary"]
    lines = [
        (f"{s['organization']} is {s['readiness_pct']}% quantum-ready by component count across {s['crypto_components']} "
        f"crypto components in {s['assets']} systems; weighted by business impact it is {s['weighted_readiness_pct']}%, "
        f"{s['critical_readiness_pct']}% of critical systems have quantum-safe asymmetric crypto, and "
        f"{s['risk_reduction_pct']}% of the quantum risk is removed."),
    ]
    if assessment.critical_blockers:
        b = assessment.critical_blockers
        lines.append(f"{len(b)} critical system(s) are blocked ({', '.join(r.asset.name for r in b[:4])}): their "
                     "vulnerable crypto cannot simply be switched, so they set the real pace of the programme.")
    if s["mosca_at_risk_assets"]:
        lines.append(f"{s['mosca_at_risk_assets']} system(s) carry data that must stay secret beyond the time left to "
                     "migrate (Mosca's inequality): traffic recorded today could be decrypted later. Start there.")
    no_pfs = [r.asset.name for r in assessment.risks if r.no_pfs]
    if no_pfs:
        lines.append(f"{len(no_pfs)} system(s) have no forward secrecy ({', '.join(no_pfs[:4])}): a single stolen private "
                     "key would decrypt all recorded traffic, so remove static RSA key exchange first.")
    pending = [r for r in assessment.risks if r.needs_interim and not r.interim_applied]
    if pending:
        lines.append(f"{len(pending)} high-risk system(s) need interim isolation or compensating controls now, "
                     "because they are hard to migrate or their data is already exposed to harvest-now-decrypt-later: " + ", ".join(r.asset.name for r in pending[:4]) + ".")
    if f["top_risks"]:
        tops = ", ".join(f"{t['system']} ({t['priority']}, {t['score']})" for t in f["top_risks"])
        lines.append(f"Highest-priority systems: {tops}.")
    nxt = next((p for p in f["phases"] if p["progress_pct"] < 100), None)
    if nxt:
        lines.append(f"Next milestone: \"{nxt['phase']}\", currently {nxt['progress_pct']}% done, target {nxt['target']}.")
    return " ".join(lines)
