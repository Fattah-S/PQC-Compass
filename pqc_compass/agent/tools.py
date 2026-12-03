"""Read-only tools the assistant can call. Every number the agent reports comes from here."""

from __future__ import annotations

import copy
from collections.abc import Callable
from typing import Any

from ..core.breaksim import SCENARIOS, simulate
from ..core.classifier import Role, classify
from ..core.risk_engine import score_asset
from ..core.vendors import assess_vendors

TOOL_SPECS: list[dict] = [
    {"name": "get_summary", "description": "Overall PQC readiness, risk removed, crypto-agility score and maturity level, counts.",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "list_top_risks", "description": "Highest-risk systems with score, priority and main findings.",
     "parameters": {"type": "object", "properties": {"limit": {"type": "integer", "description": "How many (default 5)"}}}},
    {"name": "get_system", "description": "Full detail for one system: crypto components, findings, score factors, "
     "agility blockers, interim controls, TLS issues.",
     "parameters": {"type": "object", "properties": {"asset_id": {"type": "string"}}, "required": ["asset_id"]}},
    {"name": "get_remediation", "description": "Where and how to change crypto on a system: platform, files/policy paths, "
     "prerequisites and observe/visibility/hybrid/enforce configuration.",
     "parameters": {"type": "object", "properties": {"asset_id": {"type": "string"}}, "required": ["asset_id"]}},
    {"name": "get_roadmap", "description": "Roadmap phases with targets, progress and open work items.",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "get_agility", "description": "Crypto-agility score, maturity level, what is needed for the next level, top blockers.",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "get_hardware_plan", "description": "Devices that need a PQC update or replacement, due dates and budget.",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "simulate_break", "description": "Break simulation / tabletop: which systems fail if an algorithm broke today, "
     "estimated days to replace each, who does it, time to recover, systems that would fail the 72-hour target.",
     "parameters": {"type": "object", "properties": {
         "scenario": {"type": "string", "enum": list(SCENARIOS), "description": "crqc (RSA+ECC+DH), rsa, ecc, lattice, sha256"}},
         "required": ["scenario"]}},
    {"name": "get_vendor_risk", "description": "Third-party risk: each vendor's PQC roadmap, dates, agility commitment, "
     "rating, affected systems and contract/procurement actions.",
     "parameters": {"type": "object", "properties": {}}},
    {"name": "explain_algorithm", "description": "Rule-based classification of one algorithm in a role.",
     "parameters": {"type": "object", "properties": {
         "algorithm": {"type": "string"},
         "role": {"type": "string", "enum": [r.value for r in Role]}}, "required": ["algorithm", "role"]}},
    {"name": "what_if", "description": "Re-score a system after replacing algorithms in one role, e.g. "
     "key_exchange -> X25519MLKEM768. Returns old and new score.",
     "parameters": {"type": "object", "properties": {
         "asset_id": {"type": "string"},
         "role": {"type": "string", "enum": [r.value for r in Role]},
         "algorithms": {"type": "array", "items": {"type": "string"}}}, "required": ["asset_id", "role", "algorithms"]}},
]


def _risk(ctx, asset_id: str):
    for r in ctx.assessment.risks:
        if r.asset.id == asset_id or r.asset.name.lower() == str(asset_id).lower():
            return r
    raise KeyError(f"Unknown system '{asset_id}'. Known ids: " + ", ".join(r.asset.id for r in ctx.assessment.risks))


def get_summary(ctx) -> dict:
    s = ctx.assessment.summary()
    s["crypto_agility"] = {"score": ctx.agility.score, "level": ctx.agility.level, "level_name": ctx.agility.level_name}
    return s


def list_top_risks(ctx, limit: int = 5) -> list[dict]:
    return [{"asset_id": r.asset.id, "name": r.asset.name, "score": r.score, "priority": r.priority,
             "hndl_at_risk": r.mosca_at_risk, "no_forward_secrecy": r.no_pfs,
             "findings": [f"{f.role}: {f.algorithm} ({f.status})" for f in r.findings[:4]]}
            for r in ctx.assessment.risks[: max(1, min(int(limit or 5), 20))]]


def get_system(ctx, asset_id: str) -> dict:
    r = _risk(ctx, asset_id)
    d = r.to_dict()
    d["components"] = [{"role": c.role.value, "algorithm": c.name, "status": c.status.value, "reason": c.reason}
                       for c in r.asset.components]
    ag = next(a for a in ctx.agility.assets if a.asset_id == r.asset.id)
    d["agility"] = {"score": ag.score, "factors": ag.factors, "blockers": ag.blockers}
    return d


def get_remediation(ctx, asset_id: str) -> dict:
    r = _risk(ctx, asset_id)
    pb = next((p for p in ctx.playbooks if p.asset_id == r.asset.id), None)
    if pb is None:
        return {"asset_id": r.asset.id, "playbook": None,
                "note": "No key-exchange change needed, or not a network system. Findings: "
                        + "; ".join(f"{f.algorithm}: {f.recommendation}" for f in r.findings[:3])}
    return pb.to_dict()


def get_roadmap(ctx) -> list[dict]:
    return [{"phase": p.number, "title": p.title, "target": p.target, "progress_pct": p.progress_pct,
             "open_items": [f"{i.asset_name}: {i.current}" for i in p.items[:6]]} for p in ctx.phases]


def get_agility(ctx) -> dict:
    a = ctx.agility
    return {"score": a.score, "level": a.level, "level_name": a.level_name, "meaning": a.level_meaning,
            "next_level_needs": a.next_level, "process": a.process, "top_blockers": a.top_blockers,
            "pqc_families_by_hard_problem": a.pqc_bases, "notes": a.notes,
            "least_agile_systems": [{"asset_id": x.asset_id, "score": x.score, "blockers": x.blockers[:3]}
                                    for x in a.assets[:5]]}


def get_hardware_plan(ctx) -> list[dict]:
    return [h.to_dict() for h in ctx.hardware]


def simulate_break(ctx, scenario: str = "crqc") -> dict:
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario}'. Use one of: {', '.join(SCENARIOS)}")
    d = simulate(ctx.assessment, scenario).to_dict()
    d["systems"] = [{k: x[k] for k in ("asset_id", "owner", "criticality", "impact", "days", "wave", "action")}
                    for x in d["systems"]]
    return d


def get_vendor_risk(ctx) -> list[dict]:
    return [v.to_dict() for v in assess_vendors(ctx.assessment)]


def explain_algorithm(ctx, algorithm: str, role: str) -> dict:
    c = classify(algorithm, role)
    return {"algorithm": c.name, "role": c.role.value, "status": c.status.value, "family": c.family,
            "reason": c.reason, "recommendation": c.recommendation, "references": list(c.references)}


def what_if(ctx, asset_id: str, role: str, algorithms: list[str]) -> dict:
    r = _risk(ctx, asset_id)
    asset = copy.deepcopy(r.asset)
    asset.crypto[Role(role)] = [str(a) for a in algorithms]
    if asset.tls and Role(role) in (Role.KEY_EXCHANGE, Role.PROTOCOL):
        asset.tls = None  # the change replaces what the scanner saw
    asset.classify()
    new = score_asset(asset, ctx.assessment.config, ctx.assessment.inventory.assessment_date.year)
    return {"asset_id": r.asset.id, "change": {role: algorithms}, "old_score": r.score, "new_score": new.score,
            "old_priority": r.priority, "new_priority": new.priority,
            "remaining_findings": [f"{f.role}: {f.algorithm}" for f in new.findings]}


TOOLS: dict[str, Callable[..., Any]] = {
    "get_summary": get_summary, "list_top_risks": list_top_risks, "get_system": get_system,
    "get_remediation": get_remediation, "get_roadmap": get_roadmap, "get_agility": get_agility,
    "get_hardware_plan": get_hardware_plan, "explain_algorithm": explain_algorithm, "what_if": what_if,
    "simulate_break": simulate_break, "get_vendor_risk": get_vendor_risk,
}


def call_tool(ctx, name: str, args: dict | None) -> Any:
    if name not in TOOLS:
        return {"error": f"unknown tool {name}"}
    try:
        return TOOLS[name](ctx, **(args or {}))
    except (KeyError, ValueError, TypeError) as exc:
        return {"error": str(exc.args[0]) if exc.args else type(exc).__name__}
