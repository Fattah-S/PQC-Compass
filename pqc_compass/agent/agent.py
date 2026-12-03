"""The assistant agent loop.

The agent never invents numbers: it answers by calling read-only tools over the
rule-based engine. With an LLM provider configured it plans tool calls itself;
without one it routes the question by keywords and formats tool results.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from ..core.agility import OrgAgility, org_agility
from ..core.hardware import HardwareItem, build_hardware_plan
from ..core.remediation import Playbook, build_playbooks
from ..core.risk_engine import Assessment
from ..core.roadmap_gen import Phase, build_roadmap
from .providers import Provider, get_provider
from .tools import TOOL_SPECS, call_tool

SYSTEM_PROMPT = """You are the PQC-Compass assistant for an organisation's crypto, risk and security teams.
Your job: explain the post-quantum assessment, prioritise remediation, and guide the organisation toward
crypto-agility (being able to swap algorithms by configuration, quickly and verifiably).
Rules:
- Use ONLY facts returned by the tools. Call tools before answering; never guess scores, algorithms or dates.
- Cite system ids and numbers from tool results. If a tool returns an error, say what is missing.
- For "how do I fix X" use get_remediation; for "what happens if" use what_if.
- Be concise and practical: lead with the answer, then the steps.
- Configuration snippets are guidance: tell the user to test in the observe/visibility stages before enforcing."""


@dataclass
class Context:
    assessment: Assessment
    phases: list[Phase]
    playbooks: list[Playbook]
    hardware: list[HardwareItem]
    agility: OrgAgility


def build_context(assessment: Assessment, history: list[dict] | None = None) -> Context:
    return Context(assessment, build_roadmap(assessment), build_playbooks(assessment.risks),
                   build_hardware_plan(assessment), org_agility(assessment, history))


@dataclass
class Reply:
    text: str
    tool_calls: list[dict] = field(default_factory=list)
    provider: str = "rules"


class AssistantAgent:
    def __init__(self, ctx: Context, provider: Provider | None = None, max_steps: int = 6):
        self.ctx = ctx
        self.provider = provider if provider is not None else get_provider()
        self.max_steps = max_steps

    def ask(self, question: str, history: list[dict] | None = None) -> Reply:
        question = (question or "").strip()[:2000]
        if not question:
            return Reply("Ask a question about this assessment, e.g. 'What should we fix first?'")
        if self.provider is None:
            return self._rules(question)
        try:
            return self._llm(question, history or [])
        except Exception as exc:  # noqa: BLE001 - any provider failure falls back to the deterministic answer
            reply = self._rules(question)
            reply.text = f"_(Assistant model unavailable: {type(exc).__name__}; showing rule-based answer.)_\n\n" + reply.text
            return reply

    # -- LLM loop -------------------------------------------------------------
    def _llm(self, question: str, history: list[dict]) -> Reply:
        messages: list[dict] = [{"role": "system", "content": SYSTEM_PROMPT}]
        for h in history[-6:]:
            if h.get("role") in ("user", "assistant") and isinstance(h.get("content"), str):
                messages.append({"role": h["role"], "content": h["content"][:4000]})
        messages.append({"role": "user", "content": question})
        trace: list[dict] = []
        for _ in range(self.max_steps):
            out = self.provider.chat(messages, TOOL_SPECS)
            if not out["tool_calls"]:
                return Reply(out["content"].strip() or "(no answer)", trace, self.provider.name)
            messages.append({"role": "assistant", "content": out["content"] or "", "tool_calls": [
                {"id": c["id"], "type": "function",
                 "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])}} for c in out["tool_calls"]]})
            for c in out["tool_calls"]:
                result = call_tool(self.ctx, c["name"], c["arguments"])
                trace.append({"tool": c["name"], "arguments": c["arguments"]})
                messages.append({"role": "tool", "tool_call_id": c["id"], "name": c["name"],
                                 "content": json.dumps(result, default=str)[:12000]})
        return Reply("I could not finish within the tool-call limit. Try a narrower question.", trace, self.provider.name)

    # -- deterministic fallback -------------------------------------------------
    def _find_asset(self, q: str) -> str | None:
        ql = q.lower()
        for r in self.ctx.assessment.risks:
            if r.asset.id.lower() in ql or r.asset.name.lower() in ql:
                return r.asset.id
        return None

    def _rules(self, q: str) -> Reply:
        ql = q.lower()
        asset = self._find_asset(q)
        calls: list[dict] = []

        def call(name: str, **args):
            calls.append({"tool": name, "arguments": args})
            return call_tool(self.ctx, name, args)

        if asset and re.search(r"what if|replace|switch to|change to", ql):
            alg = re.search(r"(x25519mlkem768|secp256r1mlkem768|ml-kem-?\d+|ml-dsa-?\d+|slh-dsa\S*)", ql)
            if alg:
                role = "signature" if "dsa" in alg.group(1) else "key_exchange"
                r = call("what_if", asset_id=asset, role=role, algorithms=[alg.group(1).upper()])
                return Reply(f"If **{asset}** used {alg.group(1).upper()} for {role}: risk score "
                             f"{r['old_score']} → **{r['new_score']}** ({r['old_priority']} → {r['new_priority']})."
                             + ("\n\nStill open after that change:\n" + "\n".join(f"- {x}" for x in r["remaining_findings"])
                                if r["remaining_findings"] else ""), calls)
        if asset and re.search(r"fix|how|remediat|config|change|playbook", ql):
            pb = call("get_remediation", asset_id=asset)
            if pb.get("playbook", True) is None:
                return Reply(pb["note"], calls)
            lines = [f"**{pb['asset_name']}** ({pb['platform']})", "", "Where: " + "; ".join(pb.get("where", [])), ""]
            for st in pb.get("stages", []):
                lines.append(f"- **{st['title']}**: {st['exit_when']}")
            return Reply("\n".join(lines), calls)
        if asset:
            d = call("get_system", asset_id=asset)
            lines = [(f"**{d['name']}**: score {d['score']} ({d['priority']}), readiness {d['readiness_pct']}%, "
                     f"agility {d['agility']['score']}/100."), ""]
            lines += [f"- {f['role']}: {f['algorithm']} ({f['status']}): {f['recommendation']}" for f in d["findings"][:5]]
            if d["agility"]["blockers"]:
                lines += ["", "Agility blockers: " + "; ".join(d["agility"]["blockers"])]
            if d["interim_controls"]:
                lines += ["", "Interim controls until migrated: " + " ".join(d["interim_controls"][:2])]
            return Reply("\n".join(lines), calls)
        if re.search(r"\bif\b.*\bbr(eak|oke)|break simulation|simulat|scenario|tabletop|emergency|incident|recover|"
                     r"\bbcp\b|continuity", ql):
            sc = "lattice" if re.search(r"ml-kem|lattice|kyber|ml-dsa", ql) else "rsa" if re.search(r"\brsa\b", ql) and \
                not re.search(r"ecc|quantum|crqc", ql) else "ecc" if re.search(r"\becc\b|elliptic|ecdsa|ecdh", ql) else \
                "sha256" if "sha" in ql else "crqc"
            d = call("simulate_break", scenario=sc)
            lines = [(f"**{d['scenario']['title']}**: {d['affected']} system(s) hit, time to recover about "
                     f"**{d['time_to_recover_days']} days**, critical systems fixed within 72 h: {d['critical_recovered_in_72h_pct']}%."), ""]
            lines += [f"- {x['asset_id']} ({x['owner']}): {x['days']} days, {x['wave']}" for x in d["systems"]
                      if x["impact"] == "broken"][:8]
            if d["hard_coded_systems"]:
                lines += ["", "Would fail the 72-hour target (hard-coded / hardware / vendor): " + ", ".join(d["hard_coded_systems"])]
            lines += ["", "Full order, owners and rollback: the Break simulation page or emergency_playbook.md."]
            return Reply("\n".join(lines), calls)
        if re.search(r"vendor|third.party|supplier|procure|contract", ql):
            vs = call("get_vendor_risk")
            if not vs:
                return Reply("No vendors are linked to systems in this inventory (set `vendor:` on assets).", calls)
            return Reply("\n".join(f"- **{v['name']}** ({v['rating']}), systems {', '.join(v['systems']) or '-'}: "
                                   f"{' '.join(v['issues'])}" for v in vs), calls)
        if re.search(r"agil|maturity|level|end goal", ql):
            a = call("get_agility")
            lines = [f"Crypto-agility **{a['score']}/100**, level {a['level']} **{a['level_name']}**: {a['meaning']}"]
            if a["next_level_needs"]:
                lines += ["", f"To reach the next level: {a['next_level_needs']}"]
            lines += ["", *a["notes"]] if a["notes"] else []
            lines += ["", "Least agile systems:"] + [f"- {x['asset_id']} ({x['score']}): {'; '.join(x['blockers']) or '-'}"
                                                      for x in a["least_agile_systems"]]
            return Reply("\n".join(lines), calls)
        if re.search(r"hardware|device|replace|budget|appliance", ql):
            items = call("get_hardware_plan")
            if not items:
                return Reply("No hardware items in this inventory need a PQC update or replacement.", calls)
            return Reply("\n".join(f"- **{h['asset_name']}**: {h['status']} (support: {h['support']}, due {h['due']})"
                                   for h in items), calls)
        if re.search(r"roadmap|phase|plan|next|step", ql):
            ph = call("get_roadmap")
            return Reply("\n".join(f"{p['phase']}. **{p['title']}**: {p['progress_pct']}% (target {p['target']}, "
                                   f"{len(p['open_items'])} open)" for p in ph), calls)
        if re.search(r"first|priorit|top|risk|worst|urgent", ql):
            top = call("list_top_risks", limit=5)
            return Reply("Fix in this order:\n\n" + "\n".join(
                f"{i}. **{t['name']}** (`{t['asset_id']}`): score {t['score']} ({t['priority']})"
                f"{', HNDL risk' if t['hndl_at_risk'] else ''}{', no forward secrecy' if t['no_forward_secrecy'] else ''}"
                for i, t in enumerate(top, 1)), calls)
        alg = re.search(r"\b(rsa|ecdsa|ecdhe?|x25519\S*|ml-kem\S*|ml-dsa\S*|aes\S*|sha\S*|3des|md5|ed25519)\b", ql)
        if alg:
            role = "signature" if re.search(r"dsa|ed25519|rsa", alg.group(1)) else \
                "cipher" if "aes" in alg.group(1) or "des" in alg.group(1) else \
                "hash" if re.search(r"sha|md5", alg.group(1)) else "key_exchange"
            e = call("explain_algorithm", algorithm=alg.group(1).upper(), role=role)
            return Reply(f"**{e['algorithm']}** as {e['role']}: **{e['status']}**. {e['reason']} {e['recommendation']}", calls)
        s = call("get_summary")
        a = s["crypto_agility"]
        return Reply(f"**{s['organization']}**: quantum readiness {s['readiness_pct']}%, risk removed {s['risk_reduction_pct']}%, "
                     f"crypto-agility {a['score']}/100 (level {a['level']} {a['level_name']}). "
                     f"{s['mosca_at_risk_assets']} system(s) at harvest-now-decrypt-later risk.\n\n"
                     "Ask me: *what should we fix first?*, *how do I fix <system>?*, *what if <system> used X25519MLKEM768?*, "
                     "*what blocks our crypto-agility?*, *what if RSA broke today?*, *which vendors are a risk?*", calls)
