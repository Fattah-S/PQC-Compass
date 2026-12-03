"""Executive-summary advisors.

Guardrails (see docs/methodology.md):

* The LLM receives only the rule-based results (scores, statuses, roadmap). It cannot
  change a classification or a score, and its text is clearly labelled as generated.
* The default advisor is ``template``: deterministic text, no model, no network.
* ``ollama`` talks to a *local* model (http://localhost:11434), so crypto inventory data
  never leaves the machine. Hosted providers can be added behind the same interface.
"""

from __future__ import annotations

import json
import urllib.request
from typing import Protocol

from ..core.risk_engine import Assessment
from ..core.roadmap_gen import Phase


class Advisor(Protocol):
    name: str

    def summarize(self, assessment: Assessment, phases: list[Phase]) -> str: ...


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


class TemplateAdvisor:
    """Deterministic summary. No model, no network."""

    name = "template"

    def summarize(self, assessment: Assessment, phases: list[Phase]) -> str:
        f = _facts(assessment, phases, top=3)
        s = f["summary"]
        lines = [
            (f"{s['organization']} is {s['readiness_pct']}% quantum-ready across {s['crypto_components']} crypto components "
            f"in {s['assets']} systems, with {s['risk_reduction_pct']}% of the quantum risk already removed."),
        ]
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


class OllamaAdvisor:
    """Local LLM via Ollama. Data stays on the machine."""

    name = "ollama"

    def __init__(self, model: str = "llama3.1", url: str = "http://localhost:11434", timeout: float = 120):
        self.model, self.url, self.timeout = model, url.rstrip("/"), timeout

    def summarize(self, assessment: Assessment, phases: list[Phase]) -> str:
        prompt = (
            "You are a post-quantum cryptography migration advisor. Using ONLY the JSON facts below, write a short "
            "executive summary (max 200 words) for leadership: current readiness, the biggest risks and why, and the "
            "next three actions. Do not invent systems, algorithms or numbers, and do not change any classification.\n\n"
            + json.dumps(_facts(assessment, phases), indent=1)
        )
        body = json.dumps({"model": self.model, "prompt": prompt, "stream": False}).encode()
        req = urllib.request.Request(f"{self.url}/api/generate", data=body, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read())["response"].strip()


def get_advisor(name: str, **kwargs) -> Advisor:
    if name == "template":
        return TemplateAdvisor()
    if name == "ollama":
        return OllamaAdvisor(**kwargs)
    raise ValueError(f"Unknown advisor '{name}' (use 'template' or 'ollama')")
