"""Third-party / vendor crypto risk.

Many systems cannot be migrated by the organisation alone: the vendor has to ship PQC
and let customers change algorithms. This module rates each vendor on that ability
and turns gaps into procurement and contract actions.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from .classifier import Role
from .inventory import Vendor
from .risk_engine import HIGH_SCORE, Assessment

CONTRACT_CLAUSES = (
    "PQC support (hybrid ML-KEM for key establishment, ML-DSA for signatures) by an agreed date",
    "Algorithms and parameters changeable by configuration, without a new product version (crypto-agility)",
    "A CycloneDX CBOM delivered with each release",
    "Notification of cryptographic vulnerabilities and a fix or workaround within agreed days",
)
RATING_ORDER = {"high": 0, "medium": 1, "low": 2}


@dataclass
class VendorRisk:
    name: str
    systems: list[str]
    max_score: float
    rating: str                         # high | medium | low
    needed_by: str | None
    issues: list[str] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)
    vendor: Vendor | None = None

    def to_dict(self) -> dict:
        d = {k: v for k, v in self.__dict__.items() if k != "vendor"}
        if self.vendor:
            v = self.vendor
            d["profile"] = {"pqc_roadmap": v.pqc_roadmap, "pqc_available": v.pqc_available.isoformat() if v.pqc_available else None,
                            "agility_commitment": v.agility_commitment,
                            "support_until": v.support_until.isoformat() if v.support_until else None,
                            "contract_renewal": v.contract_renewal.isoformat() if v.contract_renewal else None,
                            "assessed": v.assessed, "verified": v.verified, "contact": v.contact}
        return d


def assess_vendors(assessment: Assessment) -> list[VendorRisk]:
    inv = assessment.inventory
    out: list[VendorRisk] = []
    for v in inv.vendors:
        risks = [r for r in assessment.risks if r.asset.vendor and str(r.asset.vendor).strip().lower() == v.name.lower()]
        open_comps = [c for r in risks for c in r.asset.components if not c.status.is_ready]
        needed: dt.date | None = None
        reg = assessment.regulation
        if any(c.role in (Role.KEY_EXCHANGE, Role.PROTOCOL, Role.CIPHER) for c in open_comps):
            needed = reg.key_establishment if reg else dt.date(2029, 12, 31)
        elif any(c.role == Role.SIGNATURE for c in open_comps):
            needed = reg.signatures if reg else dt.date(2031, 12, 31)
        issues: list[str] = []
        actions: list[str] = []
        level = 2
        if not v.assessed:
            issues.append("Vendor not assessed: no PQC roadmap or agility information recorded.")
            actions.append("Send the vendor a PQC questionnaire (roadmap, dates, configurable algorithms, CBOM).")
            level = min(level, 1)
        elif v.pqc_roadmap == "no":
            issues.append("Vendor has no PQC roadmap.")
            actions.append("Escalate with the vendor; if no plan by the next renewal, start selecting a replacement.")
            level = 0
        elif v.pqc_roadmap == "unknown":
            issues.append("PQC roadmap unknown.")
            actions.append("Ask the vendor for its PQC roadmap and dates.")
            level = min(level, 1)
        if v.pqc_available and needed and v.pqc_available > needed:
            issues.append(f"PQC expected {v.pqc_available.isoformat()}, after this system's deadline {needed.isoformat()}.")
            actions.append("Agree an earlier date, or plan interim controls and a replacement.")
            level = 0
        if v.assessed and v.pqc_roadmap == "yes" and not v.verified and needed:
            issues.append("PQC roadmap claimed but not verified.")
            actions.append("Ask for evidence: release notes naming ML-KEM / ML-DSA, a lab test of the release, and the "
                           "crypto module's validation (e.g. FIPS 140-3 / CMVP certificate) before counting on it.")
            level = min(level, 1)
        if v.assessed and v.pqc_roadmap == "yes" and not v.pqc_available and needed:
            issues.append("Roadmap exists but no PQC delivery date.")
            actions.append("Get a committed delivery date in writing.")
            level = min(level, 1)
        if v.support_until and needed and v.support_until < needed:
            issues.append(f"Support ends {v.support_until.isoformat()}, before the PQC deadline.")
            actions.append("Plan migration off this product before support ends.")
            level = min(level, 1)
        if v.agility_commitment != "yes" and needed:
            issues.append("No contractual commitment to crypto-agility.")
            when = f" at the contract renewal on {v.contract_renewal.isoformat()}" if v.contract_renewal else " at the next renewal"
            actions.append(f"Add contract clauses{when}: " + "; ".join(CONTRACT_CLAUSES) + ".")
            level = min(level, 1)
        max_score = max((r.score for r in risks), default=0.0)
        if level == 1 and max_score >= HIGH_SCORE and v.pqc_roadmap != "yes":
            level = 0
        if not issues:
            issues.append("PQC roadmap with a date and a crypto-agility commitment are in place." if needed
                          else "All crypto on this vendor's systems is quantum-ready.")
        out.append(VendorRisk(v.name, [r.asset.id for r in risks], max_score, ("high", "medium", "low")[level],
                              needed.isoformat() if needed else None, issues, actions, v))
    return sorted(out, key=lambda x: (RATING_ORDER[x.rating], -x.max_score))


def vendor_markdown(items: list[VendorRisk]) -> list[str]:
    if not items:
        return []
    lines = ["", "## Third-party / vendor crypto risk", "",
             "Systems whose crypto only the vendor can change. Ask for PQC roadmaps and put crypto-agility in contracts.", "",
             "| Vendor | Rating | Systems | Needed by | Issues |", "|---|---|---|---|---|"]
    for v in items:
        lines.append(f"| {v.name} | {v.rating} | {', '.join(v.systems) or '-'} | {v.needed_by or '-'} | {' '.join(v.issues)} |")
    lines += ["", "Actions:", ""] + [f"- **{v.name}**: {a}" for v in items for a in v.actions]
    return lines + [""]
