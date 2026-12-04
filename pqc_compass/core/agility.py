"""Crypto-agility: the end goal.

PQC readiness measures *where you are* (how much crypto is quantum-safe today).
Crypto-agility measures *how easily you can move again*: when an algorithm weakens
(including a PQC algorithm), can you discover it, change it by configuration and
verify the change, quickly and without breaking things?

The score is built from facts already in the inventory, so it can be re-measured on
every assessment cycle: Discover -> CBOM -> Evaluate -> Prioritize -> Remediate -> repeat.

Per system (0-100), weighted:

* configurability (35%): crypto_agility field (config change ... hard-coded)
* PQC capability (25%): hybrid/PQC already in use, or hardware/platform able to do it. A "yes" or
  "update" from a vendor counts in full only once verified (version, configuration, crypto module);
  an unverified claim is worth no more than no information (0.5)
* negotiation (15%): protocols that can negotiate new algorithms (TLS 1.3, IKEv2, SSH, EAP-TLS 1.3)
* hygiene (15%): no algorithms that are already broken
* visibility (10%): owner and platform known, crypto measured by a scanner

Organisation score = 70% criticality-weighted system average + 30% process
(re-assessment cadence, automated discovery, unknowns resolved, and recoverability:
how fast critical systems could be fixed if RSA/ECC broke today, from the break simulation).

Maturity level combines the score with gates, so a level cannot be reached by
averages alone (e.g. level 4 needs hybrid PQC actually deployed).
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

from .breaksim import simulate
from .classifier import QuantumStatus, Role
from .risk_engine import CRITICALITY_FACTOR, Assessment, AssetRisk

CONFIGURABILITY = {"high": 1.0, "medium": 0.6, "low": 0.3, "hardcoded": 0.0}
HW_CAPABILITY = {"yes": 1.0, "update": 0.6, "unknown": 0.3, "no": 0.0}
#: Credit for a positive PQC claim nobody has checked yet: the same as having no information.
UNVERIFIED_CAP = 0.5
NEGOTIATING_PROTOCOLS = {"TLS", "IKE", "SSH", "EAP-TLS", "MACsec"}
# Hard problem behind each PQC family. Relying on one problem for everything is itself an agility risk.
PQC_BASIS = {"ML-KEM": "lattice", "ML-DSA": "lattice", "FN-DSA": "lattice", "NTRU Prime": "lattice", "FrodoKEM": "lattice",
             "HQC": "code", "Classic McEliece": "code", "SLH-DSA": "hash", "LMS/XMSS": "hash",
             "PSK-hybrid": "symmetric"}

LEVELS = {
    1: ("Initial", "Crypto use is not fully known; changes are ad hoc."),
    2: ("Discovered", "A CBOM exists with owners; vulnerable crypto is known."),
    3: ("Evaluated", "Risk is scored and prioritised; remediation is planned per system."),
    4: ("Migrating", "Hybrid PQC is deployed on priority systems and crypto is changed by configuration."),
    5: ("Agile", "Algorithms can be swapped by configuration across critical systems, verified by continuous re-assessment."),
}


@dataclass
class AssetAgility:
    asset_id: str
    asset_name: str
    score: float
    factors: dict[str, float]
    blockers: list[str] = field(default_factory=list)


@dataclass
class OrgAgility:
    score: float
    level: int
    level_name: str
    level_meaning: str
    next_level: str | None
    process: dict[str, float]
    assets: list[AssetAgility]
    top_blockers: list[tuple[str, int]]
    pqc_bases: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["assets"] = [a.__dict__ for a in self.assets]
        return d


def asset_agility(r: AssetRisk, vendor=None) -> AssetAgility:
    a = r.asset
    comps = a.components
    blockers: list[str] = []

    configurability = CONFIGURABILITY[a.crypto_agility]
    if a.crypto_agility == "hardcoded":
        blockers.append("Crypto is hard-coded (firmware/code/protocol)")
    elif a.crypto_agility == "low":
        blockers.append("Changing crypto needs code changes or new hardware")

    pqc_in_use = any(c.role in (Role.KEY_EXCHANGE, Role.SIGNATURE) and c.status.is_ready
                     and c.status != QuantumStatus.UNKNOWN for c in comps)
    if pqc_in_use:
        capability = 1.0
    elif a.hardware_pqc_support:
        capability = HW_CAPABILITY[a.hardware_pqc_support]
        if a.hardware_pqc_support in ("yes", "update") and not a.pqc_support_verified:
            capability = min(capability, UNVERIFIED_CAP)
            blockers.append("PQC support claimed but not verified (check version, configuration and crypto module)")
    elif vendor is not None and vendor.assessed and vendor.pqc_roadmap in ("yes", "no"):
        capability = (0.7 if vendor.verified else UNVERIFIED_CAP) if vendor.pqc_roadmap == "yes" else 0.2
    else:
        capability = 0.5
    if vendor is not None and (not vendor.assessed or vendor.pqc_roadmap != "yes"):
        blockers.append(f"Vendor has no confirmed PQC roadmap: {vendor.name}")
    elif vendor is not None and not vendor.verified:
        blockers.append(f"Vendor PQC roadmap not verified: {vendor.name}")
    if a.hardware_pqc_support == "no":
        blockers.append("Hardware cannot do PQC (replacement needed)")
    elif a.hardware_pqc_support == "unknown":
        blockers.append("PQC support of the hardware is unknown")

    protocols = [c for c in comps if c.role == Role.PROTOCOL]
    if protocols:
        good = [c for c in protocols if c.family in NEGOTIATING_PROTOCOLS and c.status.is_ready]
        negotiation = len(good) / len(protocols)
        if negotiation < 1:
            blockers.append("Protocol cannot negotiate PQC (e.g. TLS 1.2, IKEv1, EAP-TLS 1.2)")
    else:
        negotiation = 0.5  # not a network protocol (data at rest, signing): neutral

    broken = [c for c in comps if c.status == QuantumStatus.BROKEN]
    hygiene = 0.0 if broken else 1.0
    if broken:
        blockers.append("Uses algorithms already broken today: " + ", ".join(sorted({c.name for c in broken})))
    if any(i.severity == "high" for i in a.tls_issues):
        hygiene = min(hygiene, 0.5)

    unknown = [c for c in comps if c.status == QuantumStatus.UNKNOWN]
    visibility = (0.4 * bool(a.owner) + 0.3 * bool(a.platform or a.type in ("database", "storage", "pki", "code_signing"))
                  + 0.3 * bool(a.tls and a.tls.source == "probe"))
    if unknown:
        visibility *= 0.5
        blockers.append("Unclassified crypto: " + ", ".join(c.name for c in unknown))
    if not a.owner:
        blockers.append("No owner")

    factors = {"configurability": configurability, "pqc_capability": capability, "negotiation": round(negotiation, 2),
               "hygiene": hygiene, "visibility": round(visibility, 2)}
    score = 100 * (0.35 * configurability + 0.25 * capability + 0.15 * negotiation + 0.15 * hygiene + 0.10 * visibility)
    return AssetAgility(a.id, a.name, round(score, 1), factors, blockers)


def org_agility(assessment: Assessment, history: list[dict] | None = None) -> OrgAgility:
    history = history or []
    per_asset = [asset_agility(r, assessment.inventory.vendor(r.asset.vendor)) for r in assessment.risks]
    weights = [CRITICALITY_FACTOR[r.asset.criticality] for r in assessment.risks]
    systems = sum(a.score * w for a, w in zip(per_asset, weights)) / sum(weights) if weights else 0.0

    today = assessment.inventory.assessment_date
    runs = len(history)
    prev_dates = sorted(dt.date.fromisoformat(h["assessment_date"]) for h in history
                        if h.get("assessment_date") and h["assessment_date"] != today.isoformat())
    gap = (today - prev_dates[-1]).days if prev_dates else None
    cadence = 1.0 if gap is not None and gap <= 200 else 0.5 if gap is not None else (0.3 if runs else 0.0)
    probed = [r for r in assessment.risks if r.asset.tls and r.asset.tls.source == "probe"]
    tls_like = [r for r in assessment.risks if r.asset.type in ("tls_endpoint", "vpn", "email", "application")]
    discovery = len(probed) / len(tls_like) if tls_like else 0.5
    comps = [c for r in assessment.risks for c in r.asset.components]
    known = 1 - (sum(c.status == QuantumStatus.UNKNOWN for c in comps) / len(comps)) if comps else 0.0
    recover = simulate(assessment, "crqc").recoverability
    process = {"reassessment_cadence": cadence, "automated_discovery": round(discovery, 2), "unknowns_resolved": round(known, 2),
               "recoverability": recover}
    proc_score = 100 * (0.3 * cadence + 0.2 * discovery + 0.2 * known + 0.3 * recover)
    score = round(0.7 * systems + 0.3 * proc_score, 1)

    owners = sum(bool(r.asset.owner) for r in assessment.risks) / len(assessment.risks) if assessment.risks else 0
    hybrid_deployed = any(c.status == QuantumStatus.HYBRID or (c.role == Role.KEY_EXCHANGE and c.status == QuantumStatus.RESISTANT
                                                               and c.family in ("ML-KEM", "HQC", "Classic McEliece",
                                                                                "FrodoKEM"))
                          for c in comps)
    critical_hardcoded = any(r.asset.criticality == "high" and r.asset.crypto_agility == "hardcoded" for r in assessment.risks)

    by_score = 1 if score < 20 else 2 if score < 40 else 3 if score < 60 else 4 if score < 80 else 5
    gates = {2: owners >= 0.8 and known >= 0.9, 3: True, 4: hybrid_deployed, 5: runs >= 2 and not critical_hardcoded}
    level = 1
    for lvl in (2, 3, 4, 5):
        if by_score >= lvl and gates[lvl] and level == lvl - 1:
            level = lvl
    next_hint = None
    if level < 5:
        needs = {
            2: "Give every system an owner and resolve unknown algorithms.",
            3: "Raise the agility score to 40+ (fix broken algorithms, document platforms).",
            4: "Deploy hybrid ML-KEM on at least one priority system and reach a score of 60+.",
            5: "Re-assess regularly (2+ runs), remove hard-coded crypto from critical systems, reach 80+.",
        }
        next_hint = needs[level + 1]
        if level == 4:
            todo = []
            if runs < 2:
                todo.append("re-assess at least twice")
            if critical_hardcoded:
                todo.append("remove hard-coded crypto from critical systems ("
                            + ", ".join(r.asset.id for r in assessment.risks
                                        if r.asset.criticality == "high" and r.asset.crypto_agility == "hardcoded") + ")")
            if score < 80:
                todo.append(f"raise the score from {score} to 80+")
            next_hint = "To become Agile: " + "; ".join(todo) + "."

    counts: dict[str, int] = {}
    for a in per_asset:
        for b in a.blockers:
            key = b.split(":")[0]
            counts[key] = counts.get(key, 0) + 1
    top = sorted(counts.items(), key=lambda kv: -kv[1])[:6]
    bases: dict[str, int] = {}
    for c in comps:
        if c.status.is_ready and c.family in PQC_BASIS:
            bases[PQC_BASIS[c.family]] = bases.get(PQC_BASIS[c.family], 0) + 1
    notes: list[str] = []
    if set(bases) - {"symmetric"} == {"lattice"}:
        notes.append("All public-key post-quantum crypto in use relies on one hard problem (lattices: ML-KEM / ML-DSA). If a lattice "
                     "attack appears, everything has to move at once. Keep a tested backup from another family: HQC or "
                     "Classic McEliece for key establishment, SLH-DSA or LMS/XMSS for signatures, and make sure systems "
                     "can switch by configuration.")
    broken_pqc = sorted({c.name for c in comps if c.family in ("SIKE", "Rainbow")})
    if broken_pqc:
        notes.append("Broken PQC candidates are in use (" + ", ".join(broken_pqc) + "): early PQC choices can fail too, "
                     "which is why the goal is agility, not one migration.")
    name, meaning = LEVELS[level]
    return OrgAgility(score, level, name, meaning, next_hint, process, sorted(per_asset, key=lambda a: a.score), top,
                      bases, notes)
