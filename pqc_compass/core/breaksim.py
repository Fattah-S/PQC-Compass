"""Break simulation: "what if this algorithm broke today?"

Crypto-agility is ultimately a time: how fast can you replace an algorithm without
stopping the business. This module answers that for a scenario, from the inventory:
which systems are hit, how long each would take to fix (from its agility, hardware and
vendor facts), who does it, and how long until the organisation has recovered. The
result doubles as the input for a tabletop exercise and the Business Continuity Plan,
and an emergency replacement playbook is generated from it.

Time estimates are planning assumptions, shown in the output and easy to change
(``REPLACE_DAYS`` and the adders). Replace them with your own measured change times.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field

from .classifier import Classification, QuantumStatus, Role
from .risk_engine import CRITICALITY_FACTOR, Assessment, AssetRisk

# Days to replace an algorithm on one system, by crypto_agility.
REPLACE_DAYS = {"high": 2, "medium": 10, "low": 60, "hardcoded": 180}
HARDWARE_ADD = {"no": 180, "update": 30, "unknown": 30}
VENDOR_ADD = {"no": 120, "unknown": 30}
WAVES = ((3, "72 hours"), (30, "30 days"), (90, "90 days"), (10**9, "beyond 90 days"))

ECC = {"ECDH", "ECDSA", "EdDSA"}
LATTICE = {"ML-KEM", "ML-DSA", "FN-DSA", "NTRU Prime", "FrodoKEM"}


@dataclass(frozen=True)
class Scenario:
    key: str
    title: str
    story: str
    hit: Callable[[Classification], str | None]     # "broken" | "degraded" | None
    replacement: dict[str, str]                       # role -> what to switch to


def _crqc(c: Classification) -> str | None:
    if c.role in (Role.KEY_EXCHANGE, Role.SIGNATURE, Role.PROTOCOL) and c.status == QuantumStatus.VULNERABLE:
        return "broken"
    return None


def _family(families: set[str]) -> Callable[[Classification], str | None]:
    def hit(c: Classification) -> str | None:
        if c.family in families:
            return "degraded" if c.status == QuantumStatus.HYBRID else "broken"
        if c.status == QuantumStatus.HYBRID and families & ECC and c.family == "ML-KEM":
            return "degraded"  # classical half of X25519MLKEM768 is gone, the ML-KEM half still protects
        return None
    return hit


def _rsa(c: Classification) -> str | None:
    return "broken" if c.family in ("RSA", "DSA") and c.role in (Role.KEY_EXCHANGE, Role.SIGNATURE) else None


def _sha256(c: Classification) -> str | None:
    return "broken" if c.role in (Role.HASH, Role.MAC) and "256" in c.name and c.family.startswith("SHA") else None


_PQC_SWAP = {"key_exchange": "hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768/1024",
             "signature": "ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware)",
             "protocol": "TLS 1.3 / IKEv2 / OpenSSH 9.9+ so the replacement algorithms can be negotiated"}

SCENARIOS: dict[str, Scenario] = {s.key: s for s in (
    Scenario("crqc", "Quantum computer arrives: RSA, ECC and DH broken",
             "A cryptographically relevant quantum computer is announced. Every RSA, elliptic-curve and "
             "Diffie-Hellman key exchange and signature must be treated as broken.", _crqc, _PQC_SWAP),
    Scenario("rsa", "RSA broken today",
             "A classical or AI-assisted attack factors RSA keys of every size in practice.", _rsa,
             {**_PQC_SWAP, "key_exchange": "ECDHE now, then hybrid X25519MLKEM768", "signature":
              "ECDSA P-384 short-term, ML-DSA-65 as the target"}),
    Scenario("ecc", "Elliptic curves broken (ECDH, ECDSA, EdDSA)",
             "A new attack breaks elliptic-curve discrete logarithms. X25519 and P-256 are gone; hybrid ML-KEM still holds "
             "through its PQC half.", _family(ECC),
             {"key_exchange": "pure ML-KEM-768/1024 (or keep X25519MLKEM768, which still holds through ML-KEM)",
              "signature": "ML-DSA-65 or RSA-3072 short-term", "protocol": _PQC_SWAP["protocol"]}),
    Scenario("lattice", "ML-KEM / lattice schemes broken",
             "A cryptanalytic result breaks ML-KEM and ML-DSA (lattices). Hybrids keep their classical protection, "
             "pure PQC deployments are exposed.", _family(LATTICE),
             {"key_exchange": "HQC or Classic McEliece hybrids, or a post-quantum preshared key (RFC 8784 / WireGuard PSK) "
                              "as a stop-gap; keep the classical half of hybrids",
              "signature": "SLH-DSA (FIPS 205) or LMS/XMSS (hash-based)", "protocol": "keep TLS 1.3 / IKEv2"}),
    Scenario("sha256", "SHA-256 weakened",
             "A practical collision attack on SHA-256 is published.", _sha256,
             {"hash": "SHA-384 / SHA-512 or SHA3-256", "mac": "HMAC-SHA-384 or KMAC"}),
)}


@dataclass
class SystemImpact:
    asset_id: str
    name: str
    owner: str
    criticality: str
    exposure: str
    score: float
    impact: str                    # broken | degraded
    hit: list[str]
    days: int
    wave: str
    reasons: list[str]
    action: str
    rollback: str
    hardcoded: bool

    def to_dict(self) -> dict:
        return dict(self.__dict__)


@dataclass
class SimulationResult:
    scenario: Scenario
    organization: str
    systems: list[SystemImpact]
    unaffected: int
    time_to_recover_days: int
    by_owner: dict[str, int]
    critical_in_72h_pct: float
    recoverability: float          # 0..1 criticality-weighted, used by the crypto-agility score
    assumptions: list[str] = field(default_factory=list)

    @property
    def broken(self) -> list[SystemImpact]:
        return [s for s in self.systems if s.impact == "broken"]

    def to_dict(self) -> dict:
        return {"scenario": {"key": self.scenario.key, "title": self.scenario.title, "story": self.scenario.story},
                "organization": self.organization, "affected": len(self.broken),
                "degraded": len(self.systems) - len(self.broken), "unaffected": self.unaffected,
                "time_to_recover_days": self.time_to_recover_days, "by_owner_days": self.by_owner,
                "critical_recovered_in_72h_pct": self.critical_in_72h_pct, "recoverability": self.recoverability,
                "hard_coded_systems": [s.asset_id for s in self.broken if s.hardcoded],
                "systems": [s.to_dict() for s in self.systems], "assumptions": self.assumptions}


def _wave(days: int) -> str:
    return next(label for limit, label in WAVES if days <= limit)


def _recover_weight(days: int) -> float:
    return 1.0 if days <= 3 else 0.75 if days <= 30 else 0.4 if days <= 90 else 0.1 if days <= 180 else 0.0


def estimate_days(r: AssetRisk, assessment: Assessment) -> tuple[int, list[str]]:
    a = r.asset
    days = REPLACE_DAYS[a.crypto_agility]
    reasons = [f"crypto_agility={a.crypto_agility}: {days} days"]
    hw = a.hardware_pqc_support
    if hw == "yes" and not a.pqc_support_verified:
        hw = "unknown"  # an unverified claim plans like an unknown
    if hw in HARDWARE_ADD:
        add = HARDWARE_ADD[hw]
        days += add
        label = f"'{a.hardware_pqc_support}' (not verified)" if hw != a.hardware_pqc_support else f"'{hw}'"
        reasons.append(f"hardware PQC support {label}: +{add} days")
    v = assessment.inventory.vendor(a.vendor)
    if v is not None:
        roadmap = v.pqc_roadmap if v.assessed else "unknown"
        if roadmap == "yes" and not v.verified:
            roadmap = "unknown"
        if roadmap in VENDOR_ADD:
            days += VENDOR_ADD[roadmap]
            reasons.append(f"vendor {v.name} PQC roadmap '{roadmap}': +{VENDOR_ADD[roadmap]} days")
    return days, reasons


def simulate(assessment: Assessment, scenario: str | Scenario = "crqc") -> SimulationResult:
    sc = SCENARIOS[scenario] if isinstance(scenario, str) else scenario
    impacts: list[SystemImpact] = []
    unaffected = 0
    for r in assessment.risks:
        a = r.asset
        hits = [(c, sc.hit(c)) for c in a.components]
        hits = [(c, h) for c, h in hits if h]
        if not hits:
            unaffected += 1
            continue
        impact = "broken" if any(h == "broken" for _, h in hits) else "degraded"
        days, reasons = estimate_days(r, assessment)
        if impact == "degraded":
            days, reasons = 0, ["still protected by the other half of the hybrid: plan, do not rush"]
        roles = sorted({c.role.value for c, h in hits if h == "broken"})
        swap = "; ".join(f"{role}: {sc.replacement[role]}" for role in roles if role in sc.replacement) or \
            "Plan the replacement in the next normal change window."
        hardcoded = a.crypto_agility == "hardcoded" or a.hardware_pqc_support == "no"
        if impact == "broken" and hardcoded:
            action = (f"Cannot be changed quickly: isolate now ({'; '.join(r.interim_controls[:1]) or 'segment, allow-list, tunnel'}), "
                      f"escalate to {a.vendor or 'the owner'} for a fixed release, then {swap}.")
            rollback = "Not applicable until a fixed release exists; keep isolation until replaced."
        elif impact == "broken":
            where = f" on {a.platform}" if a.platform else ""
            action = f"Switch{where}: {swap}. Use the hybrid stage of remediation.md if not done yet."
            rollback = ("Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures "
                        "rise; re-issue certificates from the new CA hierarchy.")
        else:
            action = f"No emergency change. Plan: {swap}."
            rollback = "-"
        impacts.append(SystemImpact(a.id, a.name, a.owner or "unassigned", a.criticality, a.exposure, r.score, impact,
                                    [f"{c.role.value}: {c.name}" for c, _ in hits], days, _wave(days) if days else "-",
                                    reasons, action, rollback, hardcoded))
    order = {"high": 0, "medium": 1, "low": 2}
    impacts.sort(key=lambda s: (s.impact != "broken", s.days, order[s.criticality], -s.score))

    by_owner: dict[str, int] = {}
    for s in impacts:
        if s.impact == "broken":
            by_owner[s.owner] = by_owner.get(s.owner, 0) + s.days
    critical = [s for s in impacts if s.impact == "broken" and s.criticality == "high"]
    in72 = round(100 * sum(s.days <= 3 for s in critical) / len(critical), 1) if critical else 100.0
    broken = [s for s in impacts if s.impact == "broken"]
    weights = [CRITICALITY_FACTOR[s.criticality] for s in broken]
    recoverability = round(sum(_recover_weight(s.days) * w for s, w in zip(broken, weights)) / sum(weights), 3) \
        if broken else 1.0
    assumptions = [
        "Days per system by crypto_agility: " + ", ".join(f"{k} {v}" for k, v in REPLACE_DAYS.items()) + ".",
        "Hardware without PQC support adds " + ", ".join(f"{k} +{v}" for k, v in HARDWARE_ADD.items()) + " days.",
        "Vendor without a PQC roadmap adds " + ", ".join(f"{k} +{v}" for k, v in VENDOR_ADD.items()) + " days.",
        "Unverified PQC claims (hardware 'yes', vendor roadmap 'yes') are planned like 'unknown' (+30 days).",
        ("Each owner team fixes its systems one after another; teams work in parallel. "
        "Time to recover = the busiest team's total."),
        "Replace these planning numbers with change times measured in your own exercises.",
    ]
    return SimulationResult(sc, assessment.inventory.organization, impacts, unaffected,
                            max(by_owner.values(), default=0), by_owner, in72, recoverability, assumptions)


def simulate_all(assessment: Assessment) -> dict[str, SimulationResult]:
    return {k: simulate(assessment, k) for k in SCENARIOS}


def emergency_playbook_markdown(sim: SimulationResult) -> str:
    sc = sim.scenario
    broken = sim.broken
    lines = [f"# Emergency crypto replacement playbook: {sim.organization}", "",
             f"**Scenario:** {sc.title}. {sc.story}", "",
             (f"Affected systems: **{len(broken)}** (plus {len(sim.systems) - len(broken)} degraded, {sim.unaffected} unaffected). "
             f"Estimated time to recover: **{sim.time_to_recover_days} days**. Critical systems fixed within 72 hours: "
             f"**{sim.critical_in_72h_pct}%**."), "",
             "## Roles", "",
             "- **Incident lead (CISO or deputy):** declares the crypto incident, owns decisions and communication.",
             "- **Crypto/PKI lead:** confirms which algorithms are affected, prepares replacement keys/certificates.",
             "- **System owners:** execute the swaps below, in wave order. Owners: "
             + ", ".join(f"{o} ({d} days of work)" for o, d in sorted(sim.by_owner.items(), key=lambda kv: -kv[1])) + ".",
             "- **SOC:** watches for exploitation and for breakage after each change.",
             "- **Vendor management:** escalates to vendors of hard-coded systems; tracks fixed-release dates.",
             "- **Business continuity / communications:** customer, regulator and partner notices.", "",
             "## Timeline", "",
             ("**Hour 0-4: declare and scope.** Activate this playbook. Query the CBOM for the affected algorithms "
             "(re-run PQC-Compass with the current inventory). Freeze unrelated changes. Confirm owners are reachable."), "",
             ("**Hour 4-24: contain.** Internet-facing and long-lived-data systems first. Where a replacement is already "
             "configured (hybrid ML-KEM, alternative certificate chain), switch to it. Isolate systems that cannot change "
             "(segment, allow-list, tunnel through a protected path). Rotate any long-term secrets protected only by the "
             "affected algorithm."), "",
             ("**Hour 24-72: replace (wave 1).** Systems with configurable crypto: deploy the replacement on a canary, "
             "verify handshakes and monitoring, then roll out. Re-issue certificates from the replacement hierarchy."), "",
             ("**Day 3-90: waves 2-3.** Code changes, firmware updates and vendor releases. Keep isolation in place until "
             "each system is fixed. Track progress by re-uploading the inventory."), "",
             "**After:** lessons learned, update the inventory and agility fields with the real change times, update the BCP.", "",
             "## Systems in order", "",
             "| # | System | Owner | Criticality | Wave | Est. days | Hit | Action | Rollback |",
             "|---|---|---|---|---|---|---|---|---|"]
    for i, s in enumerate(broken, 1):
        lines.append(f"| {i} | {s.name} (`{s.asset_id}`) | {s.owner} | {s.criticality} | {s.wave} | {s.days} | "
                     f"{'; '.join(s.hit)} | {s.action} | {s.rollback} |")
    degraded = [s for s in sim.systems if s.impact == "degraded"]
    if degraded:
        lines += ["", "Degraded but still protected (plan, do not rush): " + ", ".join(s.name for s in degraded) + "."]
    hard = [s for s in broken if s.hardcoded]
    if hard:
        lines += ["", "## Will fail the 72-hour target", "",
                  "These systems cannot be changed by configuration; their fix depends on code, hardware or a vendor:", ""]
        lines += [f"- **{s.name}**: {s.days} days ({'; '.join(s.reasons)})" for s in hard]
    lines += ["", "## Planning assumptions", ""] + [f"- {a}" for a in sim.assumptions]
    lines += ["", "## Tabletop exercise", "",
              ("Run this scenario with the owners above at least once a year and record, for each system, the time the "
              "swap really took. Update `crypto_agility`, `hardware_pqc_support` and vendor data from the results; the "
              "next assessment then measures a real, not assumed, time to recover. Include the outcome in the BCP."), ""]
    return "\n".join(lines)
