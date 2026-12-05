"""Risk scoring and readiness metrics, following NIST SP 800-30 Rev.1 and FIPS 199.

Each system faces up to two threat events, one per security objective (FIPS 199):

* **loss of confidentiality** - quantum-vulnerable or broken key establishment, ciphers or protocols
  (harvest now, decrypt later applies today);
* **loss of integrity/authenticity** - quantum-vulnerable or broken signatures, hashes or MACs.

For each event, SP 800-30's assessment scales give five levels (Very Low .. Very High)::

    likelihood of initiation      from exposure                         (SP 800-30 Table G-2)
    likelihood of adverse impact  from the algorithm status and Mosca's  (SP 800-30 Table G-4)
                                  ratio t = (shelf-life + migration time) / years to a CRQC
    overall likelihood            = Table G-5 (initiation x adverse impact)
    impact                        FIPS 199 low/moderate/high per objective, very high for trust anchors
    level of risk                 = Table I-2 (overall likelihood x impact)

The system's level is the highest of its events (FIPS 199 high-water mark). The score uses the
semi-quantitative range of that level (SP 800-30 Table I-3: Very Low 0-4, Low 5-20, Moderate 21-79,
High 80-95, Very High 96-100). The position inside the range is half the SP 800-30 value of the
likelihood of adverse impact and half a weighted context (lifetime, exposure, agility, criticality,
forward secrecy): NIST defines the levels and ranges but no weights, so the context is our documented
calibration and only orders systems within one NIST level.

All tunable values live in :class:`RiskConfig`; see docs/methodology.md for every mapping and its source.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field

from .classifier import CONFIDENTIALITY_ROLES, QuantumStatus, Role
from .inventory import Asset, Inventory
from .regulatory import Regulation, resolve

EXPOSURE_FACTOR = {"internet": 1.0, "partner": 0.7, "internal": 0.4, "isolated": 0.15}
AGILITY_FACTOR = {"high": 0.2, "medium": 0.5, "low": 0.8, "hardcoded": 1.0}
CRITICALITY_FACTOR = {"high": 1.0, "medium": 0.6, "low": 0.3}
#: Typical years needed to migrate a system, by crypto-agility (y in Mosca's x + y > z).
MIGRATION_YEARS = {"high": 1, "medium": 2, "low": 4, "hardcoded": 6}

#: SP 800-30 Rev.1 qualitative scale, index 0..4.
LEVELS = ("Very Low", "Low", "Moderate", "High", "Very High")
#: Semi-quantitative range per level (SP 800-30 Rev.1 Tables G-2..G-4, H-3, I-3: 0-4, 5-20, 21-79, 80-95, 96-100).
LEVEL_RANGE = ((0, 4), (5, 20), (21, 79), (80, 95), (96, 100))
#: SP 800-30 semi-quantitative value per level (0, 2, 5, 8, 10).
LEVEL_VALUE = (0, 2, 5, 8, 10)
#: Table G-5: overall likelihood [likelihood of initiation][likelihood of adverse impact].
G5 = ((0, 0, 0, 1, 1),
      (0, 1, 1, 2, 2),
      (1, 1, 2, 2, 3),
      (1, 2, 2, 3, 4),
      (1, 2, 3, 4, 4))
#: Table I-2: level of risk [overall likelihood][impact].
I2 = ((0, 0, 0, 1, 1),
      (0, 1, 1, 1, 2),
      (0, 1, 2, 2, 3),
      (0, 1, 2, 3, 4),
      (0, 1, 2, 3, 4))
#: Likelihood of initiation by exposure: how reachable the traffic or data is for an adversary.
INITIATION = {"internet": 4, "partner": 3, "internal": 2, "isolated": 1}
#: FIPS 199 impact (low, moderate, high) on the 5-level scale; very-high is SP 800-30's fifth level.
IMPACT = {"low": 1, "moderate": 2, "high": 3, "very-high": 4}
CRITICALITY_IMPACT = {"low": "low", "medium": "moderate", "high": "high"}
PRIORITY = ("low", "low", "medium", "high", "critical")   # by level of risk


@dataclass
class RiskConfig:
    #: z in Mosca: the year a CRQC is assumed to exist. A threat estimate, not a regulatory date.
    #: None = take it from the inventory's crqc_scenario / risk_appetite (core/regulatory.py, default 2035).
    crqc_year: int | None = None
    w_lifetime: float = 0.40
    w_exposure: float = 0.25
    w_agility: float = 0.20
    w_criticality: float = 0.15
    #: share of the remaining headroom (1 - base) added when a session system has no forward secrecy:
    #: one stolen private key - today, or by a quantum computer later - decrypts every recorded session.
    w_no_pfs: float = 0.15
    #: likelihood of adverse impact for an unclassified algorithm (Moderate: neither confirmed nor excluded)
    unknown_adverse: int = 2

    def __post_init__(self) -> None:
        total = self.w_lifetime + self.w_exposure + self.w_agility + self.w_criticality
        if abs(total - 1.0) > 1e-9:
            raise ValueError(f"w_lifetime + w_exposure + w_agility + w_criticality must sum to 1 (got {total:.3f})")
        if not 0 <= self.w_no_pfs <= 1:
            raise ValueError("w_no_pfs must be between 0 and 1")

    def context(self, lifetime: float, exposure: float, agility: float, criticality: float, no_pfs: bool) -> float:
        base = (self.w_lifetime * lifetime + self.w_exposure * exposure + self.w_agility * agility
                + self.w_criticality * criticality)
        return base + (self.w_no_pfs * (1 - base) if no_pfs else 0.0)


def mosca_level(t: float) -> int:
    """Mosca's ratio t on the SP 800-30 semi-quantitative scale: t >= 0.96 is Very High (the data outlives the threat)."""
    return 4 if t >= 0.96 else 3 if t >= 0.8 else 2 if t >= 0.21 else 1 if t >= 0.05 else 0


def adverse_level(statuses: set[QuantumStatus], t: float, confidentiality: bool, no_pfs: bool, config: RiskConfig) -> int | None:
    """Likelihood that the threat event, once initiated, has an adverse impact (None: no exposed algorithm).

    Broken today: Very High. Quantum-vulnerable confidentiality: Mosca's ratio, one level higher without
    forward secrecy (one key opens every recorded session). Quantum-vulnerable integrity: one level lower
    than the same ratio, because a forgery needs an active attacker after a CRQC exists and signatures can
    be re-issued, whereas recorded ciphertext cannot be taken back. Unclassified: Moderate.
    """
    if QuantumStatus.BROKEN in statuses:
        return 4
    if QuantumStatus.VULNERABLE in statuses:
        lvl = mosca_level(t)
        return min(4, lvl + no_pfs) if confidentiality else max(0, lvl - 1)
    if QuantumStatus.UNKNOWN in statuses:
        return config.unknown_adverse
    return None


@dataclass
class Finding:
    asset_id: str
    role: str
    algorithm: str
    status: str
    reason: str
    recommendation: str
    references: list[str]
    #: current = exploitable today (broken, or no forward secrecy); transition = quantum-vulnerable, to migrate
    #: by the deadline; review = algorithm not classified yet
    kind: str = "transition"
    #: transition only: P1 harvest-now-decrypt-later or trust anchor, P2 High/Very High risk system, P3 the rest
    urgency: str = ""


@dataclass
class AssetRisk:
    asset: Asset
    score: float
    priority: str
    risk_level: str              # SP 800-30 level of risk (highest of the confidentiality and integrity events)
    lifetime_factor: float
    exposure_factor: float
    agility_factor: float
    criticality_factor: float
    migration_years: int
    mosca_at_risk: bool          # x + y > z with vulnerable confidentiality crypto
    readiness: float             # 0..1 share of this asset's crypto components that are quantum-ready
    findings: list[Finding] = field(default_factory=list)
    no_pfs: bool = False
    interim_controls: list[str] = field(default_factory=list)  # recommended until the system can be migrated
    needed_by: dt.date | None = None    # regulatory milestone for this system's open crypto
    deadline_at_risk: bool = False      # assessment date + migration estimate passes needed_by
    blockers: list[str] = field(default_factory=list)  # set for critical systems (see critical_blockers)
    nist: dict = field(default_factory=dict)   # per-event levels: initiation, adverse, likelihood, impact, risk
    worst_score: float = 0.0                   # the score if every algorithm were broken (for risk removed)

    @property
    def critical(self) -> bool:
        """High criticality, or a trust anchor (PKI, code signing) whatever its stated criticality."""
        return self.asset.criticality == "high" or self.asset.type in CRITICAL_TYPES

    @property
    def asymmetric_ready(self) -> bool:
        return all(c.status.is_ready for c in self.asset.components if c.role in ASYMMETRIC_ROLES)

    @property
    def needs_interim(self) -> bool:
        return bool(self.interim_controls)

    @property
    def interim_applied(self) -> bool:
        return bool(self.asset.compensating_controls)

    @property
    def worst_status(self) -> QuantumStatus:
        order = [QuantumStatus.BROKEN, QuantumStatus.VULNERABLE, QuantumStatus.UNKNOWN,
                 QuantumStatus.HYBRID, QuantumStatus.RESISTANT]
        statuses = {c.status for c in self.asset.components}
        return next((s for s in order if s in statuses), QuantumStatus.RESISTANT)

    def to_dict(self) -> dict:
        a = self.asset
        return {
            "asset_id": a.id, "name": a.name, "type": a.type, "owner": a.owner, "exposure": a.exposure,
            "data_lifetime_years": a.data_lifetime_years, "crypto_agility": a.crypto_agility,
            "criticality": a.criticality, "score": self.score, "priority": self.priority,
            "worst_status": self.worst_status.value, "readiness_pct": round(self.readiness * 100, 1),
            "mosca_at_risk": self.mosca_at_risk, "no_forward_secrecy": self.no_pfs, "migration_years_estimate": self.migration_years,
            "risk_level": self.risk_level, "nist": self.nist,
            "context_factors": {"lifetime": self.lifetime_factor, "exposure": self.exposure_factor,
                                "agility": self.agility_factor, "criticality": self.criticality_factor},
            "findings": [asdict(f) for f in self.findings],
            "interim_controls": self.interim_controls,
            "needed_by": self.needed_by.isoformat() if self.needed_by else None,
            "deadline_at_risk": self.deadline_at_risk, "critical": self.critical, "blockers": self.blockers,
            "compensating_controls_applied": self.asset.compensating_controls,
            "platform": a.platform,
            "tls_issues": [i.__dict__ for i in a.tls_issues],
        }


#: Asset types that are trust anchors: a failure there undermines every system that relies on them.
CRITICAL_TYPES = {"pki", "code_signing"}
#: Roles a quantum computer breaks (symmetric ciphers, hashes and MACs only lose some margin).
ASYMMETRIC_ROLES = (Role.KEY_EXCHANGE, Role.SIGNATURE, Role.PROTOCOL)
#: Weight of a component in the risk-weighted readiness, by role.
ROLE_WEIGHT = {Role.KEY_EXCHANGE: 1.0, Role.SIGNATURE: 1.0, Role.PROTOCOL: 1.0,
               Role.CIPHER: 0.25, Role.HASH: 0.25, Role.MAC: 0.25}


@dataclass
class Assessment:
    inventory: Inventory
    config: RiskConfig
    risks: list[AssetRisk]
    regulation: Regulation | None = None

    @property
    def readiness_pct(self) -> float:
        """Share of all crypto components that are quantum-ready (resistant or hybrid)."""
        comps = [c for r in self.risks for c in r.asset.components]
        return round(100 * sum(c.status.is_ready for c in comps) / len(comps), 1) if comps else 0.0

    @property
    def critical_readiness_pct(self) -> float:
        """Share of critical systems (high criticality, PKI, code signing) whose asymmetric crypto is all quantum-ready."""
        crit = [r for r in self.risks if r.critical]
        return round(100 * sum(r.asymmetric_ready for r in crit) / len(crit), 1) if crit else 100.0

    @property
    def weighted_readiness_pct(self) -> float:
        """Readiness weighted by business impact: system criticality x exposure x role (asymmetric 1, symmetric 0.25).

        80 AES-256 and 20 RSA components on the same system give 80% component readiness but 50% here.
        """
        num = den = 0.0
        for r in self.risks:
            sw = CRITICALITY_FACTOR[r.asset.criticality] * EXPOSURE_FACTOR[r.asset.exposure]
            for c in r.asset.components:
                w = sw * ROLE_WEIGHT[c.role]
                den += w
                num += w * c.status.is_ready
        return round(100 * num / den, 1) if den else 0.0

    @property
    def critical_blockers(self) -> list[AssetRisk]:
        return [r for r in self.risks if r.blockers]

    @property
    def assets_ready_pct(self) -> float:
        return round(100 * sum(r.readiness == 1.0 for r in self.risks) / len(self.risks), 1) if self.risks else 0.0

    @property
    def risk_reduction_pct(self) -> float:
        """How much of the worst-case risk has been removed (100 = no quantum risk left)."""
        worst = sum(r.worst_score for r in self.risks)
        return round(100 * (1 - sum(r.score for r in self.risks) / worst), 1) if worst else 100.0

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in QuantumStatus}
        for r in self.risks:
            for comp in r.asset.components:
                out[comp.status.value] += 1
        return out

    def finding_counts(self) -> dict[str, int]:
        """Findings that are exploitable today, by transition urgency, and still to classify."""
        out = {"current": 0, "P1": 0, "P2": 0, "P3": 0, "review": 0}
        for r in self.risks:
            for f in r.findings:
                out[f.urgency or f.kind] += 1
        return out

    def priority_counts(self) -> dict[str, int]:
        out = {p: 0 for p in ("critical", "high", "medium", "low", "none")}
        for r in self.risks:
            out[r.priority] += 1
        return out

    def summary(self) -> dict:
        return {
            "organization": self.inventory.organization,
            "assessment_date": self.inventory.assessment_date.isoformat(),
            "assets": len(self.risks),
            "crypto_components": sum(len(r.asset.components) for r in self.risks),
            "readiness_pct": self.readiness_pct,
            "critical_readiness_pct": self.critical_readiness_pct,
            "weighted_readiness_pct": self.weighted_readiness_pct,
            "critical_blockers": len(self.critical_blockers),
            "deadline_at_risk_assets": sum(r.deadline_at_risk for r in self.risks),
            "findings_current": self.finding_counts()["current"],
            "findings_transition_p1": self.finding_counts()["P1"],
            "assets_ready_pct": self.assets_ready_pct,
            "risk_reduction_pct": self.risk_reduction_pct,
            "mosca_at_risk_assets": sum(r.mosca_at_risk for r in self.risks),
            "no_forward_secrecy_assets": sum(r.no_pfs for r in self.risks),
            "status_counts": self.counts(),
            "priority_counts": self.priority_counts(),
            "total_risk_score": round(sum(r.score for r in self.risks), 1),
        }


#: Score thresholds that match the SP 800-30 ranges: Very High 96+, High 80+, Moderate 21+, Low/Very Low above 0.
MEDIUM_SCORE, HIGH_SCORE, CRITICAL_SCORE = 21, 80, 96


def priority_band(score: float) -> str:
    if score >= CRITICAL_SCORE:
        return "critical"
    if score >= HIGH_SCORE:
        return "high"
    if score >= MEDIUM_SCORE:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def finding_kind(comp, asset: Asset, hndl: bool, priority: str) -> tuple[str, str]:
    """Split findings like an incident queue: what is exploitable today vs what must move before the deadline."""
    if comp.status == QuantumStatus.BROKEN:
        return "current", ""
    if comp.status == QuantumStatus.UNKNOWN:
        return "review", ""
    if (comp.role in CONFIDENTIALITY_ROLES and hndl) or (comp.role == Role.SIGNATURE and asset.type in CRITICAL_TYPES):
        return "transition", "P1"
    return "transition", "P2" if priority in ("critical", "high") else "P3"


def level_score(level: int, context: float, adverse: int) -> float:
    """Place the system inside the SP 800-30 range of its level: half our weighted context, half the SP 800-30
    value of the likelihood of adverse impact (so a broken or long-exposed algorithm ranks above a merely
    vulnerable one with the same level)."""
    lo, hi = LEVEL_RANGE[level]
    return round(lo + (hi - lo) * (context + LEVEL_VALUE[adverse] / 10) / 2, 1)


def impacts(asset: Asset) -> tuple[int, int]:
    """FIPS 199 impact for (confidentiality, integrity). Trust anchors (PKI, code signing) have Very High
    integrity impact: a forged root or signing key compromises every system that trusts it."""
    default = CRITICALITY_IMPACT[asset.criticality]
    conf = IMPACT[asset.impact_confidentiality or default]
    integ = IMPACT[asset.impact_integrity] if asset.impact_integrity else (
        4 if asset.type in CRITICAL_TYPES else IMPACT[default])
    return conf, integ


def score_asset(asset: Asset, config: RiskConfig, year: int) -> AssetRisk:
    comps = asset.components
    migration = MIGRATION_YEARS[asset.crypto_agility]
    horizon = max(config.crqc_year - year, 1)
    t = (asset.data_lifetime_years + migration) / horizon
    lifetime = min(1.0, t)
    e = EXPOSURE_FACTOR[asset.exposure]
    a = AGILITY_FACTOR[asset.crypto_agility]
    c = CRITICALITY_FACTOR[asset.criticality]
    no_pfs = lacks_forward_secrecy(asset)
    context = config.context(lifetime, e, a, c, no_pfs)
    init = INITIATION[asset.exposure]
    imp = dict(zip(("confidentiality", "integrity"), impacts(asset)))
    nist: dict = {"likelihood_of_initiation": LEVELS[init], "mosca_ratio": round(t, 2)}
    level, score = -1, 0.0
    for objective, is_conf in (("confidentiality", True), ("integrity", False)):
        statuses = {x.status for x in comps if (x.role in CONFIDENTIALITY_ROLES) == is_conf}
        adv = adverse_level(statuses, t, is_conf, no_pfs, config)
        if adv is None:
            continue
        lik = G5[init][adv]
        risk = I2[lik][imp[objective]]
        nist[objective] = {"adverse_impact": LEVELS[adv], "likelihood": LEVELS[lik], "impact": LEVELS[imp[objective]],
                           "risk": LEVELS[risk]}
        level, score = max((level, score), (risk, level_score(risk, context, adv)))
    # worst case: every algorithm broken, for the objectives this system actually has crypto for
    present = [imp["confidentiality" if conf else "integrity"] for conf in {x.role in CONFIDENTIALITY_ROLES for x in comps}]
    worst = level_score(I2[G5[init][4]][max(present)], context, 4) if comps else 0.0
    conf_vulnerable = any(
        comp.role in CONFIDENTIALITY_ROLES and comp.status in (QuantumStatus.VULNERABLE, QuantumStatus.BROKEN)
        for comp in comps)
    mosca = conf_vulnerable and (asset.data_lifetime_years + migration) > horizon
    readiness = sum(comp.status.is_ready for comp in comps) / len(comps) if comps else 0.0
    prio = priority_band(score)
    findings = [
        Finding(asset.id, comp.role.value, comp.name, comp.status.value, comp.reason, comp.recommendation,
                list(comp.references), *finding_kind(comp, asset, mosca, prio))
        for comp in comps if not comp.status.is_ready
    ]
    if no_pfs:
        findings.insert(0, Finding(asset.id, "key_exchange", "No forward secrecy", "vulnerable", PFS_REASON, PFS_FIX,
                                   list(PFS_REFS), "current"))
    risk = AssetRisk(asset, score, prio, LEVELS[level] if level >= 0 else "None", round(lifetime, 2),
                     e, a, c, migration, mosca, round(readiness, 3), findings, no_pfs, nist=nist, worst_score=worst)
    risk.interim_controls = interim_controls(risk, year, config)
    return risk


#: System types that carry interactive sessions, where forward secrecy applies.
SESSION_TYPES = {"tls_endpoint", "vpn", "ssh", "email", "application", "iot", "other"}
PFS_REASON = ("Static key exchange (RSA key transport or static (EC)DH): anyone who records the traffic and later "
              "obtains the server's private key (theft, legal demand, or a quantum computer) can decrypt every past session.")
PFS_FIX = ("Remove non-ECDHE/DHE suites now (forward secrecy stops key-theft decryption), then move to hybrid "
           "X25519MLKEM768: ECDHE alone is elliptic-curve and is still broken by a quantum computer.")
PFS_REFS = ("NIST SP 800-52 Rev.2 (TLS 1.2 servers should prefer ephemeral key exchange; TLS 1.3 requires it)",)


def lacks_forward_secrecy(asset: Asset) -> bool:
    """True when a session system negotiates without ephemeral key exchange."""
    if asset.type not in SESSION_TYPES:
        return False
    if any(c.role == Role.KEY_EXCHANGE and c.family == "RSA" for c in asset.components):
        return True
    return bool(asset.tls and any(s.kex in ("RSA", "ECDH", "DH") for s in asset.tls.suites))


def interim_controls(r: AssetRisk, year: int, config: RiskConfig) -> list[str]:
    """Compensating controls for systems that are at risk but cannot be migrated soon.

    Triggered when a system's risk is Moderate or higher and either has low/hard-coded crypto-agility
    (needs code changes, a vendor release or a hardware refresh) or is already at
    harvest-now-decrypt-later risk. These reduce exposure while the real fix is planned; they do
    not make the crypto quantum-safe, so the system stays in the register until it is migrated.
    """
    a = r.asset
    hard_to_fix = a.crypto_agility in ("low", "hardcoded") or a.hardware_pqc_support == "no"
    if r.score < MEDIUM_SCORE or not (hard_to_fix or r.mosca_at_risk):
        return []
    comps = a.components
    weak_conf = any(c.role in CONFIDENTIALITY_ROLES and not c.status.is_ready for c in comps)
    weak_sig = any(c.role == Role.SIGNATURE and not c.status.is_ready for c in comps)
    out = ["Isolate the system: put it in its own network segment and allow-list who and what can reach it."]
    if a.exposure in ("internet", "partner") and weak_conf:
        out.append("Remove direct internet/partner exposure: front it with a PQC-capable gateway or reverse proxy "
                   "(TLS 1.3 + X25519MLKEM768) so traffic crossing untrusted networks is protected.")
    wireguard = any(c.family == "WireGuard" for c in comps)
    if weak_conf and wireguard:
        out.append("WireGuard: set a random PresharedKey for every peer (`wg genpsk`), ideally rotated automatically by a "
                   "post-quantum key exchange such as Rosenpass. The PSK is mixed into the handshake, so recorded traffic "
                   "stays confidential even if X25519 is broken.")
    elif weak_conf and a.type in ("vpn", "network_device"):
        out.append("IKEv2/IPsec: mix a post-quantum preshared key (PPK, RFC 8784) into the key exchange if both peers support "
                   "it. Use a random 256-bit PPK per peer pair, rotate it, and record it as key_exchange `<group>+PPK`.")
    if weak_conf and a.type in ("vpn", "database", "storage", "application", "iot", "other"):
        out.append("Carry its traffic over untrusted links inside a PQC-capable tunnel (e.g. IKEv2 with an ML-KEM "
                   "additional key exchange, RFC 9370) until the system itself is upgraded.")
    if weak_conf and a.data_lifetime_years >= 10:
        out.append("Minimise long-lived secrets: send and keep less sensitive data, shorten retention, and re-encrypt "
                   "archives with AES-256 under quantum-safe key wrapping.")
    if weak_sig and a.type in ("code_signing", "pki", "certificate"):
        out.append("Protect signing keys in an HSM, restrict who can sign, and monitor for unexpected certificates "
                   "or signed artefacts.")
    out.append("Log and monitor access; record a risk exception with owner, review date and the replacement plan "
               "(vendor PQC release or hardware replacement).")
    return out


def _needed_by(r: AssetRisk, reg: Regulation) -> dt.date | None:
    open_comps = [c for c in r.asset.components if not c.status.is_ready]
    if any(c.role in CONFIDENTIALITY_ROLES for c in open_comps):
        return reg.key_establishment
    if any(c.role == Role.SIGNATURE for c in open_comps):
        return reg.trust_anchors if r.asset.type in CRITICAL_TYPES else reg.signatures
    return reg.complete if open_comps else None


def _blockers(r: AssetRisk, inventory: Inventory) -> list[str]:
    """Why a critical system with quantum-vulnerable asymmetric crypto cannot simply be migrated."""
    a = r.asset
    if not r.critical or r.asymmetric_ready:
        return []
    out = []
    if any(c.status == QuantumStatus.BROKEN for c in a.components):
        out.append("crypto already broken today")
    if a.crypto_agility in ("hardcoded", "low"):
        out.append(f"crypto agility {a.crypto_agility}")
    if a.hardware_pqc_support in ("no", "unknown"):
        out.append(f"hardware PQC support {a.hardware_pqc_support}")
    elif a.hardware_pqc_support in ("yes", "update") and not a.pqc_support_verified:
        out.append("hardware PQC support claimed, not verified")
    v = inventory.vendor(a.vendor)
    if v is not None and not (v.assessed and v.pqc_roadmap == "yes" and v.verified):
        out.append("vendor PQC roadmap " + ("not verified" if v.assessed and v.pqc_roadmap == "yes" else
                                            v.pqc_roadmap if v.assessed else "not assessed"))
    if r.deadline_at_risk and r.needed_by:
        out.append(f"migration estimate passes the {r.needed_by.isoformat()} deadline")
    if any(c.status == QuantumStatus.UNKNOWN for c in a.components):
        out.append("unclassified algorithms")
    return out


def assess(inventory: Inventory, config: RiskConfig | None = None) -> Assessment:
    rg = inventory.regulatory or {}
    config = config or RiskConfig()
    reg = resolve(rg.get("jurisdiction"), rg.get("sector") or _sector(inventory.sector), rg.get("risk_appetite"),
                  rg.get("crqc_scenario"), config.crqc_year if config.crqc_year is not None else rg.get("crqc_year"),
                  rg.get("deadlines"), inventory.assessment_date)
    config = RiskConfig(**{**asdict(config), "crqc_year": reg.crqc_year})
    year = inventory.assessment_date.year
    risks = sorted((score_asset(a, config, year) for a in inventory.assets), key=lambda r: (-r.score, r.asset.id))
    for r in risks:
        r.needed_by = _needed_by(r, reg)
        if r.needed_by:
            finish = inventory.assessment_date.replace(year=inventory.assessment_date.year + r.migration_years,
                                                       day=min(inventory.assessment_date.day, 28))
            r.deadline_at_risk = finish > r.needed_by
        r.blockers = _blockers(r, inventory)
    return Assessment(inventory, config, risks, reg)


def _sector(raw: str | None) -> str | None:
    from .inventory import SECTOR_ALIASES
    from .regulatory import SECTORS

    if not raw:
        return None
    s = str(raw).strip().lower()
    s = SECTOR_ALIASES.get(s, s)
    return s if s in SECTORS else "other"
