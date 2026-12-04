"""Risk scoring and readiness metrics.

Score (0-100) per asset::

    base    = 0.40*L + 0.25*E + 0.20*A + 0.15*C          (weights sum to exactly 1)
    context = base + 0.15 * P * (1 - base)                (no forward secrecy amplifies the remaining headroom)
    score   = 100 * V * context

    V  algorithm vulnerability (0..1)  - a *gate*: quantum-safe crypto has no quantum risk
    L  data-lifetime pressure (0..1)   - Mosca's inequality: (shelf-life + migration time) / years-to-CRQC
    E  exposure (internet > partner > internal > isolated)
    A  crypto-agility difficulty (hard-coded crypto must start earliest)
    C  business criticality
    P  1 when a session system has no forward secrecy

Because the four base weights sum to 1 and P only takes a share of what is left, the context reaches 1
only when every factor is at its maximum: it never saturates early, so systems stay distinguishable.

All weights live in :class:`RiskConfig` so an organisation can tune and document them.
"""

from __future__ import annotations

import datetime as dt
from dataclasses import asdict, dataclass, field

from .classifier import CONFIDENTIALITY_ROLES, Classification, QuantumStatus, Role
from .inventory import Asset, Inventory
from .regulatory import Regulation, resolve

EXPOSURE_FACTOR = {"internet": 1.0, "partner": 0.7, "internal": 0.4, "isolated": 0.15}
AGILITY_FACTOR = {"high": 0.2, "medium": 0.5, "low": 0.8, "hardcoded": 1.0}
CRITICALITY_FACTOR = {"high": 1.0, "medium": 0.6, "low": 0.3}
#: Typical years needed to migrate a system, by crypto-agility (y in Mosca's x + y > z).
MIGRATION_YEARS = {"high": 1, "medium": 2, "low": 4, "hardcoded": 6}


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
    #: vulnerability weight per (status, confidentiality?) - see docs/methodology.md
    v_broken: float = 1.0
    v_vulnerable_confidentiality: float = 1.0   # harvest-now-decrypt-later applies today
    v_vulnerable_authenticity: float = 0.75     # signatures only fail once a CRQC exists
    v_unknown: float = 0.6
    v_hybrid: float = 0.0
    v_resistant: float = 0.0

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

    def vulnerability(self, c: Classification) -> float:
        if c.status == QuantumStatus.BROKEN:
            return self.v_broken
        if c.status == QuantumStatus.VULNERABLE:
            return self.v_vulnerable_confidentiality if c.role in CONFIDENTIALITY_ROLES else self.v_vulnerable_authenticity
        if c.status == QuantumStatus.UNKNOWN:
            return self.v_unknown
        return self.v_hybrid if c.status == QuantumStatus.HYBRID else self.v_resistant


@dataclass
class Finding:
    asset_id: str
    role: str
    algorithm: str
    status: str
    reason: str
    recommendation: str
    references: list[str]


@dataclass
class AssetRisk:
    asset: Asset
    score: float
    priority: str
    vulnerability: float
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
            "factors": {"vulnerability": self.vulnerability, "lifetime": self.lifetime_factor,
                        "exposure": self.exposure_factor, "agility": self.agility_factor,
                        "criticality": self.criticality_factor},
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
        worst = sum(100 * self._context(r) for r in self.risks)
        return round(100 * (1 - sum(r.score for r in self.risks) / worst), 1) if worst else 100.0

    def _context(self, r: AssetRisk) -> float:
        return self.config.context(r.lifetime_factor, r.exposure_factor, r.agility_factor, r.criticality_factor, r.no_pfs)

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in QuantumStatus}
        for r in self.risks:
            for comp in r.asset.components:
                out[comp.status.value] += 1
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
            "assets_ready_pct": self.assets_ready_pct,
            "risk_reduction_pct": self.risk_reduction_pct,
            "mosca_at_risk_assets": sum(r.mosca_at_risk for r in self.risks),
            "no_forward_secrecy_assets": sum(r.no_pfs for r in self.risks),
            "status_counts": self.counts(),
            "priority_counts": self.priority_counts(),
            "total_risk_score": round(sum(r.score for r in self.risks), 1),
        }


def priority_band(score: float) -> str:
    if score >= 70:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 30:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def score_asset(asset: Asset, config: RiskConfig, year: int) -> AssetRisk:
    comps = asset.components
    vuln = max((config.vulnerability(c) for c in comps), default=0.0)
    migration = MIGRATION_YEARS[asset.crypto_agility]
    horizon = max(config.crqc_year - year, 1)
    lifetime = min(1.0, (asset.data_lifetime_years + migration) / horizon)
    e = EXPOSURE_FACTOR[asset.exposure]
    a = AGILITY_FACTOR[asset.crypto_agility]
    c = CRITICALITY_FACTOR[asset.criticality]
    no_pfs = lacks_forward_secrecy(asset)
    context = config.context(lifetime, e, a, c, no_pfs)
    score = round(100 * vuln * context, 1)
    conf_vulnerable = any(
        comp.role in CONFIDENTIALITY_ROLES and comp.status in (QuantumStatus.VULNERABLE, QuantumStatus.BROKEN)
        for comp in comps)
    mosca = conf_vulnerable and (asset.data_lifetime_years + migration) > horizon
    readiness = sum(comp.status.is_ready for comp in comps) / len(comps) if comps else 0.0
    findings = [
        Finding(asset.id, comp.role.value, comp.name, comp.status.value, comp.reason, comp.recommendation, list(comp.references))
        for comp in comps if not comp.status.is_ready
    ]
    if no_pfs:
        findings.insert(0, Finding(asset.id, "key_exchange", "No forward secrecy", "vulnerable", PFS_REASON, PFS_FIX, list(PFS_REFS)))
    risk = AssetRisk(asset, score, priority_band(score), round(vuln, 2), round(lifetime, 2), e, a, c,
                     migration, mosca, round(readiness, 3), findings, no_pfs)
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

    Triggered when a system scores medium or higher and either has low/hard-coded crypto-agility
    (needs code changes, a vendor release or a hardware refresh) or is already at
    harvest-now-decrypt-later risk. These reduce exposure while the real fix is planned; they do
    not make the crypto quantum-safe, so the system stays in the register until it is migrated.
    """
    a = r.asset
    hard_to_fix = a.crypto_agility in ("low", "hardcoded") or a.hardware_pqc_support == "no"
    if r.score < 30 or not (hard_to_fix or r.mosca_at_risk):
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
        return reg.signatures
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
