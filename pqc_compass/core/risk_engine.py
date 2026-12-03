"""Risk scoring and readiness metrics.

Score (0-100) per asset::

    score = 100 * V * (0.40*L + 0.25*E + 0.20*A + 0.15*C)

    V  algorithm vulnerability (0..1)  - a *gate*: quantum-safe crypto has no quantum risk
    L  data-lifetime pressure (0..1)   - Mosca's inequality: (shelf-life + migration time) / years-to-CRQC
    E  exposure (internet > partner > internal > isolated)
    A  crypto-agility difficulty (hard-coded crypto must start earliest)
    C  business criticality

All weights live in :class:`RiskConfig` so an organisation can tune and document them.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field

from .classifier import CONFIDENTIALITY_ROLES, Classification, QuantumStatus, Role
from .inventory import Asset, Inventory

EXPOSURE_FACTOR = {"internet": 1.0, "partner": 0.7, "internal": 0.4, "isolated": 0.15}
AGILITY_FACTOR = {"high": 0.2, "medium": 0.5, "low": 0.8, "hardcoded": 1.0}
CRITICALITY_FACTOR = {"high": 1.0, "medium": 0.6, "low": 0.3}
#: Typical years needed to migrate a system, by crypto-agility (y in Mosca's x + y > z).
MIGRATION_YEARS = {"high": 1, "medium": 2, "low": 4, "hardcoded": 6}


@dataclass
class RiskConfig:
    crqc_year: int = 2035          # z in Mosca: planning horizon. 2035 = NIST IR 8547 disallow date.
    w_lifetime: float = 0.40
    w_exposure: float = 0.25
    w_agility: float = 0.20
    w_criticality: float = 0.15
    #: added to the context (capped at 1) when a session system has no forward secrecy: one stolen
    #: private key - today, or by a quantum computer later - decrypts every recorded session.
    w_no_pfs: float = 0.15
    #: vulnerability weight per (status, confidentiality?) - see docs/methodology.md
    v_broken: float = 1.0
    v_vulnerable_confidentiality: float = 1.0   # harvest-now-decrypt-later applies today
    v_vulnerable_authenticity: float = 0.75     # signatures only fail once a CRQC exists
    v_unknown: float = 0.6
    v_hybrid: float = 0.0
    v_resistant: float = 0.0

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
            "compensating_controls_applied": self.asset.compensating_controls,
            "platform": a.platform,
            "tls_issues": [i.__dict__ for i in a.tls_issues],
        }


@dataclass
class Assessment:
    inventory: Inventory
    config: RiskConfig
    risks: list[AssetRisk]

    @property
    def readiness_pct(self) -> float:
        """Share of all crypto components that are quantum-ready (resistant or hybrid)."""
        comps = [c for r in self.risks for c in r.asset.components]
        return round(100 * sum(c.status.is_ready for c in comps) / len(comps), 1) if comps else 0.0

    @property
    def assets_ready_pct(self) -> float:
        return round(100 * sum(r.readiness == 1.0 for r in self.risks) / len(self.risks), 1) if self.risks else 0.0

    @property
    def risk_reduction_pct(self) -> float:
        """How much of the worst-case risk has been removed (100 = no quantum risk left)."""
        worst = sum(100 * self._context(r) for r in self.risks)
        return round(100 * (1 - sum(r.score for r in self.risks) / worst), 1) if worst else 100.0

    def _context(self, r: AssetRisk) -> float:
        c = self.config
        return min(1.0, c.w_lifetime * r.lifetime_factor + c.w_exposure * r.exposure_factor
                   + c.w_agility * r.agility_factor + c.w_criticality * r.criticality_factor
                   + (c.w_no_pfs if r.no_pfs else 0.0))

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
    context = min(1.0, config.w_lifetime * lifetime + config.w_exposure * e
                  + config.w_agility * a + config.w_criticality * c + (config.w_no_pfs if no_pfs else 0.0))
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


def assess(inventory: Inventory, config: RiskConfig | None = None) -> Assessment:
    config = config or RiskConfig()
    year = inventory.assessment_date.year
    risks = sorted((score_asset(a, config, year) for a in inventory.assets), key=lambda r: (-r.score, r.asset.id))
    return Assessment(inventory, config, risks)
