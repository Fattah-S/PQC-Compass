"""Inventory model and YAML loader.

The inventory is deliberately simple so a non-cryptographer can fill it in:
one entry per system, with a handful of business questions (exposure, how
long the data must stay secret, how easy it is to change the crypto) and
the algorithms it uses, by role.
"""

from __future__ import annotations

import dataclasses
import datetime as dt
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .classifier import Classification, QuantumStatus, Role, classify
from .tls_profile import INSPECTION_MODES, TlsIssue, TlsProfile, inspection_issues, parse_profile

ASSET_TYPES = (
    "tls_endpoint", "vpn", "ssh", "certificate", "pki", "code_signing",
    "database", "storage", "application", "email", "iot", "macsec", "network_device", "other",
)
EXPOSURES = ("internet", "partner", "internal", "isolated")
AGILITY = ("high", "medium", "low", "hardcoded")
CRITICALITY = ("high", "medium", "low")
#: FIPS 199 potential impact, extended with SP 800-30's "very-high" for harm to many systems or organisations.
IMPACT_LEVELS = ("low", "moderate", "high", "very-high")
PLATFORMS = ("nginx", "apache", "haproxy", "openssl", "windows", "java", "openssh", "strongswan", "wireguard", "macsec",
             "appliance", "other")
HARDWARE_SUPPORT = ("yes", "update", "no", "unknown")
#: Pre-switch PQC tests per system (core/testplan.py) and the results an organisation records for them.
PQC_TESTS = ("interop", "performance", "rollback", "module", "negotiation", "signatures")
TEST_STATUSES = ("not-started", "passed", "failed", "n/a")


class InventoryError(ValueError):
    """Raised when the inventory file is invalid. Message lists every problem found."""


@dataclass
class Asset:
    id: str
    name: str
    type: str
    exposure: str
    data_lifetime_years: float
    crypto_agility: str
    criticality: str
    owner: str | None
    crypto: dict[Role, list[str]]
    notes: str | None = None
    compensating_controls: list[str] = field(default_factory=list)
    vendor: str | None = None
    platform: str | None = None
    tls: TlsProfile | None = None
    legacy_clients: list[str] = field(default_factory=list)
    hardware_pqc_support: str | None = None   # yes | update | no | unknown
    pqc_support_verified: bool = False        # the PQC claim was checked (version, configuration, crypto module)
    impact_confidentiality: str | None = None  # FIPS 199 impact if confidentiality is lost; None = from criticality
    impact_integrity: str | None = None        # FIPS 199 impact if integrity/authenticity is lost; None = from criticality
    pqc_tests: dict[str, str] = field(default_factory=dict)  # test key -> not-started | passed | failed | n/a
    tls_inspection: dict | None = None        # {mode: none|inline|passive, pqc_support, decrypt_mirror}
    end_of_support: dt.date | None = None
    replacement_cost: float | None = None
    components: list[Classification] = field(default_factory=list)

    def classify(self) -> list[Classification]:
        comps = [classify(alg, role) for role, algs in self.crypto.items() for alg in algs]
        if self.tls:
            seen = {(c.role, c.name) for c in comps}
            comps += [c for c in self.tls.components() if (c.role, c.name) not in seen]
        if any(c.family == "PSK-hybrid" for c in comps):
            # WireGuard is only quantum-vulnerable because of X25519; a mixed-in PSK fixes that.
            comps = [dataclasses.replace(c, status=QuantumStatus.HYBRID, reason="WireGuard with a preshared key mixed in.",
                                         recommendation="Keep; rotate the PSK (e.g. Rosenpass).")
                     if c.family == "WireGuard" else c for c in comps]
        self.components = comps
        return comps

    @property
    def tls_issues(self) -> list[TlsIssue]:
        return (self.tls.issues() if self.tls else []) + inspection_issues(self.tls_inspection)


YES_NO_UNKNOWN = ("yes", "no", "unknown")


@dataclass
class Vendor:
    """A supplier whose product or service carries crypto for one or more systems (third-party risk)."""
    name: str
    pqc_roadmap: str = "unknown"            # yes | no | unknown: published plan for PQC support
    pqc_available: dt.date | None = None    # when PQC (hybrid ML-KEM / ML-DSA) is or will be available
    agility_commitment: str = "unknown"     # yes | no | unknown: contract says algorithms can be changed by config
    support_until: dt.date | None = None
    contract_renewal: dt.date | None = None
    contact: str | None = None
    notes: str | None = None
    assessed: bool = True                   # False when only named on an asset, not described in `vendors:`
    verified: bool = False                  # roadmap / PQC claim checked against evidence (release notes, test, CMVP)


@dataclass
class Inventory:
    organization: str
    sector: str | None
    assessment_date: dt.date
    assets: list[Asset]
    source: str | None = None
    vendors: list[Vendor] = field(default_factory=list)
    #: jurisdiction, risk_appetite, crqc_scenario, crqc_year, deadlines (see core/regulatory.py)
    regulatory: dict = field(default_factory=dict)

    def vendor(self, name: str | None) -> Vendor | None:
        if not name:
            return None
        key = str(name).strip().lower()
        return next((v for v in self.vendors if v.name.lower() == key), None)


def _yes_no(value: Any) -> str:
    """YAML reads bare yes/no as booleans; map them back."""
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value).strip().lower()


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value if v is not None and str(v).strip()]
    return [str(value)]


def parse_inventory(data: dict[str, Any], source: str | None = None) -> Inventory:
    errors: list[str] = []
    if not isinstance(data, dict):
        raise InventoryError("Inventory must be a YAML mapping with 'organization' and 'assets'.")
    org = data.get("organization") or {}
    if isinstance(org, str):
        org = {"name": org}
    date_raw = org.get("assessment_date") or dt.date.today()
    try:
        date = date_raw if isinstance(date_raw, dt.date) else dt.date.fromisoformat(str(date_raw))
    except ValueError:
        errors.append(f"organization.assessment_date '{date_raw}' is not YYYY-MM-DD")
        date = dt.date.today()

    regulatory = _parse_regulatory(org, errors)
    assets: list[Asset] = []
    seen: set[str] = set()
    raw_assets = data.get("assets") or []
    if not raw_assets:
        errors.append("'assets' is empty: add at least one system")
    for i, a in enumerate(raw_assets):
        where = f"assets[{i}]"
        if not isinstance(a, dict):
            errors.append(f"{where} must be a mapping")
            continue
        aid = str(a.get("id") or f"asset-{i + 1}")
        where = f"asset '{aid}'"
        if aid in seen:
            errors.append(f"{where}: duplicate id")
        seen.add(aid)

        def pick(key: str, allowed: tuple[str, ...], default: str, a: dict = a, where: str = where) -> str:
            val = str(a.get(key, default)).strip().lower()
            if val not in allowed:
                errors.append(f"{where}: {key} '{val}' must be one of {', '.join(allowed)}")
                return default
            return val

        atype = pick("type", ASSET_TYPES, "other")
        exposure = pick("exposure", EXPOSURES, "internal")
        agility = pick("crypto_agility", AGILITY, "medium")
        criticality = pick("criticality", CRITICALITY, "medium")
        impacts = {k: pick(k, IMPACT_LEVELS, "moderate",
                           {k: str(a[k]).strip().lower().replace("_", "-").replace(" ", "-")})
                   if a.get(k) not in (None, "") else None for k in ("impact_confidentiality", "impact_integrity")}
        try:
            lifetime = float(a.get("data_lifetime_years", 5))
            if lifetime < 0:
                raise ValueError
        except (TypeError, ValueError):
            errors.append(f"{where}: data_lifetime_years must be a non-negative number")
            lifetime = 5.0

        crypto_raw = a.get("crypto") or {}
        crypto: dict[Role, list[str]] = {}
        for key, val in crypto_raw.items():
            try:
                role = Role(str(key).strip().lower())
            except ValueError:
                errors.append(f"{where}: unknown crypto role '{key}' (use {', '.join(r.value for r in Role)})")
                continue
            algs = _as_list(val)
            if algs:
                crypto[role] = algs
        tls = parse_profile(a.get("tls")) if isinstance(a.get("tls"), dict) or a.get("tls") is None else None
        if a.get("tls") is not None and not isinstance(a.get("tls"), dict):
            errors.append(f"{where}: 'tls' must be a mapping with versions / cipher_suites / groups")
        platform = a.get("platform")
        if platform is not None:
            platform = str(platform).strip().lower()
            if platform not in PLATFORMS:
                errors.append(f"{where}: platform '{platform}' must be one of {', '.join(PLATFORMS)}")
                platform = None
        hw = a.get("hardware_pqc_support")
        if hw is not None:
            hw = _yes_no(hw)
            if hw not in HARDWARE_SUPPORT:
                errors.append(f"{where}: hardware_pqc_support '{hw}' must be one of {', '.join(HARDWARE_SUPPORT)}")
                hw = None
        tests: dict[str, str] = {}
        raw_tests = a.get("pqc_tests") or {}
        if not isinstance(raw_tests, dict):
            errors.append(f"{where}: pqc_tests must be a mapping, e.g. {{interop: passed}}")
            raw_tests = {}
        for k, v in raw_tests.items():
            val = str(v).strip().lower().replace("_", "-").replace(" ", "-")
            val = {"na": "n/a", "n-a": "n/a", "pass": "passed", "fail": "failed", "todo": "not-started"}.get(val, val)
            if k not in PQC_TESTS or val not in TEST_STATUSES:
                errors.append(f"{where}: pqc_tests.{k}: '{v}' (tests: {', '.join(PQC_TESTS)}; "
                              f"status: {', '.join(TEST_STATUSES)})")
                continue
            tests[k] = val
        insp = a.get("tls_inspection")
        if insp is not None:
            if not isinstance(insp, dict):
                errors.append(f"{where}: tls_inspection must be a mapping with mode / pqc_support / decrypt_mirror")
                insp = None
            else:
                insp = {"mode": str(insp.get("mode", "none")).lower(),
                        "pqc_support": _yes_no(insp.get("pqc_support", "unknown")),
                        "decrypt_mirror": bool(insp.get("decrypt_mirror", False))}
                if insp["mode"] not in INSPECTION_MODES:
                    errors.append(f"{where}: tls_inspection.mode must be one of {', '.join(INSPECTION_MODES)}")
                if insp["pqc_support"] not in HARDWARE_SUPPORT:
                    errors.append(f"{where}: tls_inspection.pqc_support must be one of {', '.join(HARDWARE_SUPPORT)}")
        eos = a.get("end_of_support")
        if eos is not None and not isinstance(eos, dt.date):
            try:
                eos = dt.date.fromisoformat(str(eos))
            except ValueError:
                errors.append(f"{where}: end_of_support '{eos}' is not YYYY-MM-DD")
                eos = None
        cost = a.get("replacement_cost")
        if cost is not None:
            try:
                cost = float(cost)
            except (TypeError, ValueError):
                errors.append(f"{where}: replacement_cost must be a number")
                cost = None
        if not crypto and not tls:
            errors.append(f"{where}: 'crypto' lists no algorithms")

        assets.append(Asset(
            id=aid, name=str(a.get("name") or aid), type=atype, exposure=exposure,
            data_lifetime_years=lifetime, crypto_agility=agility, criticality=criticality,
            owner=a.get("owner"), crypto=crypto, notes=a.get("notes"), vendor=a.get("vendor"),
            compensating_controls=_as_list(a.get("compensating_controls")),
            platform=platform, tls=tls, legacy_clients=_as_list(a.get("legacy_clients")),
            hardware_pqc_support=hw, pqc_support_verified=_yes_no(a.get("pqc_support_verified", "no")) == "yes",
            end_of_support=eos, replacement_cost=cost, tls_inspection=insp, pqc_tests=tests, **impacts,
        ))

    if errors:
        raise InventoryError("Invalid inventory:\n  - " + "\n  - ".join(errors))
    for asset in assets:
        asset.classify()
    vendors = _parse_vendors(data.get("vendors"), assets, errors)
    if errors:
        raise InventoryError("Invalid inventory:\n  - " + "\n  - ".join(errors))
    return Inventory(organization=str(org.get("name") or "Unnamed organization"), sector=org.get("sector"),
                     assessment_date=date, assets=assets, source=source, vendors=vendors,
                     regulatory=regulatory)


SECTOR_ALIASES = {"finance": "financial", "banking": "financial", "bank": "financial", "insurance": "financial",
                  "public": "government", "public sector": "government", "energy": "critical-infrastructure",
                  "utilities": "critical-infrastructure", "transport": "critical-infrastructure",
                  "healthcare": "health", "telecommunications": "telecom", "it": "technology"}


def _parse_regulatory(org: dict, errors: list[str]) -> dict:
    from .regulatory import APPETITES, CRQC_SCENARIOS, MILESTONES, PROFILES, SECTORS

    out: dict[str, Any] = {}
    for key, allowed in (("jurisdiction", tuple(PROFILES)), ("risk_appetite", APPETITES),
                         ("crqc_scenario", tuple(CRQC_SCENARIOS)), ("sector", SECTORS)):
        val = org.get(key)
        if val is None:
            continue
        val = str(val).strip().lower()
        if key == "sector":
            val = SECTOR_ALIASES.get(val, val)
        if val not in allowed:
            if key == "sector":
                val = "other"
            else:
                errors.append(f"organization.{key} '{val}' must be one of {', '.join(allowed)}")
                continue
        out[key] = val
    if org.get("crqc_year") is not None:
        try:
            out["crqc_year"] = int(org["crqc_year"])
        except (TypeError, ValueError):
            errors.append("organization.crqc_year must be a year, e.g. 2035")
    dl = org.get("deadlines") or {}
    if not isinstance(dl, dict):
        errors.append("organization.deadlines must be a mapping, e.g. {key_establishment: 2030-12-31}")
        dl = {}
    deadlines = {}
    for k, v in dl.items():
        if k not in MILESTONES:
            errors.append(f"organization.deadlines.{k}: use one of {', '.join(MILESTONES)}")
            continue
        d = _date(v, f"organization.deadlines.{k}", errors)
        if d:
            deadlines[k] = d
    if deadlines:
        out["deadlines"] = deadlines
    return out


def _date(value: Any, where: str, errors: list[str]) -> dt.date | None:
    if value is None or value == "":
        return None
    if isinstance(value, dt.date):
        return value
    text = str(value)
    try:
        return dt.date.fromisoformat(text if len(text) > 7 else f"{text}-01")  # accept YYYY-MM
    except ValueError:
        errors.append(f"{where}: '{value}' is not YYYY-MM-DD or YYYY-MM")
        return None


def _parse_vendors(raw: Any, assets: list[Asset], errors: list[str]) -> list[Vendor]:
    vendors: list[Vendor] = []
    if raw is not None and not isinstance(raw, list):
        errors.append("'vendors' must be a list")
        raw = []
    for i, v in enumerate(raw or []):
        if not isinstance(v, dict) or not v.get("name"):
            errors.append(f"vendors[{i}]: needs at least a name")
            continue
        where = f"vendor '{v['name']}'"
        vend = Vendor(name=str(v["name"]).strip(), contact=v.get("contact"), notes=v.get("notes"),
                      verified=_yes_no(v.get("verified", "no")) == "yes")
        for key in ("pqc_roadmap", "agility_commitment"):
            val = _yes_no(v.get(key, "unknown"))
            if val not in YES_NO_UNKNOWN:
                errors.append(f"{where}: {key} must be yes, no or unknown")
                val = "unknown"
            setattr(vend, key, val)
        for key in ("pqc_available", "support_until", "contract_renewal"):
            setattr(vend, key, _date(v.get(key), f"{where}: {key}", errors))
        vendors.append(vend)
    known = {v.name.lower() for v in vendors}
    for a in assets:
        if a.vendor and str(a.vendor).strip().lower() not in known:
            vendors.append(Vendor(name=str(a.vendor).strip(), assessed=False))
            known.add(str(a.vendor).strip().lower())
    return vendors


def load_inventory(path: str | Path) -> Inventory:
    path = Path(path)
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    return parse_inventory(data, source=str(path))
