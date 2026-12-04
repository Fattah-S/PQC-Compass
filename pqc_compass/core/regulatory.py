"""Threat horizon and regulatory profile, kept apart on purpose.

Two different dates drive a PQC programme and they must not be mixed up:

* **When a cryptographically relevant quantum computer (CRQC) may exist.** This is a threat
  estimate and is uncertain. It is the ``z`` in Mosca's inequality (``x + y > z``) and feeds the
  risk score. It is chosen as a *scenario*; it is not a legal date.
* **When a regulator expects the migration to be done.** This depends on the jurisdiction and
  sector and drives roadmap targets, hardware and vendor "needed by" dates and the
  "deadline at risk" flag. It does not change the threat.

The risk appetite links the two only through choices the organisation makes explicitly: a low
appetite plans against the early threat scenario and sets internal targets a year ahead of the
regulator. Profiles are a starting point: confirm the dates with your own regulator and override
them in the inventory (``organization.deadlines``).
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field

#: Threat scenarios for the CRQC year. Context: the Global Risk Institute "Quantum Threat Timeline
#: Report 2025" (26 experts, published March 2026) rates a CRQC "quite possible (28-49%) within the
#: next 10 years, and likely (51-70%) in the next 15".
CRQC_SCENARIOS: dict[str, tuple[int, str]] = {
    "early": (2030, ("Tail-risk planning: a CRQC around 2030, the horizon behind the most aggressive public "
                    "deadlines (Australia 2030, CNSA 2.0 network equipment 2030).")),
    "moderate": (2035, ("Around 2035: experts rate a CRQC 'quite possible (28-49%)' within ten years of 2025 "
                       "(GRI Quantum Threat Timeline Report 2025).")),
    "late": (2040, ("Around 2040: experts rate a CRQC 'likely (51-70%)' within fifteen years of 2025. Use only "
                   "if you accept the risk of the earlier scenarios.")),
}
APPETITES = ("low", "medium", "high")
#: Default threat scenario by risk appetite. A high appetite still plans against the moderate estimate:
#: tolerating risk is not a reason to assume the threat comes later than experts expect.
APPETITE_SCENARIO = {"low": "early", "medium": "moderate", "high": "moderate"}
SECTORS = ("financial", "government", "defense", "critical-infrastructure", "telecom", "health", "technology", "other")
CRITICAL_SECTORS = {"financial", "government", "defense", "critical-infrastructure", "telecom", "health"}
#: trust_anchors: signatures of PKI roots and code/firmware signing, when a regulator sets an earlier date for them.
MILESTONES = ("plan", "key_establishment", "data", "signatures", "trust_anchors", "complete")


@dataclass(frozen=True)
class Profile:
    key: str
    name: str
    authority: str
    status: str                       # how binding it is, in one line
    milestones: dict[str, str | None]  # milestone -> YYYY-MM-DD, None when the regulator has not set one
    sources: tuple[str, ...]
    notes: tuple[str, ...] = ()


REFERENCE = {"plan": None, "key_establishment": "2029-12-31", "data": "2030-12-31", "signatures": "2031-12-31",
             "complete": "2035-12-31"}

PROFILES: dict[str, Profile] = {p.key: p for p in (
    Profile("reference", "Reference timeline (no jurisdiction selected)", "PQC-Compass",
            "Not a legal requirement: built from NIST IR 8547 (quantum-vulnerable algorithms deprecated 2030, "
            "disallowed 2035). Select your jurisdiction or enter your regulator's dates.",
            REFERENCE, ("NIST IR 8547 (final): Transition to Post-Quantum Cryptography Standards",)),
    Profile("us-federal", "United States: federal civilian systems", "NIST / OMB",
            "Binding for US federal agencies; widely used as a reference by others.",
            {"plan": None, "key_establishment": "2029-12-31", "data": "2030-12-31", "signatures": "2031-12-31",
             "complete": "2035-12-31"},
            ("NIST IR 8547 (final)", "OMB M-23-02 and later PQC memoranda", "TLS 1.3 for agencies by 2 Jan 2030")),
    Profile("us-nss", "United States: National Security Systems (CNSA 2.0)", "NSA",
            "Binding for National Security Systems and their vendors.",
            {"plan": None, "key_establishment": "2030-12-31", "data": "2030-12-31", "signatures": "2030-12-31",
             "complete": "2033-12-31"},
            (("NSA CNSA 2.0: networking equipment and software/firmware signing exclusively CNSA 2.0 by 2030; "
             "web, cloud and operating systems by 2033; all NSS by 2035"),)),
    Profile("eu", "European Union", "EU Member States (NIS Cooperation Group)",
            "Coordinated roadmap for Member States, expected to flow into national rules and sector supervision.",
            {"plan": "2026-12-31", "key_establishment": "2030-12-31", "data": "2030-12-31", "signatures": "2035-12-31",
             "trust_anchors": "2030-12-31", "complete": "2035-12-31"},
            (("A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography (23 June 2025): "
             "start and national roadmaps by end 2026, high-risk use cases by end 2030, as many systems as feasible "
             "by 2035"),),
            ("High-risk signature uses (PKI roots, firmware signing) fall under the 2030 milestone too.",)),
    Profile("uk", "United Kingdom", "NCSC",
            "Guidance for large organisations and critical national infrastructure; not law.",
            {"plan": "2028-12-31", "key_establishment": "2031-12-31", "data": "2035-12-31", "signatures": "2035-12-31",
             "complete": "2035-12-31"},
            (("NCSC, Timelines for migration to post-quantum cryptography: by 2028 discovery and plan, by 2031 "
             "highest-priority migrations, by 2035 complete migration of all systems"),)),
    Profile("canada", "Canada: federal systems", "Canadian Centre for Cyber Security",
            "Binding for Government of Canada systems; a reference for others.",
            {"plan": "2026-04-30", "key_establishment": "2031-12-31", "data": "2035-12-31", "signatures": "2035-12-31",
             "complete": "2035-12-31"},
            (("Roadmap for the migration to PQC for the Government of Canada: initial plans April 2026, "
             "high-priority systems by end 2031, remaining systems by end 2035"),)),
    Profile("australia", "Australia", "ASD / ACSC (ISM)",
            "ISM recommendation for government and a reference for regulated industry.",
            {"plan": "2026-12-31", "key_establishment": "2030-12-31", "data": "2030-12-31", "signatures": "2030-12-31",
             "complete": "2030-12-31"},
            (("ASD, Planning for post-quantum cryptography: refined plan by end 2026, transition started by end 2028, "
             "traditional asymmetric cryptography no longer used by end 2030"),)),
    Profile("uae", "United Arab Emirates", "UAE Cybersecurity Council",
            "National Encryption Policy (November 2025): government entities need approved PQC transition plans. "
            "No completion dates published: the dates shown are the reference timeline.",
            {"plan": None, **{k: v for k, v in REFERENCE.items() if k != "plan"}},
            ("UAE National Encryption Policy and executive regulation, approved November 2025",),
            (("Confirm dates with the UAE Cybersecurity Council and your sector regulator (for banks, the Central Bank "
             "of the UAE) and enter them under organization.deadlines."),
             "The policy also asks for an automated cryptographic inventory and crypto-agility by design.")),
)}


@dataclass
class Regulation:
    profile: Profile
    sector: str | None
    risk_appetite: str
    crqc_scenario: str               # early | moderate | late | custom
    crqc_year: int
    milestones: dict[str, dt.date | None]
    overridden: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def key_establishment(self) -> dt.date:
        return self.milestones["key_establishment"] or dt.date(2029, 12, 31)

    @property
    def signatures(self) -> dt.date:
        return self.milestones["signatures"] or dt.date(2031, 12, 31)

    @property
    def trust_anchors(self) -> dt.date:
        """Signature deadline for PKI and code/firmware signing; the general signature date unless set earlier."""
        return self.milestones.get("trust_anchors") or self.signatures

    @property
    def complete(self) -> dt.date:
        return self.milestones["complete"] or dt.date(2035, 12, 31)

    def to_dict(self) -> dict:
        return {"jurisdiction": self.profile.key, "profile": self.profile.name, "authority": self.profile.authority,
                "status": self.profile.status, "sector": self.sector, "risk_appetite": self.risk_appetite,
                "crqc_scenario": self.crqc_scenario, "crqc_year": self.crqc_year,
                "crqc_rationale": CRQC_SCENARIOS[self.crqc_scenario][1] if self.crqc_scenario in CRQC_SCENARIOS
                else "Set explicitly in the inventory or on the command line.",
                "milestones": {k: v.isoformat() if v else None for k, v in self.milestones.items()},
                "overridden": self.overridden, "sources": list(self.profile.sources), "notes": self.notes}


def _earlier(d: dt.date, years: int, floor: dt.date) -> dt.date:
    try:
        moved = d.replace(year=d.year - years)
    except ValueError:  # 29 Feb
        moved = d.replace(year=d.year - years, day=28)
    return max(moved, floor)


def resolve(jurisdiction: str | None = None, sector: str | None = None, risk_appetite: str | None = None,
            crqc_scenario: str | None = None, crqc_year: int | None = None, deadlines: dict | None = None,
            today: dt.date | None = None) -> Regulation:
    """Combine a profile, sector, risk appetite, threat scenario and explicit overrides."""
    profile = PROFILES[jurisdiction or "reference"]
    appetite = risk_appetite or "medium"
    if crqc_year is not None:
        scenario, year = (crqc_scenario if crqc_scenario in CRQC_SCENARIOS and CRQC_SCENARIOS[crqc_scenario][0] == crqc_year
                          else "custom"), int(crqc_year)
    else:
        scenario = crqc_scenario or APPETITE_SCENARIO[appetite]
        year = CRQC_SCENARIOS[scenario][0]
    today = today or dt.date.today()
    milestones: dict[str, dt.date | None] = {k: dt.date.fromisoformat(v) if v else None
                                              for k, v in profile.milestones.items()}
    notes = list(profile.notes)
    if appetite == "low":
        milestones = {k: _earlier(v, 1, today) if v else None for k, v in milestones.items()}
        notes.append("Low risk appetite: internal targets are set one year ahead of the regulatory dates.")
    overridden = []
    for k, v in (deadlines or {}).items():
        milestones[k] = v
        overridden.append(k)
    if overridden:
        notes.append("Dates entered by the organisation: " + ", ".join(overridden) + ".")
    if sector in CRITICAL_SECTORS:
        notes.append(f"Sector '{sector}' is usually treated as critical or high-risk: expect your sector regulator to "
                     "ask for the earlier milestones; check its own PQC guidance.")
    if scenario == "late":
        notes.append("Planning against a CRQC around 2040 accepts the risk that experts already rate as 'quite possible' "
                     "within ten years.")
    return Regulation(profile, sector, appetite, scenario, year, milestones, overridden, notes)
