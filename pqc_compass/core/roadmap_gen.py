"""Phased migration roadmap generator.

Target dates come from the regulatory profile (core/regulatory.py): the jurisdiction's
milestones, moved earlier for a low risk appetite, or the organisation's own dates.

Phases follow the order recommended by NIST IR 8547 and OMB M-26-15:
discover and govern first, fix what is broken today, then protect key
establishment (harvest-now-decrypt-later), then data at rest, and finally
signatures / PKI. Inside each phase, work items are ordered by asset risk score.

Every phase reports a measurable *progress %* computed from the inventory,
so re-running the assessment after changes shows real movement.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass, field

from .classifier import Classification, QuantumStatus, Role
from .regulatory import Regulation, resolve
from .risk_engine import MEDIUM_SCORE, Assessment, AssetRisk


@dataclass
class WorkItem:
    asset_id: str
    asset_name: str
    asset_type: str
    owner: str | None
    score: float
    priority: str
    role: str
    current: str
    status: str
    action: str


@dataclass
class Phase:
    number: int
    key: str
    title: str
    goal: str
    target: str
    requirements: list[str]
    exit_criteria: str
    progress_pct: float
    in_scope: int
    ready: int
    items: list[WorkItem] = field(default_factory=list)

    def to_dict(self) -> dict:
        d = self.__dict__.copy()
        d["items"] = [i.__dict__ for i in self.items]
        return d


@dataclass
class _PhaseSpec:
    key: str
    title: str
    goal: str
    target: Callable[[dt.date, Regulation], str]
    requirements: list[str]
    exit_criteria: str
    scope: Callable[[Classification], bool]          # which components this phase measures
    done: Callable[[Classification], bool]           # when a component counts as done for this phase
    takes: Callable[[Classification, AssetRisk], bool]  # which open findings become work items here


def _months(d: dt.date, months: int) -> str:
    y, m = divmod(d.month - 1 + months, 12)
    return dt.date(d.year + y, m + 1, min(d.day, 28)).isoformat()


def _is_kex(c: Classification) -> bool:
    return c.role in (Role.KEY_EXCHANGE, Role.PROTOCOL)


PHASES: list[_PhaseSpec] = [
    _PhaseSpec(
        "foundation", "Foundation: inventory, ownership and governance",
        "Know every place cryptography is used, who owns it, and resolve anything the rules could not classify.",
        lambda d, reg: _months(d, 3),
        [
            "Name an executive sponsor and a PQC migration lead (OMB M-26-15 asks for governance beyond the CIO/CISO).",
            "Assign an owner to every asset in the inventory.",
            "Review every UNKNOWN item and correct the inventory or add a classifier rule.",
            "Publish a crypto policy: approved algorithms (FIPS 203/204/205, AES-256, SHA-2/3) and banned ones.",
            "Ask vendors for PQC roadmaps and CBOMs; use the CISA PQC product-categories list in procurement.",
            "Schedule re-assessment (e.g. quarterly) and keep the CycloneDX CBOM under version control.",
        ],
        "Every asset has an owner and no component is UNKNOWN.",
        scope=lambda c: True,
        done=lambda c: c.status != QuantumStatus.UNKNOWN,
        takes=lambda c, r: c.status == QuantumStatus.UNKNOWN,
    ),
    _PhaseSpec(
        "quick-wins", "Quick wins: remove crypto that is broken today",
        "Eliminate classically broken algorithms and protocols (TLS 1.0/1.1, SHA-1, 3DES, RC4, RSA-1024, ...).",
        lambda d, reg: _months(d, 6),
        [
            "Disable SSL/TLS < 1.2 and IKEv1 on every endpoint.",
            "Replace SHA-1/MD5 signatures and hashes with SHA-256 or stronger.",
            "Replace 3DES/RC4/DES/ECB with AES-256-GCM or ChaCha20-Poly1305.",
            "Re-issue any RSA key below 2048 bits.",
            ("Web PKI hardening on public HTTPS sites: HSTS (max-age >= 1 year, includeSubDomains), CAA records naming "
             "only your CAs, certificates logged to Certificate Transparency with CT monitoring. Remove HPKP (obsolete)."),
            "Stop protocol downgrade: disable TLS 1.0/1.1 and honour TLS_FALLBACK_SCSV until they are gone.",
        ],
        "No component is classified BROKEN.",
        scope=lambda c: True,
        done=lambda c: c.status != QuantumStatus.BROKEN,
        takes=lambda c, r: c.status == QuantumStatus.BROKEN,
    ),
    _PhaseSpec(
        "key-establishment", "Key establishment: stop harvest-now-decrypt-later",
        "Move every key exchange to hybrid or pure ML-KEM, starting with internet-facing systems that carry long-lived data.",
        lambda d, reg: reg.key_establishment.isoformat(),
        [
            "Upgrade endpoints to TLS 1.3 (US federal agencies: required by 2 Jan 2030).",
            "Enable and prefer the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, modern browsers, major CDNs).",
            "VPN: IKEv2 with an additional ML-KEM key exchange (RFC 9370) or a PQC-capable vendor release.",
            "SSH: enable mlkem768x25519-sha256 (OpenSSH 9.9+).",
            "Test middleboxes and load balancers for the larger ClientHello before rollout.",
            ("Client compatibility first: log negotiated protocol/group, list legacy clients that cannot do TLS 1.3 + ML-KEM, "
            "then roll out in stages: observe -> visibility -> hybrid (PQC first, classical fallback) -> enforce "
            "(see remediation.md)."),
            ("Security visibility review: record TLS inspection per system (none / inline / passive). Inline inspection "
             "(NGFW, proxies, WAF) must negotiate ML-KEM on both sides or it strips PQC; feed IDS/NDR from its decrypt "
             "mirror port. Passive decryption with server keys already fails under forward secrecy and will not work "
             "with PQC. Where nothing is inspected, the firewall's IPS/AV features miss that traffic: inspect where "
             "policy allows, or log at TLS termination points and endpoints."),
            ("After hybrid is stable, remove classical fallback groups where clients allow: once a quantum computer can "
             "forge RSA/ECDSA certificate signatures, an accepted classical group enables an active downgrade."),
        ],
        "Every key-exchange / protocol component is hybrid or quantum-resistant.",
        scope=_is_kex,
        done=lambda c: c.status.is_ready,
        takes=lambda c, r: _is_kex(c) and c.status == QuantumStatus.VULNERABLE,
    ),
    _PhaseSpec(
        "data-and-agility", "Data at rest, applications and crypto-agility",
        "Make stored data and application crypto quantum-resistant and easy to change.",
        lambda d, reg: (reg.milestones.get("data") or reg.complete).isoformat(),
        [
            "Use AES-256 for data that must stay confidential for 10+ years.",
            "Wrap data-encryption keys with ML-KEM or keep them in a PQC-capable KMS/HSM.",
            "Refactor hard-coded crypto behind a configurable library or provider (crypto-agility).",
            "Add CBOM generation to the build pipeline so new code cannot add vulnerable crypto unnoticed.",
        ],
        "All cipher/hash components are quantum-resistant and no high-risk asset has hard-coded crypto.",
        scope=lambda c: c.role in (Role.CIPHER, Role.HASH, Role.MAC),
        done=lambda c: c.status.is_ready,
        takes=lambda c, r: c.role in (Role.CIPHER, Role.HASH, Role.MAC) and c.status == QuantumStatus.VULNERABLE,
    ),
    _PhaseSpec(
        "signatures-pki", "Signatures and PKI",
        "Migrate certificates, CAs and code/firmware signing to post-quantum signatures.",
        lambda d, reg: reg.signatures.isoformat(),
        [
            "Stand up a test PKI issuing ML-DSA (FIPS 204) certificates; check client support.",
            "Use LMS/XMSS (SP 800-208) or SLH-DSA (FIPS 205) for firmware and code signing roots.",
            "Shorten certificate lifetimes and automate renewal (ACME) so the switch is a config change.",
            ("Plan root/intermediate CA rollover before the completion milestone of your regulatory profile "
            "(NIST IR 8547: RSA/ECC disallowed after 2035)."),
        ],
        "Every signature component is quantum-resistant.",
        scope=lambda c: c.role == Role.SIGNATURE,
        done=lambda c: c.status.is_ready,
        takes=lambda c, r: c.role == Role.SIGNATURE and c.status == QuantumStatus.VULNERABLE,
    ),
]


# TLS / web-PKI / inspection findings that become work items, and in which phase.
_ISSUE_PHASE = {
    "weak-suite": "quick-wins", "version-downgrade": "quick-wins", "no-hsts": "quick-wins", "hsts-weak": "quick-wins",
    "no-caa": "quick-wins", "no-ct": "quick-wins", "hpkp-obsolete": "quick-wins",
    "inspection-strips-pqc": "key-establishment", "inspection-pqc-unknown": "key-establishment",
    "passive-decryption": "key-establishment", "classical-fallback": "key-establishment",
}


def build_roadmap(assessment: Assessment) -> list[Phase]:
    date = assessment.inventory.assessment_date
    reg = assessment.regulation or resolve(today=date)
    phases: list[Phase] = []
    for n, spec in enumerate(PHASES):
        scope = [c for r in assessment.risks for c in r.asset.components if spec.scope(c)]
        ready = sum(spec.done(c) for c in scope)
        items: list[WorkItem] = []
        for r in assessment.risks:  # already sorted by score
            a = r.asset
            for c in a.components:
                if spec.takes(c, r):
                    items.append(WorkItem(a.id, a.name, a.type, a.owner, r.score, r.priority,
                                          c.role.value, c.name, c.status.value, c.recommendation))
            for issue in a.tls_issues:
                phase = _ISSUE_PHASE.get(issue.code)
                if issue.code == "weak-suite" and issue.severity != "medium":
                    phase = None  # high-severity suites are already work items through their components
                if phase == spec.key:
                    items.append(WorkItem(a.id, a.name, a.type, a.owner, r.score, r.priority,
                                          "tls-inspection" if "inspection" in issue.code or "decrypt" in issue.code
                                          else "tls-config", issue.detail, issue.severity, issue.fix))
            if spec.key == "data-and-agility" and a.crypto_agility in ("hardcoded", "low") and r.score >= MEDIUM_SCORE:
                items.append(WorkItem(a.id, a.name, a.type, a.owner, r.score, r.priority, "agility",
                                      f"crypto_agility={a.crypto_agility}", "agility",
                                      "Refactor so algorithms are configurable (or plan replacement with the vendor)."))
        if spec.key == "key-establishment":
            for it in items:
                it.action += " Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md."
        phases.append(Phase(
            number=n, key=spec.key, title=spec.title, goal=spec.goal, target=spec.target(date, reg),
            requirements=spec.requirements, exit_criteria=spec.exit_criteria,
            progress_pct=round(100 * ready / len(scope), 1) if scope else 100.0,
            in_scope=len(scope), ready=ready, items=items,
        ))
    phases.insert(2, _interim_phase(assessment, date))
    for n, p in enumerate(phases):
        p.number = n
    return phases


def _interim_phase(assessment: Assessment, date: dt.date) -> Phase:
    """Asset-level phase: protect at-risk systems that cannot be migrated soon.

    Progress = share of those systems whose inventory entry lists the compensating controls applied.
    """
    needing = [r for r in assessment.risks if r.needs_interim]
    applied = [r for r in needing if r.interim_applied]
    items = [
        WorkItem(r.asset.id, r.asset.name, r.asset.type, r.asset.owner, r.score, r.priority, "interim",
                 f"crypto_agility={r.asset.crypto_agility}" + (", HNDL at risk" if r.mosca_at_risk else ""), "interim",
                 "<br>".join(f"• {c}" for c in r.interim_controls))
        for r in needing if not r.interim_applied
    ]
    return Phase(
        number=2, key="interim-protection", title="Interim protection until migration",
        goal="Reduce exposure now for high-risk systems that are hard to migrate (code changes, vendor release or new "
             "hardware) or already at harvest-now-decrypt-later risk: isolate them, tunnel their traffic, and track a dated exception.",
        target=_months(date, 6),
        requirements=[
            "Segment and allow-list every system in this phase; remove direct internet/partner exposure where possible.",
            "Route traffic over untrusted networks through PQC-capable gateways or tunnels (TLS 1.3 hybrid / IKEv2 + ML-KEM).",
            "Ask each vendor for a dated PQC release; if none, budget hardware/software replacement.",
            ("Record a risk exception (owner, review date, replacement plan) and list the applied controls in the "
            "inventory under compensating_controls so progress is measured."),
        ],
        exit_criteria="Every system that needs interim protection lists its applied compensating_controls in the inventory.",
        progress_pct=round(100 * len(applied) / len(needing), 1) if needing else 100.0,
        in_scope=len(needing), ready=len(applied), items=items,
    )
