"""PQC test plan: what to prove on each system before (and after) switching to post-quantum crypto.

Switching algorithms is a change like any other, with new failure modes: bigger keys and certificates
(ML-KEM, ML-DSA), clients or middleboxes that do not understand the new groups, crypto modules that are
not validated for the new algorithms. Each system with asymmetric crypto (key exchange, signatures,
protocols) gets the tests below; the organisation records the results in the inventory
(``pqc_tests: {interop: passed, ...}``) or on the Excel Systems sheet, and a system is *ready to switch*
when every applicable test has passed (or is marked n/a with a reason in the notes).

The Excel ``Test plan`` sheet applies the same rules; ``tests/test_workbook.py`` checks they agree.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .classifier import Role
from .inventory import PQC_TESTS
from .risk_engine import ASYMMETRIC_ROLES, Assessment, AssetRisk

TITLES = {
    "interop": "Interoperability",
    "performance": "Performance and size",
    "rollback": "Rollback",
    "module": "Crypto module validation",
    "negotiation": "Negotiated algorithm verified",
    "signatures": "Signature chain and verifiers",
}

#: What each test proves, generic part. System-specific steps are added by _how().
PURPOSE = {
    "interop": "Every client, peer and middlebox (load balancer, firewall, TLS inspection, monitoring) still connects "
               "with the hybrid/PQC setting enabled, and legacy clients fall back as intended.",
    "performance": "Handshake latency, CPU, memory and message size stay within limits: ML-KEM keys and ML-DSA "
                   "signatures are much larger (fragmentation, MTU, certificate size limits, HSM throughput).",
    "rollback": "The previous configuration can be restored in minutes with a tested, documented procedure.",
    "module": "The crypto module (library, HSM, firmware) is the validated version and its validation covers "
              "ML-KEM / ML-DSA (e.g. FIPS 140-3 CMVP certificate), or the gap is recorded as an exception.",
    "negotiation": "Measured on the wire, not taken from the configuration: the session actually uses the PQC or "
                   "hybrid group (e.g. X25519MLKEM768) and no weaker fallback is offered to clients that support it.",
    "signatures": "Every verifier (browsers, clients, devices, boot loaders, partners) accepts the new signatures and "
                  "certificate chain, including revocation and timestamping.",
}


@dataclass
class TestItem:
    __test__ = False      # not a pytest class
    key: str
    title: str
    status: str            # not-started | passed | failed | n/a
    purpose: str
    how: str


@dataclass
class SystemTestPlan:
    asset_id: str
    name: str
    owner: str | None
    in_scope: bool
    tests: list[TestItem] = field(default_factory=list)

    @property
    def passed(self) -> int:
        return sum(t.status in ("passed", "n/a") for t in self.tests)

    @property
    def failed(self) -> int:
        return sum(t.status == "failed" for t in self.tests)

    @property
    def ready_to_switch(self) -> bool:
        return self.in_scope and self.passed == len(self.tests)

    @property
    def next_test(self) -> str:
        if not self.in_scope:
            return "Not needed: no asymmetric crypto"
        t = next((t for t in self.tests if t.status not in ("passed", "n/a")), None)
        if t is None:
            return "Ready to switch"
        return t.title + (" (failed: fix and retest)" if t.status == "failed" else "")

    def to_dict(self) -> dict:
        return {"asset_id": self.asset_id, "name": self.name, "owner": self.owner, "in_scope": self.in_scope,
                "ready_to_switch": self.ready_to_switch, "passed": self.passed, "applicable": len(self.tests),
                "failed": self.failed, "next_test": self.next_test,
                "tests": [t.__dict__ for t in self.tests]}


def applicable(r: AssetRisk) -> list[str]:
    """Tests that apply to this system (same rules as the Excel Test plan sheet)."""
    roles = {c.role for c in r.asset.components}
    if not roles & set(ASYMMETRIC_ROLES):
        return []
    out = ["interop", "performance", "rollback", "module"]
    if roles & {Role.PROTOCOL, Role.KEY_EXCHANGE}:
        out.append("negotiation")
    if Role.SIGNATURE in roles:
        out.append("signatures")
    return out


def _how(key: str, r: AssetRisk) -> str:
    a = r.asset
    t, p = a.type, a.platform or ""
    if key == "negotiation":
        if t in ("ssh",) or p == "openssh":
            return "`ssh -vv host` and check `kex: algorithm: mlkem768x25519-sha256` (or sntrup761x25519-sha512)."
        if t in ("vpn", "network_device") or p in ("strongswan", "appliance"):
            return "Check the IKE SA: proposal shows the ML-KEM additional key exchange (RFC 9370) or the PPK in use."
        if t == "macsec" or p == "macsec":
            return "Check the MKA session: CAK derived from a quantum-safe source (EAP-TLS 1.3 hybrid or a PPK)."
        return ("`openssl s_client -connect host:443 -groups X25519MLKEM768` (OpenSSL 3.5+) shows the negotiated group; "
                "re-run the PQC-Compass TLS scan (`scan-tls`) and keep its output as evidence.")
    if key == "signatures":
        if t == "code_signing":
            return "Sign a test build with the new key and verify it on every device model and boot loader still in use."
        if t in ("pki", "certificate"):
            return ("Issue ML-DSA (or composite) test certificates from a test CA; validate the chain, OCSP/CRL and "
                    "timestamping with each relying party.")
        return "Present an ML-DSA (or composite) certificate from a test CA to each client type and record which accept it."
    if key == "performance":
        extra = " Measure HSM signing/decapsulation rate." if t in ("pki", "code_signing") else ""
        return "Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation." + extra
    if key == "interop":
        return "Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring."
    if key == "rollback":
        return "Rehearse the rollback in staging and time it; record the steps in the change ticket."
    return ("Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not "
            "published (see vendor_questionnaire.md).")


def build_test_plan(assessment: Assessment) -> list[SystemTestPlan]:
    plans = []
    for r in assessment.risks:
        a = r.asset
        keys = applicable(r)
        tests = [TestItem(k, TITLES[k], a.pqc_tests.get(k, "not-started"), PURPOSE[k], _how(k, r)) for k in keys]
        plans.append(SystemTestPlan(a.id, a.name, a.owner, bool(keys), tests))
    return plans


def plan_markdown(plans: list[SystemTestPlan], organization: str) -> str:
    scope = [p for p in plans if p.in_scope]
    ready = sum(p.ready_to_switch for p in scope)
    lines = [f"# PQC test plan: {organization}", "",
             ("Prove each change before switching. Record results in the inventory (`pqc_tests`) or on the Excel Systems "
             "sheet; a system is ready to switch when every applicable test has passed (or is n/a with a reason)."), "",
             f"**{ready} of {len(scope)}** systems with asymmetric crypto are ready to switch.", "",
             "| System | Owner | Passed | Next test |", "|---|---|---|---|"]
    lines += [f"| {p.name} (`{p.asset_id}`) | {p.owner or '-'} | {p.passed}/{len(p.tests)} | {p.next_test} |" for p in scope]
    lines += ["", "## What each test proves", ""]
    lines += [f"- **{TITLES[k]}** (`{k}`): {PURPOSE[k]}" for k in PQC_TESTS]
    for p in scope:
        lines += ["", f"## {p.name} (`{p.asset_id}`)", "", "| Test | Status | How |", "|---|---|---|"]
        lines += [f"| {t.title} | {t.status} | {t.how} |" for t in p.tests]
    return "\n".join(lines) + "\n"
