"""Governance documents built from an assessment: vendor PQC questionnaire and crypto policy.

* **Vendor questionnaire** (Markdown and a fillable Excel form, one sheet per vendor): the questions behind
  the vendor fields PQC-Compass rates (roadmap, delivery date, evidence, crypto module validation,
  configurable algorithms, CBOM, support dates). Known answers are prefilled; each answer names the
  inventory field it goes into, so the reply can be copied back into ``vendors:``.
* **Crypto policy**: a starting policy that writes down what the assessment already applies: approved and
  disallowed algorithms (NIST IR 8547, FIPS 203/204/205, SP 800-208), the deadlines of the selected
  regulatory profile, crypto-agility and third-party requirements, testing before switching and the
  exception process. Review it with your legal, risk and architecture owners before adopting it.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from ..core.classifier import QuantumStatus
from ..core.risk_engine import Assessment
from ..core.testplan import TITLES
from ..core.vendors import CONTRACT_CLAUSES, VendorRisk

#: (question, inventory field it fills, answer type). Answer type: ynu = yes / no / unknown, date, text.
QUESTIONS = (
    ("Do you have a published post-quantum cryptography (PQC) roadmap for the product(s) we use?", "pqc_roadmap", "ynu"),
    ("When is PQC (hybrid ML-KEM key establishment, ML-DSA or SLH-DSA/LMS signatures) generally available? (YYYY-MM)",
     "pqc_available", "date"),
    ("Which algorithms and parameter sets (e.g. X25519MLKEM768, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA, LMS/XMSS)?",
     "notes", "text"),
    ("Which product version / firmware contains it? Link to the release notes.", "verified (evidence)", "text"),
    (("Which crypto module (library, HSM, firmware) implements it, and what is its validation status "
     "(FIPS 140-3 / CMVP certificate number covering ML-KEM / ML-DSA)?"), "verified (evidence)", "text"),
    ("Can algorithms and parameters be changed by configuration, without a new product version?", "agility_commitment", "ynu"),
    ("Will you commit in the contract to the clauses listed below?", "agility_commitment", "ynu"),
    ("Do you deliver a CycloneDX CBOM with each release?", "notes", "ynu"),
    ("Is hybrid mode supported, and can classical-only algorithms be disabled once all peers support PQC?", "notes", "text"),
    ("What performance and size impact did you measure (handshake time, certificate / packet size, throughput)?",
     "notes", "text"),
    ("Until when is the version we run supported? (YYYY-MM-DD)", "support_until", "date"),
    ("Who is our contact for cryptography and PQC questions?", "contact", "text"),
)


def _known(v, field: str):
    if v is None or not v.assessed:
        return ""
    val = {"pqc_roadmap": v.pqc_roadmap, "pqc_available": v.pqc_available, "agility_commitment": v.agility_commitment,
           "support_until": v.support_until, "contact": v.contact}.get(field)
    if field == "pqc_roadmap" and v.pqc_roadmap == "unknown":
        return ""
    return val.isoformat() if isinstance(val, dt.date) else (val or "")


def vendor_questionnaire_markdown(assessment: Assessment, vendors: list[VendorRisk]) -> str:
    org = assessment.inventory.organization
    lines = [f"# Vendor PQC questionnaire: {org}", "",
             ("Send one section to each vendor. Answers go back into the inventory under `vendors:` (field in brackets); "
             "mark `verified: yes` only after checking the evidence (release notes, your own test, the module's "
             "validation certificate). The same questions are in `vendor_questionnaire.xlsx`, one sheet per vendor."), "",
             "Contract clauses we ask for:", ""]
    lines += [f"{i}. {c}" for i, c in enumerate(CONTRACT_CLAUSES, 1)]
    for vr in vendors:
        v = assessment.inventory.vendor(vr.name)
        lines += ["", f"## {vr.name}", "",
                  (f"Systems: {', '.join(vr.systems) or '-'} · our deadline: {vr.needed_by or 'none (nothing open)'} · "
                  f"current rating: {vr.rating}"), "",
                  "| # | Question | Field | Known answer |", "|---|---|---|---|"]
        lines += [f"| {i} | {q} | `{f}` | {_known(v, f) or ' '} |" for i, (q, f, _) in enumerate(QUESTIONS, 1)]
    return "\n".join(lines) + "\n"


def write_vendor_questionnaire_xlsx(assessment: Assessment, vendors: list[VendorRisk], path: str | Path) -> Path:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = Workbook()
    wb.remove(wb.active)
    head = PatternFill("solid", fgColor="1F6F5C")
    sheets_data = [(vr.name, vr, assessment.inventory.vendor(vr.name)) for vr in vendors] or [("Vendor", None, None)]
    used: set[str] = set()
    for name, vr, v in sheets_data:
        title = "".join(ch for ch in name if ch not in "[]:*?/\\")[:28] or "Vendor"
        while title in used:
            title = title[:26] + str(len(used))
        used.add(title)
        ws = wb.create_sheet(title)
        ws["A1"] = f"PQC questionnaire for {name}"
        ws["A1"].font = Font(bold=True, size=14, color="1F6F5C")
        ws["A2"] = (f"From {assessment.inventory.organization}. Systems: {', '.join(vr.systems) if vr else '-'}. "
                    f"Our deadline: {(vr.needed_by if vr else None) or 'to be agreed'}. Please answer in column C.")
        for j, h in enumerate(("#", "Question", "Answer", "Inventory field"), 1):
            c = ws.cell(row=4, column=j, value=h)
            c.font, c.fill = Font(bold=True, color="FFFFFF"), head
        dv = DataValidation(type="list", formula1='"yes,no,unknown"', allow_blank=True)
        ws.add_data_validation(dv)
        for i, (q, f, kind) in enumerate(QUESTIONS, 1):
            r = 4 + i
            ws.cell(row=r, column=1, value=i)
            ws.cell(row=r, column=2, value=q).alignment = Alignment(wrap_text=True, vertical="top")
            ans = ws.cell(row=r, column=3, value=_known(v, f) or None)
            ans.alignment = Alignment(wrap_text=True, vertical="top")
            if kind == "ynu":
                dv.add(ans)
            ws.cell(row=r, column=4, value=f)
        r = 6 + len(QUESTIONS)
        ws.cell(row=r, column=2, value="Contract clauses referred to in question 7:").font = Font(bold=True)
        for k, clause in enumerate(CONTRACT_CLAUSES, 1):
            ws.cell(row=r + k, column=2, value=f"{k}. {clause}").alignment = Alignment(wrap_text=True)
        for col, w in zip("ABCD", (4, 70, 45, 22)):
            ws.column_dimensions[col].width = w
    path = Path(path)
    wb.save(path)
    return path


APPROVED = (
    ("Key establishment", ("ML-KEM-768 or ML-KEM-1024 (FIPS 203); during the transition hybrid X25519MLKEM768 "
                          "(TLS 1.3) or IKEv2 with an ML-KEM additional key exchange (RFC 9370).")),
    ("Digital signatures", ("ML-DSA-65 or ML-DSA-87 (FIPS 204); SLH-DSA (FIPS 205) where long-term assurance matters; "
                           "LMS / XMSS (SP 800-208) for firmware and code signing with state management in an HSM.")),
    ("Symmetric encryption", ("AES-256 (GCM, XTS for storage); AES-128 only for data that need not stay secret for "
                             "10+ years; ChaCha20-Poly1305.")),
    ("Hashing and MACs", "SHA-384, SHA-512, SHA3; SHA-256 where a standard requires it; HMAC with these hashes."),
    ("Protocols", ("TLS 1.3 (TLS 1.2 only with ECDHE suites until the deadline), IKEv2, SSH-2 with "
                  "mlkem768x25519-sha256 or sntrup761x25519-sha512, EAP-TLS 1.3.")),
)


def crypto_policy_markdown(assessment: Assessment) -> str:
    inv, reg = assessment.inventory, assessment.regulation
    today = inv.assessment_date.isoformat()
    m = reg.milestones if reg else {}

    def d(key: str, fallback: str) -> str:
        v = m.get(key)
        return v.isoformat() if v else fallback

    in_use: dict[str, set[str]] = {s.value: set() for s in QuantumStatus}
    for r in assessment.risks:
        for c in r.asset.components:
            in_use[c.status.value].add(c.name)
    found = lambda s: ", ".join(sorted(in_use[s])) or "none found"
    clauses = "\n".join(f"   - {c}" for c in CONTRACT_CLAUSES)
    approved = "\n".join(f"| {k} | {v} |" for k, v in APPROVED)
    tests = ", ".join(TITLES.values())
    return f"""# Cryptography and post-quantum transition policy: {inv.organization}

Draft generated by PQC-Compass on {today} from the current assessment. It writes down the rules the assessment
already applies. Review it with the owners of risk, legal, architecture and procurement before adopting it, and
replace every date your regulator sets differently.

## 1. Purpose and scope

This policy sets which cryptography may be used, how quantum-vulnerable cryptography is retired, and how the
organisation keeps the ability to change algorithms quickly (crypto-agility). It covers every system, application,
device, cloud service and third-party product that encrypts, signs or authenticates data for
{inv.organization}, including keys and certificates in HSMs, backups and partner integrations.

## 2. Roles

- **Policy owner** (CISO or delegate): approves this policy, exceptions and the migration roadmap.
- **Cryptography / PKI lead**: keeps the approved-algorithm list and the cryptographic inventory (CBOM) current.
- **System owners**: record each system's cryptography, run the pre-switch tests and migrate by the deadlines.
- **Procurement / vendor management**: puts the third-party requirements (section 6) into contracts.
- **Risk management**: tracks exceptions and reports progress (readiness, risk removed, crypto-agility level).

## 3. Approved algorithms

| Use | Approved |
|---|---|
{approved}

Hybrid modes (classical + post-quantum) are approved during the transition and are the preferred first step.

## 4. Deprecated and disallowed algorithms

- **Disallowed now** (classically broken): MD5, SHA-1 for signatures, DES/3DES, RC4, RSA below 2048 bits, TLS 1.0/1.1,
  SSL, and the failed PQC candidates SIKE/SIDH and Rainbow. In use here: {found("broken")}.
- **Quantum-vulnerable, to be retired** (RSA, ECDH/ECDHE, ECDSA, EdDSA, DH, DSA): NIST IR 8547 deprecates them after
  2030 and disallows them after 2035. New systems must not depend on them alone. In use here: {found("vulnerable")}.
- **Not yet classified** (must be identified within 90 days): {found("unknown")}.

## 5. Transition deadlines

Regulatory profile: **{reg.profile.name if reg else "reference"}** ({reg.profile.status if reg else ""})

| Milestone | Deadline |
|---|---|
| Key establishment (stops harvest-now-decrypt-later) | {d("key_establishment", "2029-12-31")} |
| Data protection and crypto-agility | {d("data", "2030-12-31")} |
| Signatures and PKI | {d("signatures", "2031-12-31")} |
| PKI roots and code / firmware signing | {d("trust_anchors", d("signatures", "2031-12-31"))} |
| Migration complete | {d("complete", "2035-12-31")} |

Systems whose data must stay confidential longer than the time left before a cryptographically relevant quantum
computer (planning assumption: {reg.crqc_year if reg else 2035}, Mosca's inequality) migrate key establishment first.

## 6. Crypto-agility and third-party requirements

1. Algorithms, parameters and key sizes are set by configuration, not hard-coded; new systems must show this before
   go-live.
2. Protocols must negotiate algorithms (TLS 1.3, IKEv2, SSH-2, EAP-TLS 1.3) so new ones can be added without redesign.
3. Every system is in the cryptographic inventory with an owner; the inventory is re-assessed at least every six
   months and after any cryptographic advisory.
4. Products and services that carry cryptography for us must, by contract:
{clauses}
5. A vendor's PQC claim counts only after it is verified: release notes naming the algorithms, our own test, and
   the crypto module's validation (e.g. FIPS 140-3 / CMVP).

## 7. Testing before switching

No production change of algorithm without the pre-switch tests in `test_plan.md`: {tests}. Results are recorded
per system; failed tests block the switch until fixed and retested.

## 8. Key management

Keys are generated and stored in validated modules (HSMs for CA, code-signing and other high-value keys), rotated on
a defined schedule and destroyed when retired. Long-lived data is encrypted with AES-256 under quantum-safe key
wrapping. Stateful hash-based signature keys (LMS/XMSS) are managed so a state is never reused.

## 9. Exceptions

A system that cannot meet this policy needs a recorded exception with: owner, reason, compensating controls (for
example isolation or a PQC-capable gateway), the replacement plan, and a review date no more than 12 months away.
Exceptions never extend past the regulatory deadline without the policy owner's written approval.

## 10. Review

This policy is reviewed at least once a year and whenever NIST, the regulator or the threat estimate changes.

References: NIST IR 8547; FIPS 203, 204, 205; NIST SP 800-208, SP 800-131A, SP 800-52 Rev.2; NIST SP 800-30 Rev.1;
FIPS 199; and the sources of the selected regulatory profile.
"""
