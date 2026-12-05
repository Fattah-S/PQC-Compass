"""Live Excel assessment workbook: enter systems and their crypto, get results immediately.

No macros, no add-ins, no PQC-Compass install needed by the person who uses it. Every result
is an ordinary Excel formula, so it recalculates as soon as a row is added or changed:

* ``Systems`` / ``Crypto`` / ``Vendors`` / ``Settings``: input sheets with dropdowns;
* ``Algorithms``: the classification table, generated from the PQC-Compass rule engine
  (so the workbook and the Python engine agree), extendable by the user;
* ``Results``: risk score, priority, readiness, harvest-now-decrypt-later, next step,
  crypto-agility factors and score, break-simulation days, per system;
* ``Dashboard``: KPIs, maturity level, roadmap progress, charts.

The formulas mirror ``core/risk_engine.py``, ``core/agility.py``, ``core/roadmap_gen.py`` and
``core/breaksim.py``; ``tests/test_workbook.py`` recalculates the workbook with LibreOffice and
compares it with the engine on the example bank.
"""

from __future__ import annotations

import datetime as dt
from pathlib import Path

from ..core.classifier import Role, classify
from ..core.inventory import (
    AGILITY,
    ASSET_TYPES,
    CRITICALITY,
    EXPOSURES,
    HARDWARE_SUPPORT,
    IMPACT_LEVELS,
    PLATFORMS,
    PQC_TESTS,
    TEST_STATUSES,
    Inventory,
)
from ..core.regulatory import APPETITES, CRQC_SCENARIOS, PROFILES, SECTORS, resolve
from ..core.risk_engine import G5, I2
from ..core.testplan import TITLES as TEST_TITLES

SYS_ROWS = 200
CRYPTO_ROWS = 1500
VENDOR_ROWS = 50
FIRST = 5  # first data row on input / result sheets

ROLES = [r.value for r in Role]
CYCLES = ("First assessment", "Repeat, previous within about 6 months", "Repeat, previous older than 6 months")
YES_NO = ("yes", "no")
YES_NO_UNKNOWN = ("yes", "no", "unknown")
SESSION_TYPES = ("tls_endpoint", "vpn", "ssh", "email", "application", "iot", "other")
NEGOTIATING = ("TLS", "IKE", "SSH", "EAP-TLS", "MACsec")
KEM_FAMILIES = ("ML-KEM", "HQC", "Classic McEliece", "FrodoKEM")

BASE_ALGORITHMS: dict[str, list[str]] = {
    "protocol": ["SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "IKEv1", "IKEv2", "SSH-2", "EAP-TLS 1.2",
                 "EAP-TLS 1.3", "MACsec", "WireGuard"],
    "key_exchange": ["RSA-1024", "RSA-2048", "RSA-3072", "RSA-4096", "RSA-2048 key transport", "ECDHE-P256", "ECDHE-P384",
                     "ECDHE-P521", "X25519", "X448", "DH-1024", "DHE-2048", "DHE-3072", "ECDH static (no forward secrecy)",
                     "X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "ML-KEM-512", "ML-KEM-768",
                     "ML-KEM-1024", "mlkem768x25519-sha256", "sntrup761x25519-sha512", "HQC-128",
                     "Classic-McEliece-348864", "FrodoKEM-976", "X25519+PSK", "ECDH-P384+PPK", "SIKEp434"],
    "signature": ["RSA-1024", "RSA-2048", "RSA-3072", "RSA-4096", "SHA1withRSA", "SHA256withRSA", "ECDSA-P256",
                  "ECDSA-P384", "Ed25519", "Ed448", "DSA-2048", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87",
                  "SLH-DSA-SHA2-128s", "FN-DSA-512", "LMS", "XMSS", "Rainbow-I"],
    "cipher": ["AES-128-GCM", "AES-256-GCM", "AES-128-CBC", "AES-256-CBC", "AES-256-XTS", "ChaCha20-Poly1305", "3DES",
               "DES", "RC4", "AES-128-ECB", "GCM-AES-256", "GCM-AES-XPN-256", "Camellia-256"],
    "hash": ["MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-512"],
    "mac": ["HMAC-SHA1", "HMAC-SHA256", "HMAC-SHA384", "Poly1305", "CMAC-AES", "KMAC256"],
}

COLORS = {"critical": "F4C7C3", "high": "FBD9B5", "medium": "FFF2B3", "low": "D5ECD9", "none": "E8EAE9",
          "broken": "F4C7C3", "vulnerable": "FBD9B5", "unknown": "E8EAE9", "hybrid": "CDEBE7", "resistant": "D5ECD9"}
ACCENT = "1F5F8B"


def _rng(sheet: str, col: str, rows: int) -> str:
    ref = f"'{sheet}'" if " " in sheet else sheet
    return f"{ref}!${col}${FIRST}:${col}${FIRST + rows - 1}"


def _algorithm_rows(inventory: Inventory | None) -> list[tuple]:
    """(key, role, name, status, family, recommendation, no_pfs, negotiates) from the rule engine."""
    seen: dict[str, tuple] = {}

    def add(role: str, raw: str) -> None:
        c = classify(raw, role)
        for name in dict.fromkeys([c.name, raw.strip()]):
            key = f"{role}|{name}"
            if key in seen:
                continue
            no_pfs = role == "key_exchange" and (c.family == "RSA" or "static" in c.name.lower())
            negotiates = role == "protocol" and c.family in NEGOTIATING and c.status.is_ready
            seen[key] = (key, role, name, c.status.value, c.family, c.recommendation, int(no_pfs), int(negotiates))

    for role, names in BASE_ALGORITHMS.items():
        for n in names:
            add(role, n)
    if inventory:
        for a in inventory.assets:
            for c in a.components:
                add(c.role.value, c.name)
    return sorted(seen.values(), key=lambda r: (ROLES.index(r[1]), r[2].lower()))


def _sector(raw: str | None) -> str | None:
    from ..core.risk_engine import _sector as engine_sector

    return engine_sector(raw)


def cycle_for(previous_dates: list[dt.date], today: dt.date) -> str:
    """Assessment-cycle label from earlier run dates (same 200-day rule as core/agility.py)."""
    earlier = sorted(d for d in previous_dates if d < today)
    if not earlier:
        return CYCLES[0]
    return CYCLES[1] if (today - earlier[-1]).days <= 200 else CYCLES[2]


def build_workbook(path: str | Path, inventory: Inventory | None = None, cycle: str = CYCLES[0],
                   crqc_year: int | None = None) -> Path:
    """Write the live assessment workbook; prefilled from ``inventory`` when given, blank otherwise."""
    rg = inventory.regulatory if inventory else {}
    reg = resolve(rg.get("jurisdiction"), rg.get("sector") or (_sector(inventory.sector) if inventory else None),
                  rg.get("risk_appetite"), rg.get("crqc_scenario"),
                  crqc_year if crqc_year is not None else rg.get("crqc_year"), rg.get("deadlines"),
                  inventory.assessment_date if inventory else None)
    from openpyxl import Workbook
    from openpyxl.chart import BarChart, DoughnutChart, Reference
    from openpyxl.formatting.rule import DataBarRule, FormulaRule
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.workbook.defined_name import DefinedName
    from openpyxl.worksheet.datavalidation import DataValidation

    wb = Workbook()
    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor=ACCENT)
    calc_fill = PatternFill("solid", fgColor="F3F5F4")
    input_fill = PatternFill("solid", fgColor="FFFFFF")
    thin = Side(style="thin", color="D5DAD8")
    box = Border(left=thin, right=thin, top=thin, bottom=thin)
    title_font = Font(bold=True, size=16, color=ACCENT)

    def header(ws, cols: list[tuple[str, int]], row: int = FIRST - 1, calc_from: int | None = None) -> None:
        for j, (name, width) in enumerate(cols, 1):
            cell = ws.cell(row=row, column=j, value=name)
            cell.font, cell.alignment = head_font, Alignment(wrap_text=True, vertical="center")
            cell.fill = PatternFill("solid", fgColor="5F6B67") if calc_from and j >= calc_from else head_fill
            ws.column_dimensions[cell.column_letter].width = width
        ws.row_dimensions[row].height = 32
        ws.freeze_panes = ws.cell(row=row + 1, column=1)

    def color_rules(ws, ref: str, values=COLORS) -> None:
        first = ref.split(":")[0].replace("$", "")
        for v, c in values.items():
            ws.conditional_formatting.add(ref, FormulaRule(formula=[f'{first}="{v}"'], fill=PatternFill("solid", fgColor=c)))

    def validation(ws, formula: str, ref: str, strict: bool = True, prompt: str | None = None) -> None:
        dv = DataValidation(type="list", formula1=formula, allow_blank=True, showErrorMessage=strict,
                            errorStyle="stop" if strict else "warning")
        if prompt:
            dv.promptTitle, dv.prompt, dv.showInputMessage = "PQC-Compass", prompt, True
        ws.add_data_validation(dv)
        dv.add(ref)

    # ---- Lists (hidden) -------------------------------------------------------------------
    lists = wb.active
    lists.title = "Lists"
    list_cols = {"A": ("type", ASSET_TYPES), "B": ("exposure", EXPOSURES), "C": ("agility", AGILITY),
                 "D": ("criticality", CRITICALITY), "E": ("role", ROLES), "F": ("hardware", HARDWARE_SUPPORT),
                 "G": ("platform", PLATFORMS), "H": ("yesno", YES_NO), "I": ("ynu", YES_NO_UNKNOWN), "J": ("cycle", CYCLES),
                 "K": ("sector", SECTORS), "L": ("appetite", APPETITES),
                 "M": ("scenario", (*CRQC_SCENARIOS, "custom")), "N": ("profile", tuple(PROFILES)),
                 "O": ("impact", IMPACT_LEVELS), "AJ": ("teststatus", TEST_STATUSES)}
    for col, (name, values) in list_cols.items():
        lists[f"{col}1"] = name
        for i, v in enumerate(values, 2):
            lists[f"{col}{i}"] = v
        wb.defined_names[f"list_{name}"] = DefinedName(f"list_{name}", attr_text=f"Lists!${col}$2:${col}${len(values) + 1}")
    # Regulatory profile table (core/regulatory.py): key, key establishment, data, signatures, complete, status
    for j, h in enumerate(("profile", "key_establishment", "data", "signatures", "complete", "status", "name",
                           "trust_anchors"), 16):
        lists.cell(row=1, column=j, value=h)
    for i, prof in enumerate(PROFILES.values(), 2):
        lists.cell(row=i, column=16, value=prof.key)
        for j, k in enumerate(("key_establishment", "data", "signatures", "complete"), 17):
            c = lists.cell(row=i, column=j, value=dt.date.fromisoformat(prof.milestones[k]))
            c.number_format = "yyyy-mm-dd"
        lists.cell(row=i, column=21, value=prof.status)
        lists.cell(row=i, column=22, value=prof.name)
        ta = lists.cell(row=i, column=23, value=dt.date.fromisoformat(prof.milestones.get("trust_anchors")
                                                                       or prof.milestones["signatures"]))
        ta.number_format = "yyyy-mm-dd"
    n_prof = len(PROFILES) + 1
    for name, col in (("prof_key", "P"), ("prof_kex", "Q"), ("prof_data", "R"), ("prof_sig", "S"), ("prof_done", "T"),
                      ("prof_status", "U"), ("prof_name", "V"), ("prof_ta", "W")):
        wb.defined_names[name] = DefinedName(name, attr_text=f"Lists!${col}$2:${col}${n_prof}")
    # NIST SP 800-30 Rev.1 Table G-5 (initiation x adverse impact) at X2:AB6, Table I-2 (likelihood x impact) at AD2:AH6.
    lists["X1"], lists["AD1"] = "SP 800-30 Table G-5 (rows initiation VL..VH, columns adverse impact VL..VH)", \
        "SP 800-30 Table I-2 (rows likelihood VL..VH, columns impact VL..VH)"
    for i in range(5):
        for j in range(5):
            lists.cell(row=2 + i, column=24 + j, value=G5[i][j])
            lists.cell(row=2 + i, column=30 + j, value=I2[i][j])
    wb.defined_names["nist_g5"] = DefinedName("nist_g5", attr_text="Lists!$X$2:$AB$6")
    wb.defined_names["nist_i2"] = DefinedName("nist_i2", attr_text="Lists!$AD$2:$AH$6")
    lists.sheet_state = "hidden"

    # ---- Settings -----------------------------------------------------------------------------
    st = wb.create_sheet("Settings")
    st["A1"], st["A1"].font = "Settings", title_font
    st["C2"] = "Your regulator's date (optional, overrides the profile)"
    st["C2"].font = Font(bold=True)
    scen = reg.crqc_scenario if reg.crqc_scenario in CRQC_SCENARIOS else "custom"
    settings = [
        ("Organization", inventory.organization if inventory else "My organization"),                       # 3
        ("Assessment date", inventory.assessment_date if inventory else "=TODAY()"),                           # 4
        ("Assessment cycle", cycle),                                                                           # 5
        ("Sector", reg.sector or "other"),                                                                     # 6
        ("Regulatory profile (jurisdiction): sets roadmap deadlines, not the threat", reg.profile.key),        # 7
        ("Risk appetite (low = plan for the early threat and targets one year earlier)", reg.risk_appetite),   # 8
        ("Quantum computer (CRQC) scenario: early 2030, moderate 2035, late 2040, or custom", scen),           # 9
        ("Custom CRQC year (only when the scenario is custom)", reg.crqc_year if scen == "custom" else None),  # 10
        ("CRQC year used in Mosca's inequality (threat estimate)",
         '=IF(B9="custom",B10,IF(B9="early",2030,IF(B9="late",2040,2035)))'),                                 # 11
    ]
    for i, (k, v) in enumerate(settings, 3):
        st.cell(row=i, column=1, value=k).font = Font(bold=True)
        c = st.cell(row=i, column=2, value=v)
        c.border = box
    st["B4"].number_format = "yyyy-mm-dd"
    st["B11"].fill = calc_fill
    for ref, lst in (("B5", "cycle"), ("B6", "sector"), ("B7", "profile"), ("B8", "appetite"), ("B9", "scenario")):
        validation(st, f"=list_{lst}", ref)
    # Deadlines: profile date, one year earlier for a low appetite (never before the assessment date), or the override.
    shift = 'IF(B8="low",MAX(EDATE({x},-12),assess_date),{x})'
    for row, (label, rng_name, key) in enumerate((("Key establishment deadline", "prof_kex", "key_establishment"),
                                                  ("Data and agility deadline", "prof_data", "data"),
                                                  ("Signatures and PKI deadline", "prof_sig", "signatures"),
                                                  ("Migration complete deadline", "prof_done", "complete")), 12):
        st.cell(row=row, column=1, value=label).font = Font(bold=True)
        x = f"INDEX({rng_name},MATCH($B$7,prof_key,0))"
        c = st.cell(row=row, column=2, value=f'=IF(C{row}<>"",C{row},{shift.format(x=x)})')
        c.number_format, c.fill, c.border = "yyyy-mm-dd", calc_fill, box
        o = st.cell(row=row, column=3, value=reg.milestones[key] if key in reg.overridden else None)
        o.number_format, o.border = "yyyy-mm-dd", box
    st["A17"], st["A17"].font = "Trust anchor (PKI, code signing) signatures deadline", Font(bold=True)
    st["B17"] = f'=IF(C17<>"",C17,{shift.format(x="INDEX(prof_ta,MATCH($B$7,prof_key,0))")})'
    st["C17"] = reg.milestones["trust_anchors"] if "trust_anchors" in reg.overridden else None
    for ref in ("B17", "C17"):
        st[ref].number_format, st[ref].border = "yyyy-mm-dd", box
    st["B17"].fill = calc_fill
    st["A16"], st["A16"].font = "Profile status", Font(bold=True)
    st["B16"] = '=INDEX(prof_status,MATCH($B$7,prof_key,0))'
    st["B16"].alignment = Alignment(wrap_text=True, vertical="top")
    st.row_dimensions[16].height = 60
    st.column_dimensions["A"].width = 70
    st.column_dimensions["B"].width = 48
    st.column_dimensions["C"].width = 26
    weights = [(("Context weights: they only place a system inside its NIST SP 800-30 risk level (our calibration, "
                 "docs/methodology.md); the four base weights must sum to 1"), None),
               ("Data lifetime / Mosca", 0.40), ("Exposure", 0.25), ("Crypto-agility difficulty", 0.20), ("Criticality", 0.15),
               ("No forward secrecy: share of the remaining headroom added", 0.15), ("Base weights total", "=SUM(B19:B22)")]
    for i, (k, v) in enumerate(weights, 18):
        st.cell(row=i, column=1, value=k).font = Font(bold=v is None)
        if v is not None:
            st.cell(row=i, column=2, value=v)
    st.conditional_formatting.add("B24", FormulaRule(formula=["ABS(B24-1)>0.0001"], fill=PatternFill("solid", fgColor=COLORS["critical"])))
    for name, ref in (("org_name", "$B$3"), ("assess_date", "$B$4"), ("cycle", "$B$5"), ("crqc_year", "$B$11"),
                      ("dl_kex", "$B$12"), ("dl_data", "$B$13"), ("dl_sig", "$B$14"), ("dl_done", "$B$15"), ("dl_ta", "$B$17"),
                      ("w_life", "$B$19"), ("w_exp", "$B$20"), ("w_agi", "$B$21"), ("w_crit", "$B$22"), ("w_pfs", "$B$23")):
        wb.defined_names[name] = DefinedName(name, attr_text=f"Settings!{ref}")

    # ---- Algorithms -----------------------------------------------------------------------------
    al = wb.create_sheet("Algorithms")
    al["A1"], al["A1"].font = "Algorithm classification (generated from the PQC-Compass rules; add rows for your own names)", Font(bold=True)
    al["A2"] = "Status: broken, vulnerable, unknown, hybrid, resistant. Rows you add are used by the Crypto sheet immediately."
    header(al, [("Key (role|name)", 30), ("Role", 14), ("Algorithm", 34), ("Status", 12), ("Family", 16),
                ("Recommendation", 90), ("No forward secrecy", 10), ("Negotiates PQC", 10)])
    alg_rows = _algorithm_rows(inventory)
    for i, row in enumerate(alg_rows, FIRST):
        for j, v in enumerate(row, 1):
            al.cell(row=i, column=j, value=v)
        al.cell(row=i, column=1, value=f'=B{i}&"|"&C{i}')
    n_alg = len(alg_rows) + 300  # room for user rows
    for name, col in (("alg_key", "A"), ("alg_role", "B"), ("alg_name", "C"), ("alg_status", "D"), ("alg_family", "E"),
                      ("alg_rec", "F"), ("alg_nopfs", "G"), ("alg_neg", "H")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Algorithms", col, n_alg))
    color_rules(al, f"D{FIRST}:D{FIRST + n_alg - 1}")
    al.auto_filter.ref = f"A{FIRST - 1}:H{FIRST + n_alg - 1}"

    # ---- Vendors ---------------------------------------------------------------------------------
    vd = wb.create_sheet("Vendors")
    vd["A1"], vd["A1"].font = "Vendors (third-party crypto risk)", title_font
    vd["A2"] = ("One row per supplier whose product carries crypto for your systems. Leave the roadmap empty if the "
                "vendor was not assessed. A 'yes' counts in full only once verified (release notes, own test, CMVP).")
    header(vd, [("Vendor", 28), ("PQC roadmap", 12), ("Roadmap verified", 11), ("PQC available (date)", 14),
                ("Agility commitment in contract", 14), ("Support until", 14), ("Contract renewal", 14), ("Systems", 10),
                ("Rating", 10), ("Action", 70), ("Needed by", 12), ("Highest system score", 9)], calc_from=8)
    v_last = FIRST + VENDOR_ROWS - 1
    for r in range(FIRST, v_last + 1):
        vd[f"H{r}"] = f'=IF(A{r}="","",COUNTIF({_rng("Systems", "J", SYS_ROWS)},A{r}))'
        # same rules as core/vendors.py: K = earliest deadline of its systems with open key establishment/signatures
        nd = f"_xlfn.MINIFS(res_vdl,{_rng('Systems', 'J', SYS_ROWS)},A{r},res_vdl,\">0\")"
        vd[f"K{r}"] = f'=IF(A{r}="","",IF({nd}=0,"",{nd}))'
        vd[f"L{r}"] = f'=IF(A{r}="","",IFERROR(_xlfn.MAXIFS(res_score,{_rng("Systems", "J", SYS_ROWS)},A{r}),0))'
        med = (f'OR(B{r}="",B{r}="unknown",AND(K{r}<>"",OR(AND(B{r}="yes",OR(C{r}<>"yes",D{r}="")),'
               f'AND(F{r}<>"",F{r}<K{r}),E{r}<>"yes")))')
        vd[f"I{r}"] = (f'=IF(A{r}="","",IF(OR(B{r}="no",AND(D{r}<>"",K{r}<>"",D{r}>K{r}),AND({med},L{r}>=80,B{r}<>"yes")),"high",'
                       f'IF({med},"medium","low")))')
        vd[f"J{r}"] = (f'=IF(A{r}="","",IF(B{r}="no","No PQC roadmap: escalate; select a replacement if no plan by renewal.",'
                       f'IF(B{r}<>"yes","Ask for the PQC roadmap and a delivery date.",'
                       f'IF(C{r}<>"yes","Verify the claim: release notes naming ML-KEM/ML-DSA, own test, crypto module validation.",'
                       f'IF(D{r}="","Get a committed PQC delivery date.",'
                       f'IF(E{r}<>"yes","At renewal add clauses: PQC by a date, algorithms changeable by configuration, CBOM per release.",'
                       f'"Roadmap verified and agility commitment in place."))))))')
        for col in "HIJKL":
            vd[f"{col}{r}"].fill = calc_fill
        for col in "DFGK":
            vd[f"{col}{r}"].number_format = "yyyy-mm-dd"
    validation(vd, "=list_ynu", f"B{FIRST}:B{v_last}")
    validation(vd, "=list_yesno", f"C{FIRST}:C{v_last}")
    validation(vd, "=list_ynu", f"E{FIRST}:E{v_last}")
    color_rules(vd, f"I{FIRST}:I{v_last}", {"high": COLORS["critical"], "medium": COLORS["medium"], "low": COLORS["low"]})
    for name, col in (("vend_name", "A"), ("vend_roadmap", "B"), ("vend_verified", "C"), ("vend_rating", "I")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Vendors", col, VENDOR_ROWS))

    # ---- Systems (input) -------------------------------------------------------------------------
    sy = wb.create_sheet("Systems")
    sy["A1"], sy["A1"].font = "Systems: one row per system", title_font
    sy["A2"] = ("Fill the white columns; use the dropdowns. Then list each system's algorithms on the Crypto sheet. "
                "Results appear on Results and Dashboard.")
    sys_cols = [("System ID", 20), ("Name", 30), ("Type", 15), ("Owner", 20), ("Exposure", 11), ("Data lifetime (years)", 10),
                ("Crypto agility", 11), ("Criticality", 11), ("Platform", 12), ("Vendor", 22), ("Hardware PQC support", 11),
                ("Measured by scanner", 10), ("High-severity TLS issues", 10), ("Interim controls applied", 10),
                ("PQC support verified", 10), ("Confidentiality impact (FIPS 199, optional)", 12),
                ("Integrity impact (FIPS 199, optional)", 12)] + \
        [(f"Test: {TEST_TITLES[k]}", 12) for k in PQC_TESTS]
    header(sy, sys_cols)
    s_last = FIRST + SYS_ROWS - 1
    for col, lst in (("C", "type"), ("E", "exposure"), ("G", "agility"), ("H", "criticality"), ("I", "platform"),
                     ("K", "hardware"), ("L", "yesno"), ("N", "yesno"), ("O", "yesno"), ("P", "impact"), ("Q", "impact"),
                     *((col, "teststatus") for col in "RSTUVW")):
        validation(sy, f"=list_{lst}", f"{col}{FIRST}:{col}{s_last}")
    validation(sy, "=vend_name", f"J{FIRST}:J{s_last}", strict=False)
    for name, col in (("sys_id", "A"), ("sys_name", "B"), ("sys_type", "C"), ("sys_owner", "D"), ("sys_exposure", "E"),
                      ("sys_life", "F"), ("sys_agility", "G"), ("sys_crit", "H"), ("sys_platform", "I"), ("sys_vendor", "J"),
                      ("sys_hw", "K"), ("sys_scanned", "L"), ("sys_tlshigh", "M"), ("sys_interim", "N"), ("sys_verified", "O"),
                      ("sys_impc", "P"), ("sys_impi", "Q"), *((f"sys_t_{k}", col) for k, col in zip(PQC_TESTS, "RSTUVW"))):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Systems", col, SYS_ROWS))

    # ---- Crypto (input + per-component calculations) ------------------------------------------------
    cr = wb.create_sheet("Crypto")
    cr["A1"], cr["A1"].font = "Crypto: one row per algorithm a system uses", title_font
    cr["A2"] = ("Pick the system, the role and the algorithm (dropdown from the Algorithms sheet; other names are allowed "
                "and show as 'unknown' until you add them there). Grey columns are calculated.")
    header(cr, [("System ID", 20), ("Role", 14), ("Algorithm", 32), ("Status", 12), ("Family", 14), ("Ready", 7),
                ("Vulnerability", 9), ("Confidentiality exposed", 9), ("No forward secrecy", 9), ("Broken", 7),
                ("PQC in use", 7), ("Protocol negotiates PQC", 9), ("Unknown", 8), ("Hybrid / ML-KEM deployed", 9),
                ("Hit if quantum computer", 9), ("Hit if RSA broken", 9), ("Recommendation", 80), ("Asymmetric", 8),
                ("Open confidentiality", 9), ("Readiness weight", 9), ("Weighted ready", 9),
                ("Confidentiality role", 9), ("Finding type", 11), ("Transition priority", 9)], calc_from=4)
    c_last = FIRST + CRYPTO_ROWS - 1
    validation(cr, "=sys_id", f"A{FIRST}:A{c_last}")
    validation(cr, "=list_role", f"B{FIRST}:B{c_last}")
    validation(cr, "=alg_name", f"C{FIRST}:C{c_last}", strict=False)
    conf = 'OR(B{r}="key_exchange",B{r}="cipher",B{r}="protocol")'
    for r in range(FIRST, c_last + 1):
        e = f'C{r}=""'
        look = (f'IFERROR(INDEX({{rng}},MATCH(B{r}&"|"&C{r},alg_key,0)),IFERROR(INDEX({{rng}},MATCH(C{r},alg_name,0)),{{dflt}}))')
        # WireGuard with a preshared key mixed in counts as hybrid (same rule as core/inventory.py).
        cr[f"D{r}"] = (f'=IF({e},"",IF(AND(E{r}="WireGuard",COUNTIFS(cr_sys,A{r},cr_family,"PSK-hybrid")>0),"hybrid",'
                       f'{look.format(rng="alg_status", dflt=chr(34) + "unknown" + chr(34))}))')
        cr[f"E{r}"] = f'=IF({e},"",{look.format(rng="alg_family", dflt=chr(34) + "unknown" + chr(34))})'
        cr[f"F{r}"] = f'=IF({e},"",IF(OR(D{r}="resistant",D{r}="hybrid"),1,0))'
        cr[f"G{r}"] = (f'=IF({e},"",IF(D{r}="broken",1,IF(D{r}="vulnerable",IF({conf.format(r=r)},1,0.75),'
                       f'IF(D{r}="unknown",0.6,0))))')
        cr[f"H{r}"] = f'=IF({e},"",IF(AND({conf.format(r=r)},OR(D{r}="vulnerable",D{r}="broken")),1,0))'
        cr[f"I{r}"] = f'=IF({e},"",IF(B{r}="key_exchange",{look.format(rng="alg_nopfs", dflt="0")},0))'
        cr[f"J{r}"] = f'=IF({e},"",IF(D{r}="broken",1,0))'
        cr[f"K{r}"] = f'=IF({e},"",IF(AND(OR(B{r}="key_exchange",B{r}="signature"),F{r}=1),1,0))'
        cr[f"L{r}"] = f'=IF({e},"",IF(B{r}<>"protocol",0,{look.format(rng="alg_neg", dflt="0")}))'
        cr[f"M{r}"] = f'=IF({e},"",IF(D{r}="unknown",1,0))'
        kem = "OR(" + ",".join(f'E{r}="{f}"' for f in KEM_FAMILIES) + ")"
        cr[f"N{r}"] = f'=IF({e},"",IF(OR(D{r}="hybrid",AND(B{r}="key_exchange",D{r}="resistant",{kem})),1,0))'
        cr[f"O{r}"] = (f'=IF({e},"",IF(AND(OR(B{r}="key_exchange",B{r}="signature",B{r}="protocol"),D{r}="vulnerable"),1,0))')
        cr[f"P{r}"] = (f'=IF({e},"",IF(AND(OR(B{r}="key_exchange",B{r}="signature"),OR(E{r}="RSA",E{r}="DSA")),1,0))')
        cr[f"Q{r}"] = f'=IF({e},"",{look.format(rng="alg_rec", dflt=chr(34) + "Add this name to the Algorithms sheet." + chr(34))})'
        asym = f'OR(B{r}="key_exchange",B{r}="signature",B{r}="protocol")'
        cr[f"R{r}"] = f'=IF({e},"",IF({asym},1,0))'
        cr[f"S{r}"] = f'=IF({e},"",IF(AND({conf.format(r=r)},F{r}=0),1,0))'
        sysrow = f"MATCH(A{r},sys_id,0)"
        critw = f'IFERROR(CHOOSE(MATCH(INDEX(sys_crit,{sysrow}),{{"high","medium","low"}},0),1,0.6,0.3),0)'
        expw = f'IFERROR(CHOOSE(MATCH(INDEX(sys_exposure,{sysrow}),{{"internet","partner","internal","isolated"}},0),1,0.7,0.4,0.15),0)'
        # numeric 0 on empty rows so SUM works in every spreadsheet application
        cr[f"T{r}"] = f'=IF({e},0,{critw}*{expw}*IF({asym},1,0.25))'
        cr[f"U{r}"] = f'=IF({e},0,T{r}*F{r})'
        cr[f"V{r}"] = f'=IF({e},"",IF({conf.format(r=r)},1,0))'
        # same rules as risk_engine.finding_kind: current = broken today, transition = quantum-vulnerable, review = unknown
        cr[f"W{r}"] = f'=IF({e},"",IF(D{r}="broken","current",IF(D{r}="vulnerable","transition",IF(D{r}="unknown","review",""))))'
        rrow = f"MATCH(A{r},res_id,0)"
        stype = f"INDEX(sys_type,MATCH(A{r},sys_id,0))"
        cr[f"X{r}"] = (f'=IF(W{r}<>"transition","",IFERROR(IF(OR(AND(V{r}=1,INDEX(res_hndl,{rrow})="yes"),'
                       f'AND(B{r}="signature",OR({stype}="pki",{stype}="code_signing"))),"P1",'
                       f'IF(OR(INDEX(res_prio,{rrow})="critical",INDEX(res_prio,{rrow})="high"),"P2","P3")),""))')
        for col in "DEFGHIJKLMNOPQRSTUVWX":
            cr[f"{col}{r}"].fill = calc_fill
    color_rules(cr, f"D{FIRST}:D{c_last}")
    for name, col in (("cr_sys", "A"), ("cr_role", "B"), ("cr_status", "D"), ("cr_family", "E"), ("cr_ready", "F"), ("cr_v", "G"),
                      ("cr_conf", "H"), ("cr_nopfs", "I"), ("cr_broken", "J"), ("cr_pqc", "K"), ("cr_neg", "L"),
                      ("cr_unknown", "M"), ("cr_hybrid", "N"), ("cr_crqc", "O"), ("cr_rsa", "P"), ("cr_asym", "R"),
                      ("cr_openconf", "S"), ("cr_w", "T"), ("cr_wready", "U"), ("cr_confrole", "V"),
                      ("cr_kind", "W"), ("cr_urgency", "X")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Crypto", col, CRYPTO_ROWS))

    # ---- Results (per system) ------------------------------------------------------------------------
    rs = wb.create_sheet("Results")
    rs["A1"], rs["A1"].font = "Results per system (all calculated)", title_font
    rs["A2"] = ("NIST SP 800-30: per security objective, likelihood (Table G-5: initiation from exposure x adverse impact from "
                "algorithm status and Mosca) x FIPS 199 impact (Table I-2) gives the risk level; the highest level wins. The "
                "score lies in that level's SP 800-30 range (VL 0-4, L 5-20, M 21-79, H 80-95, VH 96-100). Do not type here.")
    res_cols = [("System ID", 20), ("Name", 28), ("Components", 9), ("NIST risk level", 11), ("Data lifetime factor", 9),
                ("Exposure factor", 8), ("Agility factor", 8), ("Criticality factor", 8), ("No forward secrecy", 8),
                ("Risk score", 9), ("Priority", 10), ("Readiness %", 9), ("HNDL at risk", 8), ("Next step", 34),
                ("Configurability", 9), ("PQC capability", 9), ("Negotiation", 9), ("Hygiene", 8), ("Visibility", 8),
                ("Agility score", 9), ("Days to replace if broken", 9), ("Hit if quantum computer", 8), ("Hit if RSA broken", 8),
                ("Owner team", 18), ("Team days (quantum)", 9), ("Team days (RSA)", 9), ("Rank key", 6), ("Context", 8),
                ("Critical system", 8), ("Asymmetric crypto ready", 9), ("Needed by", 11), ("Deadline at risk", 9),
                ("Critical blockers", 50), ("Blocked", 7), ("Blocker rank", 6), ("Criticality weight", 8),
                ("Agility x weight", 8), ("Recoverability x weight", 9), ("Weight if hit", 8), ("Score if all broken", 8),
                ("Likelihood of initiation", 9), ("Confidentiality impact", 9), ("Integrity impact", 9), ("Mosca level", 8),
                ("Adverse impact (confidentiality)", 9), ("Adverse impact (integrity)", 9), ("Risk (confidentiality)", 9),
                ("Risk (integrity)", 9), ("Score (confidentiality)", 9), ("Score (integrity)", 9), ("Risk level index", 8),
                ("Vendor deadline", 8)]
    header(rs, res_cols, calc_from=1)
    for r in range(FIRST, s_last + 1):
        sid = f"Systems!A{r}"
        S = lambda col, r=r: f"Systems!{col}{r}"
        blank = f'{sid}=""'

        def f(expr: str, blank=blank) -> str:
            return f'=IF({blank},"",{expr})'

        mig = f'IF({S("G")}="high",1,IF({S("G")}="medium",2,IF({S("G")}="low",4,6)))'
        horizon = "MAX(crqc_year-YEAR(assess_date),1)"
        rs[f"A{r}"] = f"=IF({blank},\"\",{sid})"
        rs[f"B{r}"] = f(S("B"))
        rs[f"C{r}"] = f(f"COUNTIF(cr_sys,A{r})")
        rs[f"D{r}"] = f(f'IF(AY{r}<0,"None",INDEX({{"Very Low","Low","Moderate","High","Very High"}},AY{r}+1))')
        rs[f"E{r}"] = f(f"MIN(1,({S('F')}+{mig})/{horizon})")
        rs[f"F{r}"] = f(f'IF({S("E")}="internet",1,IF({S("E")}="partner",0.7,IF({S("E")}="internal",0.4,0.15)))')
        rs[f"G{r}"] = f(f'IF({S("G")}="high",0.2,IF({S("G")}="medium",0.5,IF({S("G")}="low",0.8,1)))')
        rs[f"H{r}"] = f(f'IF({S("H")}="high",1,IF({S("H")}="medium",0.6,0.3))')
        session = "OR(" + ",".join(f'{S("C")}="{t}"' for t in SESSION_TYPES) + ")"
        rs[f"I{r}"] = f(f"IF(AND({session},COUNTIFS(cr_sys,A{r},cr_nopfs,1)>0),1,0)")
        base = f"(w_life*E{r}+w_exp*F{r}+w_agi*G{r}+w_crit*H{r})"
        rs[f"AB{r}"] = f(f"{base}+w_pfs*I{r}*(1-{base})")
        rs[f"AO{r}"] = f(f'IF({S("E")}="internet",4,IF({S("E")}="partner",3,IF({S("E")}="internal",2,1)))')
        crit_imp = f'IF({S("H")}="high",3,IF({S("H")}="medium",2,1))'
        imp = lambda col, S=S: (f'IF({S(col)}="very-high",4,IF({S(col)}="high",3,IF({S(col)}="moderate",2,1)))')
        rs[f"AP{r}"] = f(f'IF({S("P")}<>"",{imp("P")},{crit_imp})')
        rs[f"AQ{r}"] = f(f'IF({S("Q")}<>"",{imp("Q")},IF(OR({S("C")}="pki",{S("C")}="code_signing"),4,{crit_imp}))')
        rs[f"AR{r}"] = f(f"IF(E{r}>=0.96,4,IF(E{r}>=0.8,3,IF(E{r}>=0.21,2,IF(E{r}>=0.05,1,0))))")
        cnt = lambda role, status, r=r: f'COUNTIFS(cr_sys,A{r},cr_confrole,{role},cr_status,"{status}")'
        rs[f"AS{r}"] = f(f'IF({cnt(1, "broken")}>0,4,IF({cnt(1, "vulnerable")}>0,MIN(4,AR{r}+I{r}),'
                         f'IF({cnt(1, "unknown")}>0,2,-1)))')
        rs[f"AT{r}"] = f(f'IF({cnt(0, "broken")}>0,4,IF({cnt(0, "vulnerable")}>0,MAX(0,AR{r}-1),'
                         f'IF({cnt(0, "unknown")}>0,2,-1)))')
        risk = lambda adv, im, r=r: f"IF({adv}{r}<0,-1,INDEX(nist_i2,INDEX(nist_g5,AO{r}+1,{adv}{r}+1)+1,{im}{r}+1))"
        rs[f"AU{r}"] = f(risk("AS", "AP"))
        rs[f"AV{r}"] = f(risk("AT", "AQ"))
        lo = lambda x: f"CHOOSE({x}+1,0,5,21,80,96)"
        hi = lambda x: f"CHOOSE({x}+1,4,20,79,95,100)"
        pos = lambda lv, adv, r=r, lo=lo, hi=hi: f"ROUND({lo(lv)}+({hi(lv)}-{lo(lv)})*(AB{r}+CHOOSE({adv}+1,0,2,5,8,10)/10)/2,1)"
        rs[f"AW{r}"] = f(f'IF(AU{r}<0,-1,{pos(f"AU{r}", f"AS{r}")})')
        rs[f"AX{r}"] = f(f'IF(AV{r}<0,-1,{pos(f"AV{r}", f"AT{r}")})')
        rs[f"AY{r}"] = f(f"IF(C{r}=0,-1,MAX(AU{r},AV{r}))")
        rs[f"J{r}"] = f(f"IF(C{r}=0,0,MAX(0,AW{r},AX{r}))")
        rs[f"K{r}"] = f(f'IF(J{r}>=96,"critical",IF(J{r}>=80,"high",IF(J{r}>=21,"medium",IF(J{r}>0,"low","none"))))')
        rs[f"L{r}"] = f(f"IF(C{r}=0,0,ROUND(100*SUMIFS(cr_ready,cr_sys,A{r})/C{r},1))")
        rs[f"M{r}"] = f(f'IF(AND(COUNTIFS(cr_sys,A{r},cr_conf,1)>0,{S("F")}+{mig}>{horizon}),"yes","no")')
        interim = f'AND(J{r}>=21,OR({S("G")}="low",{S("G")}="hardcoded",{S("K")}="no",M{r}="yes"))'
        rs[f"N{r}"] = f(
            f'IF(C{r}=0,"Add its algorithms on the Crypto sheet",IF(COUNTIFS(cr_sys,A{r},cr_broken,1)>0,"Quick win: remove broken crypto",'
            f'IF(AND({interim},{S("N")}<>"yes"),"Interim protection: isolate / tunnel now",'
            f'IF(COUNTIFS(cr_sys,A{r},cr_conf,1)>0,"Key establishment: hybrid ML-KEM",'
            f'IF(COUNTIFS(cr_sys,A{r},cr_role,"signature",cr_ready,0)>0,"Signatures and PKI: ML-DSA",'
            f'IF(L{r}<100,"Data and agility: review remaining crypto","Quantum-ready"))))))')
        rs[f"O{r}"] = f(f'IF({S("G")}="high",1,IF({S("G")}="medium",0.6,IF({S("G")}="low",0.3,0)))')
        hw = f'IF({S("K")}="yes",1,IF({S("K")}="update",0.6,IF({S("K")}="unknown",0.3,0)))'
        vroad = f'IFERROR(INDEX(vend_roadmap,MATCH({S("J")},vend_name,0)),"")'
        vver = f'IFERROR(INDEX(vend_verified,MATCH({S("J")},vend_name,0)),"")'
        claimed = f'AND(OR({S("K")}="yes",{S("K")}="update"),{S("O")}<>"yes")'
        rs[f"P{r}"] = f(f'IF(COUNTIFS(cr_sys,A{r},cr_pqc,1)>0,1,IF({S("K")}<>"",IF({claimed},MIN({hw},0.5),{hw}),'
                        f'IF({vroad}="yes",IF({vver}="yes",0.7,0.5),IF({vroad}="no",0.2,0.5))))')
        protos = f'COUNTIFS(cr_sys,A{r},cr_role,"protocol")'
        rs[f"Q{r}"] = f(f"IF({protos}=0,0.5,COUNTIFS(cr_sys,A{r},cr_neg,1)/{protos})")
        rs[f"R{r}"] = f(f'IF(COUNTIFS(cr_sys,A{r},cr_broken,1)>0,0,IF(N({S("M")})>0,0.5,1))')
        typed = "OR(" + ",".join(f'{S("C")}="{t}"' for t in ("database", "storage", "pki", "code_signing")) + ")"
        rs[f"S{r}"] = f(f'((0.4*({S("D")}<>"")+0.3*OR({S("I")}<>"",{typed})+0.3*({S("L")}="yes"))'
                        f'*IF(COUNTIFS(cr_sys,A{r},cr_unknown,1)>0,0.5,1))')
        rs[f"T{r}"] = f(f"ROUND(100*(0.35*O{r}+0.25*P{r}+0.15*Q{r}+0.15*R{r}+0.1*S{r}),1)")
        vadd = (f'IF({S("J")}="",0,IF({vroad}="no",120,IF(AND({vroad}="yes",{vver}="yes"),0,30)))')
        hadd = (f'IF({S("K")}="no",180,IF(OR({S("K")}="update",{S("K")}="unknown",'
                f'AND({S("K")}="yes",{S("O")}<>"yes")),30,0))')
        rs[f"U{r}"] = f(f'IF({S("G")}="high",2,IF({S("G")}="medium",10,IF({S("G")}="low",60,180)))+{hadd}+{vadd}')
        rs[f"V{r}"] = f(f"IF(COUNTIFS(cr_sys,A{r},cr_crqc,1)>0,1,0)")
        rs[f"W{r}"] = f(f"IF(COUNTIFS(cr_sys,A{r},cr_rsa,1)>0,1,0)")
        rs[f"X{r}"] = f(f'IF({S("D")}="","unassigned",{S("D")})')
        rs[f"Y{r}"] = f(f"SUMIFS(res_days,res_owner,X{r},res_crqc,1)")
        rs[f"Z{r}"] = f(f"SUMIFS(res_days,res_owner,X{r},res_rsa,1)")
        rs[f"AA{r}"] = f'=IF({blank},-1,J{r}+(10000-ROW())/100000000)'
        typed_c = f'OR({S("H")}="high",{S("C")}="pki",{S("C")}="code_signing")'
        rs[f"AC{r}"] = f(f"IF({typed_c},1,0)")
        rs[f"AD{r}"] = f(f"IF(COUNTIFS(cr_sys,A{r},cr_asym,1,cr_ready,0)=0,1,0)")
        rs[f"AE{r}"] = f(f'IF(COUNTIFS(cr_sys,A{r},cr_openconf,1)>0,dl_kex,IF(COUNTIFS(cr_sys,A{r},cr_role,"signature",cr_ready,0)>0,'
                         f'IF(OR({S("C")}="pki",{S("C")}="code_signing"),dl_ta,dl_sig),IF(COUNTIFS(cr_sys,A{r},cr_ready,0)>0,dl_done,"")))')
        rs[f"AE{r}"].number_format = "yyyy-mm-dd"
        # numeric 0 when nothing in key establishment or signatures is open (MINIFS on the Vendors sheet skips 0)
        rs[f"AZ{r}"] = (f'=IF({blank},0,IF(COUNTIFS(cr_sys,A{r},cr_openconf,1)+COUNTIFS(cr_sys,A{r},cr_role,"signature",'
                        f'cr_ready,0)>0,AE{r},0))')
        finish = f"DATE(YEAR(assess_date)+{mig},MONTH(assess_date),MIN(DAY(assess_date),28))"
        rs[f"AF{r}"] = f(f'IF(AE{r}="","no",IF({finish}>AE{r},"yes","no"))')
        vtxt = (f'IF(OR({S("J")}="",AND({vroad}="yes",{vver}="yes")),"","; vendor PQC roadmap "&IF({vroad}="","not assessed",'
                f'IF({vroad}="yes","not verified",{vroad})))')
        hwtxt = (f'IF(OR({S("K")}="no",{S("K")}="unknown"),"; hardware PQC support "&{S("K")},'
                 f'IF({claimed},"; hardware PQC support claimed, not verified",""))')
        reasons = (f'IF(COUNTIFS(cr_sys,A{r},cr_broken,1)>0,"; crypto already broken today","")'
                   f'&IF(OR({S("G")}="hardcoded",{S("G")}="low"),"; crypto agility "&{S("G")},"")'
                   f'&{hwtxt}&{vtxt}'
                   f'&IF(AF{r}="yes","; migration estimate passes the "&TEXT(AE{r},"yyyy-mm-dd")&" deadline","")'
                   f'&IF(COUNTIFS(cr_sys,A{r},cr_unknown,1)>0,"; unclassified algorithms","")')
        rs[f"AG{r}"] = f(f'IF(AND(AC{r}=1,AD{r}=0,C{r}>0),MID({reasons},3,500),"")')
        rs[f"AH{r}"] = f(f'IF(AG{r}="",0,1)')
        rs[f"AI{r}"] = f'=IF({blank},-1,IF(AH{r}=1,J{r}+(10000-ROW())/100000000,-1))'
        rs[f"AJ{r}"] = f'=IF({blank},0,IF({S("H")}="high",1,IF({S("H")}="medium",0.6,0.3)))'
        rs[f"AK{r}"] = f'=IF({blank},0,T{r}*AJ{r})'
        rs[f"AL{r}"] = (f'=IF({blank},0,IF(V{r}=1,AJ{r}*IF(U{r}<=3,1,IF(U{r}<=30,0.75,IF(U{r}<=90,0.4,'
                        f'IF(U{r}<=180,0.1,0)))),0))')
        rs[f"AM{r}"] = f'=IF({blank},0,IF(V{r}=1,AJ{r},0))'
        worst_imp = (f"MAX(IF(COUNTIFS(cr_sys,A{r},cr_confrole,1)>0,AP{r},0),"
                     f"IF(COUNTIFS(cr_sys,A{r},cr_confrole,0)>0,AQ{r},0))")
        worst = f"INDEX(nist_i2,INDEX(nist_g5,AO{r}+1,5)+1,{worst_imp}+1)"
        rs[f"AN{r}"] = f'=IF({blank},0,IF(C{r}>0,{pos(worst, "4")},0))'
        for col in range(1, len(res_cols) + 1):
            rs.cell(row=r, column=col).fill = calc_fill
    for name, col in (("res_id", "A"), ("res_name", "B"), ("res_comps", "C"), ("res_score", "J"), ("res_prio", "K"),
                      ("res_ready", "L"), ("res_hndl", "M"), ("res_agility", "T"), ("res_days", "U"), ("res_crqc", "V"),
                      ("res_rsa", "W"), ("res_owner", "X"), ("res_team_q", "Y"), ("res_team_r", "Z"), ("res_rank", "AA"),
                      ("res_ctx", "AB"), ("res_next", "N"), ("res_crit", "AC"), ("res_asym", "AD"), ("res_needed", "AE"),
                      ("res_dlrisk", "AF"), ("res_blockers", "AG"), ("res_blocked", "AH"), ("res_brank", "AI"),
                      ("res_critw", "AJ"), ("res_agw", "AK"), ("res_recw", "AL"), ("res_hitw", "AM"), ("res_ctxn", "AN"),
                      ("res_vdl", "AZ")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Results", col, SYS_ROWS))
    color_rules(rs, f"K{FIRST}:K{s_last}")
    rs.auto_filter.ref = f"A{FIRST - 1}:{rs.cell(row=1, column=len(res_cols)).column_letter}{s_last}"
    for col in ("AA", "AI", "AJ", "AK", "AL", "AM", "AN", "AZ"):
        rs.column_dimensions[col].hidden = True

    # ---- Test plan (per system, calculated; results are entered on the Systems sheet) ----------------
    tp = wb.create_sheet("Test plan")
    tp["A1"], tp["A1"].font = "PQC test plan: what to prove before switching (same rules as core/testplan.py)", title_font
    tp["A2"] = ("Enter results on the Systems sheet (Test columns: not-started, passed, failed, n/a). A system is ready to "
                "switch when every applicable test has passed or is n/a. Empty cells: test does not apply.")
    tp_cols = [("System ID", 20), ("Name", 28), ("Owner", 18), ("Has asymmetric crypto", 9)] + \
        [(TEST_TITLES[k], 13) for k in PQC_TESTS] + \
        [("Applicable", 9), ("Passed or n/a", 9), ("Failed", 7), ("Ready to switch", 9), ("Next test", 40),
         ("Negotiation applies", 8), ("Signatures apply", 8)]
    header(tp, tp_cols, calc_from=1)
    for r in range(FIRST, s_last + 1):
        sid = f"Systems!A{r}"
        blank = f'{sid}=""'
        g = lambda expr, blank=blank: f'=IF({blank},"",{expr})'
        tp[f"A{r}"] = g(sid)
        tp[f"B{r}"] = g(f"Systems!B{r}")
        tp[f"C{r}"] = g(f'IF(Systems!D{r}="","",Systems!D{r})')
        tp[f"D{r}"] = f'=IF({blank},0,IF(COUNTIFS(cr_sys,A{r},cr_asym,1)>0,1,0))'
        tp[f"P{r}"] = (f'=IF({blank},0,IF(AND(D{r}=1,COUNTIFS(cr_sys,A{r},cr_role,"protocol")'
                       f'+COUNTIFS(cr_sys,A{r},cr_role,"key_exchange")>0),1,0))')
        tp[f"Q{r}"] = f'=IF({blank},0,IF(AND(D{r}=1,COUNTIFS(cr_sys,A{r},cr_role,"signature")>0),1,0))'
        apply = {"interop": f"D{r}=1", "performance": f"D{r}=1", "rollback": f"D{r}=1", "module": f"D{r}=1",
                 "negotiation": f"P{r}=1", "signatures": f"Q{r}=1"}
        cols = dict(zip(PQC_TESTS, "EFGHIJ"))
        for k, col in cols.items():
            src = f"Systems!{dict(zip(PQC_TESTS, 'RSTUVW'))[k]}{r}"
            tp[f"{col}{r}"] = g(f'IF({apply[k]},IF({src}="","not-started",{src}),"")')
        tp[f"K{r}"] = g(f"4*D{r}+P{r}+Q{r}")
        tp[f"L{r}"] = g(f'COUNTIF(E{r}:J{r},"passed")+COUNTIF(E{r}:J{r},"n/a")')
        tp[f"M{r}"] = g(f'COUNTIF(E{r}:J{r},"failed")')
        tp[f"N{r}"] = g(f'IF(AND(D{r}=1,L{r}=K{r}),"yes","no")')
        nxt = '"Ready to switch"'
        for k in reversed(PQC_TESTS):
            c = f"{cols[k]}{r}"
            nxt = (f'IF(AND({c}<>"",{c}<>"passed",{c}<>"n/a"),"{TEST_TITLES[k]}"&IF({c}="failed",'
                   f'" (failed: fix and retest)",""),{nxt})')
        tp[f"O{r}"] = g(f'IF(D{r}=0,"Not needed: no asymmetric crypto",{nxt})')
        for col in range(1, len(tp_cols) + 1):
            tp.cell(row=r, column=col).fill = calc_fill
    for name, col in (("tp_scope", "D"), ("tp_ready", "N")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Test plan", col, SYS_ROWS))
    color_rules(tp, f"E{FIRST}:J{s_last}", {"passed": COLORS["resistant"], "failed": COLORS["broken"],
                                            "not-started": COLORS["unknown"]})
    for col in ("P", "Q"):
        tp.column_dimensions[col].hidden = True

    # ---- Dashboard -----------------------------------------------------------------------------------
    db = wb.create_sheet("Dashboard", 0)
    db.sheet_view.showGridLines = False
    db["B2"] = '="PQC readiness and crypto-agility: "&org_name'
    db["B2"].font = Font(bold=True, size=20, color=ACCENT)
    db["B3"] = '="Assessment date "&TEXT(assess_date,"yyyy-mm-dd")&"  |  "&COUNTIF(sys_id,"?*")&" systems  |  "&COUNTIF(cr_sys,"?*")&" crypto components"'
    db["B3"].font = Font(color="5F6B67")
    for col, w in zip("ABCDEFGHIJKLMN", (2, 24, 24, 24, 24, 24, 24, 3, 32, 10, 12, 10, 14, 38)):
        db.column_dimensions[col].width = w

    # Helper metrics (column R onward, hidden)
    comps = 'COUNTIF(cr_sys,"?*")'
    systems = 'COUNTIF(sys_id,"?*")'
    m = {
        "R5": ("readiness", f'IF({comps}=0,0,ROUND(100*SUMIFS(cr_ready,cr_sys,"?*")/{comps},1))'),
        "R6": ("risk_removed", 'IF(SUM(res_ctxn)=0,100,ROUND(100*(1-SUM(res_score)/SUM(res_ctxn)),1))'),
        "R7": ("sys_ready", f'IF({systems}=0,0,ROUND(100*COUNTIFS(res_ready,100,res_comps,">0")/{systems},1))'),
        "R8": ("hndl", 'COUNTIF(res_hndl,"yes")'),
        "R9": ("ag_systems", "IF(SUM(res_critw)=0,0,SUM(res_agw)/SUM(res_critw))"),
        "R10": ("cadence", 'IF(cycle="Repeat, previous within about 6 months",1,IF(cycle="Repeat, previous older than 6 months",0.5,0.3))'),
        "R11": ("discovery", ('IF(SUMPRODUCT((sys_type="tls_endpoint")+(sys_type="vpn")+(sys_type="email")+(sys_type="application"))=0,0.5,'
                             '(SUMPRODUCT(((sys_type="tls_endpoint")+(sys_type="vpn")+(sys_type="email")+(sys_type="application"))*(sys_scanned="yes"))'
                             '/SUMPRODUCT((sys_type="tls_endpoint")+(sys_type="vpn")+(sys_type="email")+(sys_type="application"))))')),
        "R12": ("known", f'IF({comps}=0,0,1-SUMIFS(cr_unknown,cr_sys,"?*")/{comps})'),
        "R13": ("recover", "IF(SUM(res_hitw)=0,1,ROUND(SUM(res_recw)/SUM(res_hitw),3))"),
        "R14": ("agility", f"IF({systems}=0,0,ROUND(0.7*R9+0.3*100*(0.3*R10+0.2*R11+0.2*R12+0.3*R13),1))"),
        "R15": ("owners_ok", f'IF({systems}=0,FALSE,COUNTIFS(sys_id,"?*",sys_owner,"?*")/{systems}>=0.8)'),
        "R16": ("hybrid", 'COUNTIF(cr_hybrid,1)>0'),
        "R17": ("crit_hard", 'COUNTIFS(sys_crit,"high",sys_agility,"hardcoded")>0'),
        "R18": ("by_score", "IF(R14<20,1,IF(R14<40,2,IF(R14<60,3,IF(R14<80,4,5))))"),
        "R19": ("level", 'IF(AND(R18>=2,R15,R12>=0.9),IF(R18>=3,IF(AND(R18>=4,R16),IF(AND(R18>=5,cycle<>"First assessment",NOT(R17)),5,4),3),2),1)'),
        "R20": ("level_name", 'INDEX({"Initial","Discovered","Evaluated","Migrating","Agile"},R19)'),
        "R21": ("ttr_q", "MAX(0,MAX(res_team_q))"),
        "R22": ("ttr_r", "MAX(0,MAX(res_team_r))"),
        "R23": ("crit72", 'IF(COUNTIFS(res_crqc,1,sys_crit,"high")=0,100,ROUND(100*COUNTIFS(res_crqc,1,sys_crit,"high",res_days,"<=3")/COUNTIFS(res_crqc,1,sys_crit,"high"),1))'),
        "R24": ("hit_q", "COUNTIF(res_crqc,1)"),
        "R25": ("hit_r", "COUNTIF(res_rsa,1)"),
        "R26": ("vend_high", 'COUNTIF(vend_rating,"high")'),
        "R27": ("next_hint", ('IF(R19=1,"Give every system an owner and resolve unknown algorithms.",IF(R19=2,"Raise the agility score to 40+ (fix broken algorithms, document platforms).",'
                             'IF(R19=3,"Deploy hybrid ML-KEM on at least one priority system and reach 60+.",IF(R19=4,"Re-assess regularly, remove hard-coded crypto from critical systems, reach 80+.",'
                             '"Highest level reached: keep re-assessing."))))')),
        "R28": ("crit_ready", 'IF(COUNTIF(res_crit,1)=0,100,ROUND(100*COUNTIFS(res_crit,1,res_asym,1)/COUNTIF(res_crit,1),1))'),
        "R29": ("weighted_ready", "IF(SUM(cr_w)=0,0,ROUND(100*SUM(cr_wready)/SUM(cr_w),1))"),
        "R30": ("blockers", "COUNTIF(res_blocked,1)"),
        "R31": ("deadline_risk", 'COUNTIF(res_dlrisk,"yes")'),
        "R32": ("tests_ready", 'COUNTIF(tp_ready,"yes")'),
        "R33": ("tests_scope", "SUM(tp_scope)"),
        "R34": ("findings_current", 'COUNTIF(cr_kind,"current")+SUM(Results!$I$5:$I$204)'),
        "R35": ("findings_p1", 'COUNTIF(cr_urgency,"P1")'),
    }
    db["Q4"] = "Metric"
    db["R4"] = "Value"
    for ref, (label, expr) in m.items():
        db[ref.replace("R", "Q")] = label
        db[ref] = f"={expr}"
    for col in "QR":
        db.column_dimensions[col].hidden = True

    def kpi(cell: str, value: str, label: str, fmt: str | None = None) -> None:
        c = db[cell]
        c.value = value
        c.font = Font(bold=True, size=22, color="1D2321")
        c.alignment = Alignment(horizontal="left")
        if fmt:
            c.number_format = fmt
        below = db.cell(row=c.row + 1, column=c.column, value=label)
        below.font = Font(color="5F6B67", size=10)
        below.alignment = Alignment(wrap_text=True, vertical="top")
        for rr in (c.row, c.row + 1):
            db.cell(row=rr, column=c.column).border = box
            db.cell(row=rr, column=c.column).fill = PatternFill("solid", fgColor="FFFFFF")

    db["B3"] = ('="Assessment date "&TEXT(assess_date,"yyyy-mm-dd")&"  |  "&COUNTIF(sys_id,"?*")&" systems  |  "'
                '&COUNTIF(cr_sys,"?*")&" crypto components  |  Threat: quantum computer assumed "&crqc_year'
                '&"  |  Profile: "&INDEX(prof_name,MATCH(Settings!$B$7,prof_key,0))&", key establishment by "'
                '&TEXT(dl_kex,"yyyy-mm-dd")&", complete by "&TEXT(dl_done,"yyyy-mm-dd")')
    for rr in (6, 9):
        db.row_dimensions[rr].height = 30
    kpi("B5", "=R5/100", "Quantum readiness (components)", "0.0%")
    kpi("C5", "=R28/100", "Critical systems ready (asymmetric crypto)", "0.0%")
    kpi("D5", "=R29/100", "Risk-weighted readiness (criticality x exposure x role)", "0.0%")
    kpi("E5", "=R6/100", "Quantum risk removed", "0.0%")
    kpi("F5", "=R30", "Critical blockers")
    kpi("G5", "=R8", "Systems at harvest-now-decrypt-later risk")
    kpi("B8", "=R14", "Crypto-agility score (0-100)", "0.0")
    kpi("C8", '="L"&R19&" "&R20', "Maturity level (1 Initial - 5 Agile)")
    db["C8"].font = Font(bold=True, size=18, color="1D2321")
    kpi("D8", "=R21", "Days to recover if a quantum computer arrived", '0" d"')
    kpi("E8", "=R31", "Systems whose migration estimate passes the deadline")
    kpi("F8", "=R26", "High-risk vendors")
    kpi("G8", "=R23/100", "Critical systems fixable within 72 h", "0%")
    db["B11"] = '="Next level: "&R27'
    db["B11"].font = Font(italic=True, color=ACCENT)
    db["B12"] = ('="Findings exploitable today: "&R34&"  |  Quantum transition P1: "&R35&"  |  Systems hit if RSA broke: "'
                 '&R25&" (recover in "&R22&" days)"')
    db["B12"].font = Font(color="5F6B67")

    # Roadmap progress table (B11..)
    db["B14"], db["B14"].font = "Roadmap progress", Font(bold=True, size=13)
    phase_rows = [
        ("0 Foundation", f'IF({comps}=0,0,1-SUMIFS(cr_unknown,cr_sys,"?*")/{comps})'),
        ("1 Quick wins", f'IF({comps}=0,0,1-SUMIFS(cr_broken,cr_sys,"?*")/{comps})'),
        ("2 Interim protection", ("IF(SUMPRODUCT((res_score>=21)*((sys_agility=\"low\")+(sys_agility=\"hardcoded\")+(sys_hw=\"no\")+(res_hndl=\"yes\")>0))=0,1,"
                                 "SUMPRODUCT((res_score>=21)*((sys_agility=\"low\")+(sys_agility=\"hardcoded\")+(sys_hw=\"no\")+(res_hndl=\"yes\")>0)*(sys_interim=\"yes\"))"
                                 "/SUMPRODUCT((res_score>=21)*((sys_agility=\"low\")+(sys_agility=\"hardcoded\")+(sys_hw=\"no\")+(res_hndl=\"yes\")>0)))")),
        ("3 Key establishment", ('IF(COUNTIF(cr_role,"key_exchange")+COUNTIF(cr_role,"protocol")=0,1,(SUMIFS(cr_ready,cr_role,"key_exchange")+SUMIFS(cr_ready,cr_role,"protocol"))'
                                '/(COUNTIF(cr_role,"key_exchange")+COUNTIF(cr_role,"protocol")))')),
        ("4 Data and agility", ('IF(COUNTIF(cr_role,"cipher")+COUNTIF(cr_role,"hash")+COUNTIF(cr_role,"mac")=0,1,(SUMIFS(cr_ready,cr_role,"cipher")+SUMIFS(cr_ready,cr_role,"hash")'
                               '+SUMIFS(cr_ready,cr_role,"mac"))/(COUNTIF(cr_role,"cipher")+COUNTIF(cr_role,"hash")+COUNTIF(cr_role,"mac")))')),
        ("5 Signatures and PKI", 'IF(COUNTIF(cr_role,"signature")=0,1,SUMIFS(cr_ready,cr_role,"signature")/COUNTIF(cr_role,"signature"))'),
    ]
    db["B15"], db["C15"] = "Phase", "Done"
    for c in ("B15", "C15"):
        db[c].font, db[c].fill = head_font, head_fill
    for i, (label, expr) in enumerate(phase_rows, 16):
        db[f"B{i}"] = label
        db[f"C{i}"] = f"=ROUND({expr},3)"
        db[f"C{i}"].number_format = "0%"
    db.conditional_formatting.add("C16:C21", DataBarRule(
        start_type="num", start_value=0, end_type="num", end_value=1, color="2A9D8F"))

    # Status counts (E12..)
    db["E15"], db["F15"] = "Crypto status", "Components"
    for c in ("E15", "F15"):
        db[c].font, db[c].fill = head_font, head_fill
    for i, s in enumerate(("broken", "vulnerable", "unknown", "hybrid", "resistant"), 16):
        db[f"E{i}"] = s
        db[f"F{i}"] = f'=COUNTIF(cr_status,"{s}")'
        db[f"E{i}"].fill = PatternFill("solid", fgColor=COLORS[s])

    # Top 10 risks (I11..)
    db["I14"], db["I14"].font = "Top 10 systems by risk", Font(bold=True, size=13)
    for j, h in enumerate(("System", "Score", "Priority", "Agility", "Days to replace", "Next step"), 9):
        c = db.cell(row=15, column=j, value=h)
        c.font, c.fill = head_font, head_fill
    for k in range(1, 11):
        r = 15 + k
        key = f"LARGE(res_rank,{k})"
        pos = f"MATCH({key},res_rank,0)"
        ok = f"{key}>=0"
        db[f"I{r}"] = f'=IF({ok},INDEX(res_name,{pos}),"")'
        db[f"J{r}"] = f'=IF({ok},INDEX(res_score,{pos}),"")'
        db[f"K{r}"] = f'=IF({ok},INDEX(res_prio,{pos}),"")'
        db[f"L{r}"] = f'=IF({ok},INDEX(res_agility,{pos}),"")'
        db[f"M{r}"] = f'=IF({ok},INDEX(res_days,{pos}),"")'
        db[f"N{r}"] = f'=IF({ok},INDEX(res_next,{pos}),"")'
    color_rules(db, "K16:K25")

    # Critical blockers (I28..)
    db["I28"], db["I28"].font = "Critical blockers (critical systems that cannot simply be switched)", Font(bold=True, size=13)
    for j, h in enumerate(("System", "Score", "Needed by", "Why it is blocked"), 9):
        c = db.cell(row=29, column=j, value=h)
        c.font, c.fill = head_font, head_fill
    db.merge_cells("L29:N29")
    for k in range(1, 11):
        r = 29 + k
        key = f"LARGE(res_brank,{k})"
        pos = f"MATCH({key},res_brank,0)"
        ok = f"{key}>=0"
        db[f"I{r}"] = f'=IF({ok},INDEX(res_name,{pos}),"")'
        db[f"J{r}"] = f'=IF({ok},INDEX(res_score,{pos}),"")'
        db[f"K{r}"] = f'=IF({ok},INDEX(res_needed,{pos}),"")'
        db[f"K{r}"].number_format = "yyyy-mm-dd"
        db[f"L{r}"] = f'=IF({ok},INDEX(res_blockers,{pos}),"")'
        db.merge_cells(f"L{r}:N{r}")
        db[f"L{r}"].alignment = Alignment(wrap_text=True, vertical="top")
        db.row_dimensions[r].height = 40
        for col in "IJK":
            db[f"{col}{r}"].alignment = Alignment(vertical="top", wrap_text=col == "I")

    # Charts
    bar = BarChart()
    bar.type, bar.style, bar.title = "bar", 10, "Roadmap progress"
    bar.add_data(Reference(db, min_col=3, min_row=15, max_row=21), titles_from_data=True)
    bar.set_categories(Reference(db, min_col=2, min_row=16, max_row=21))
    bar.y_axis.scaling.min, bar.y_axis.scaling.max = 0, 1
    bar.y_axis.number_format = "0%"
    bar.legend = None
    bar.height, bar.width = 7.5, 13
    db.add_chart(bar, "B25")
    dough = DoughnutChart()
    dough.title = "Crypto status"
    dough.add_data(Reference(db, min_col=6, min_row=15, max_row=20), titles_from_data=True)
    dough.set_categories(Reference(db, min_col=5, min_row=16, max_row=20))
    dough.height, dough.width = 7.5, 10
    from openpyxl.chart.series import DataPoint
    for idx, s in enumerate(("broken", "vulnerable", "unknown", "hybrid", "resistant")):
        pt = DataPoint(idx=idx)
        pt.graphicalProperties.solidFill = {"broken": "C0392B", "vulnerable": "D9822B", "unknown": "8A9490",
                                             "hybrid": "2A9D8F", "resistant": "2E7D4F"}[s]
        dough.series[0].dPt.append(pt)
    db.add_chart(dough, "E25")
    risk = BarChart()
    risk.type, risk.style, risk.title = "bar", 10, "Risk score, top 10"
    risk.add_data(Reference(db, min_col=10, min_row=15, max_row=25), titles_from_data=True)
    risk.set_categories(Reference(db, min_col=9, min_row=16, max_row=25))
    risk.y_axis.scaling.min, risk.y_axis.scaling.max = 0, 100
    risk.x_axis.scaling.orientation = "maxMin"
    risk.legend = None
    risk.height, risk.width = 10, 13
    risk.series[0].graphicalProperties.solidFill = "B42318"
    db.add_chart(risk, "I42")
    days = BarChart()
    days.type, days.style, days.title = "bar", 10, "Days to replace if broken, top 10 risks"
    days.add_data(Reference(db, min_col=13, min_row=15, max_row=25), titles_from_data=True)
    days.set_categories(Reference(db, min_col=9, min_row=16, max_row=25))
    days.x_axis.scaling.orientation = "maxMin"
    days.legend = None
    days.height, days.width = 9, 23.5
    days.series[0].graphicalProperties.solidFill = "B8A021"
    db.add_chart(days, "B42")

    # ---- Start here --------------------------------------------------------------------------------
    sh = wb.create_sheet("Start here", 0)
    sh.sheet_view.showGridLines = False
    sh.column_dimensions["B"].width = 110
    lines = [
        ("PQC-Compass assessment workbook", title_font),
        ("Fill in your systems and their algorithms; every result recalculates immediately. No macros.", None),
        ("", None),
        (("1. Settings: organization, assessment date and cycle, sector, regulatory profile, risk appetite and the quantum "
          "computer scenario (the threat estimate and the regulatory deadlines are separate inputs)."), Font(bold=True)),
        (("2. Vendors (optional): suppliers that carry crypto for your systems, their PQC roadmap (verified or not) and "
          "contract terms."), Font(bold=True)),
        ("3. Systems: one row per system with its business context (exposure, data lifetime, agility, criticality, owner).", Font(bold=True)),
        ("4. Crypto: one row per algorithm a system uses (protocol, key exchange, signature, cipher, hash, MAC).", Font(bold=True)),
        (("5. Read the Dashboard and Results sheets: three readiness measures (components, critical systems, risk-weighted), "
          "critical blockers, risk score, priority, next step, deadlines at risk, crypto-agility score and level, roadmap "
          "progress and how long it would take to recover if a quantum computer or an RSA break happened today."), Font(bold=True)),
        (("6. Test plan: record pre-switch test results in the Test columns of Systems; the Test plan sheet shows which "
          "tests apply to each system and whether it is ready to switch."), Font(bold=True)),
        ("", None),
        (("A vendor or hardware 'yes' to PQC counts in full only after it is verified (version, configuration, crypto "
          "module); mark it in 'PQC support verified' / 'Roadmap verified'."), None),
        (("White cells are input, grey cells are calculated. Unknown algorithm names show as 'unknown': add them on the "
         "Algorithms sheet with their status."), None),
        (("Risk levels follow NIST SP 800-30 (likelihood x impact) with FIPS 199 impact; algorithm status follows NIST IR "
          "8547 and FIPS 203/204/205. Optional FIPS 199 impact columns on Systems override the criticality default. "
          "For per-platform remediation steps, "
         "TLS scanning, CBOM import and the full report, run the PQC-Compass web app or CLI on the same data."), None),
        (("Planning numbers (days to replace: high 2, medium 10, low 60, hard-coded 180; hardware and vendor delays) are "
         "assumptions: replace them with times measured in your own exercises."), None),
    ]
    for i, (text, font) in enumerate(lines, 2):
        c = sh.cell(row=i, column=2, value=text)
        if font:
            c.font = font
        c.alignment = Alignment(wrap_text=True)

    # ---- Fill from an inventory ---------------------------------------------------------------------
    if inventory:
        for i, v in enumerate(inventory.vendors[:VENDOR_ROWS], FIRST):
            vals = ((v.name, v.pqc_roadmap, "yes" if v.verified else "no", v.pqc_available, v.agility_commitment,
                     v.support_until, v.contract_renewal) if v.assessed else (v.name,))  # not assessed: name only
            for col, val in zip("ABCDEFG", vals):
                if val is not None:
                    vd[f"{col}{i}"] = val
        crow = FIRST
        for i, a in enumerate(inventory.assets[:SYS_ROWS], FIRST):
            high_tls = sum(x.severity == "high" for x in a.tls_issues)
            vals = (a.id, a.name, a.type, a.owner or None, a.exposure, a.data_lifetime_years, a.crypto_agility, a.criticality,
                    a.platform, a.vendor, a.hardware_pqc_support, "yes" if a.tls and a.tls.source == "probe" else "no",
                    high_tls, "yes" if a.compensating_controls else "no", "yes" if a.pqc_support_verified else "no",
                    a.impact_confidentiality, a.impact_integrity, *(a.pqc_tests.get(k) for k in PQC_TESTS))
            for j, val in enumerate(vals, 1):
                if val is not None:
                    sy.cell(row=i, column=j, value=val)
            for c in a.components:
                if crow > c_last:
                    break
                cr[f"A{crow}"], cr[f"B{crow}"], cr[f"C{crow}"] = a.id, c.role.value, c.name
                crow += 1
    for ws in (sy, cr, vd):
        for row in ws.iter_rows(min_row=FIRST, max_row=FIRST + 3):
            for c in row:
                if c.fill is None or c.fill.fgColor.rgb in (None, "00000000"):
                    c.fill = input_fill

    wb.calculation.fullCalcOnLoad = True
    wb.active = 1  # Dashboard
    path = Path(path)
    wb.save(path)
    return path

