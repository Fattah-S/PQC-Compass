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
from ..core.inventory import AGILITY, ASSET_TYPES, CRITICALITY, EXPOSURES, HARDWARE_SUPPORT, PLATFORMS, Inventory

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
    return f"{sheet}!${col}${FIRST}:${col}${FIRST + rows - 1}"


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


def cycle_for(previous_dates: list[dt.date], today: dt.date) -> str:
    """Assessment-cycle label from earlier run dates (same 200-day rule as core/agility.py)."""
    earlier = sorted(d for d in previous_dates if d < today)
    if not earlier:
        return CYCLES[0]
    return CYCLES[1] if (today - earlier[-1]).days <= 200 else CYCLES[2]


def build_workbook(path: str | Path, inventory: Inventory | None = None, cycle: str = CYCLES[0],
                   crqc_year: int = 2035) -> Path:
    """Write the live assessment workbook; prefilled from ``inventory`` when given, blank otherwise."""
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
                 "G": ("platform", PLATFORMS), "H": ("yesno", YES_NO), "I": ("ynu", YES_NO_UNKNOWN), "J": ("cycle", CYCLES)}
    for col, (name, values) in list_cols.items():
        lists[f"{col}1"] = name
        for i, v in enumerate(values, 2):
            lists[f"{col}{i}"] = v
        wb.defined_names[f"list_{name}"] = DefinedName(f"list_{name}", attr_text=f"Lists!${col}$2:${col}${len(values) + 1}")
    lists.sheet_state = "hidden"

    # ---- Settings -----------------------------------------------------------------------------
    st = wb.create_sheet("Settings")
    st["A1"], st["A1"].font = "Settings", title_font
    settings = [("Organization", inventory.organization if inventory else "My organization"),
                ("Assessment date", inventory.assessment_date if inventory else "=TODAY()"),
                ("CRQC planning year (NIST IR 8547 disallows RSA/ECC after 2035)", crqc_year),
                ("Assessment cycle", cycle)]
    for i, (k, v) in enumerate(settings, 3):
        st.cell(row=i, column=1, value=k).font = Font(bold=True)
        c = st.cell(row=i, column=2, value=v)
        c.border = box
    st["B4"].number_format = "yyyy-mm-dd"
    validation(st, "=list_cycle", "B6")
    st.column_dimensions["A"].width = 62
    st.column_dimensions["B"].width = 40
    weights = [("Weights (from docs/methodology.md)", None), ("Data lifetime / Mosca", 0.40), ("Exposure", 0.25),
               ("Crypto-agility difficulty", 0.20), ("Criticality", 0.15), ("No forward secrecy", 0.15)]
    for i, (k, v) in enumerate(weights, 9):
        st.cell(row=i, column=1, value=k).font = Font(bold=v is None)
        if v is not None:
            st.cell(row=i, column=2, value=v)
    for name, ref in (("org_name", "$B$3"), ("assess_date", "$B$4"), ("crqc_year", "$B$5"), ("cycle", "$B$6"),
                      ("w_life", "$B$10"), ("w_exp", "$B$11"), ("w_agi", "$B$12"), ("w_crit", "$B$13"), ("w_pfs", "$B$14")):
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
    vd["A2"] = "One row per supplier whose product carries crypto for your systems. Link systems via the Vendor column."
    header(vd, [("Vendor", 28), ("PQC roadmap", 12), ("PQC available (date)", 14), ("Agility commitment in contract", 14),
                ("Support until", 14), ("Contract renewal", 14), ("Systems", 10), ("Rating", 10), ("Action", 70)], calc_from=7)
    v_last = FIRST + VENDOR_ROWS - 1
    for r in range(FIRST, v_last + 1):
        vd[f"G{r}"] = f'=IF(A{r}="","",COUNTIF({_rng("Systems", "J", SYS_ROWS)},A{r}))'
        vd[f"H{r}"] = (f'=IF(A{r}="","",IF(OR(B{r}="no",AND(C{r}<>"",C{r}>DATE(2029,12,31))),"high",'
                       f'IF(OR(B{r}<>"yes",D{r}<>"yes",C{r}="",AND(E{r}<>"",E{r}<DATE(2029,12,31))),"medium","low")))')
        vd[f"I{r}"] = (f'=IF(A{r}="","",IF(B{r}="no","No PQC roadmap: escalate; select a replacement if no plan by renewal.",'
                       f'IF(B{r}<>"yes","Ask for the PQC roadmap and a delivery date.",IF(C{r}="","Get a committed PQC delivery date.",'
                       f'IF(D{r}<>"yes","At renewal add clauses: PQC by a date, algorithms changeable by configuration, CBOM per release.",'
                       f'"Roadmap and agility commitment in place.")))))')
        for col in "GHI":
            vd[f"{col}{r}"].fill = calc_fill
        for col in "CEF":
            vd[f"{col}{r}"].number_format = "yyyy-mm-dd"
    validation(vd, "=list_ynu", f"B{FIRST}:B{v_last}")
    validation(vd, "=list_ynu", f"D{FIRST}:D{v_last}")
    color_rules(vd, f"H{FIRST}:H{v_last}", {"high": COLORS["critical"], "medium": COLORS["medium"], "low": COLORS["low"]})
    wb.defined_names["vend_name"] = DefinedName("vend_name", attr_text=_rng("Vendors", "A", VENDOR_ROWS))
    wb.defined_names["vend_roadmap"] = DefinedName("vend_roadmap", attr_text=_rng("Vendors", "B", VENDOR_ROWS))

    # ---- Systems (input) -------------------------------------------------------------------------
    sy = wb.create_sheet("Systems")
    sy["A1"], sy["A1"].font = "Systems: one row per system", title_font
    sy["A2"] = ("Fill the white columns; use the dropdowns. Then list each system's algorithms on the Crypto sheet. "
                "Results appear on Results and Dashboard.")
    sys_cols = [("System ID", 20), ("Name", 30), ("Type", 15), ("Owner", 20), ("Exposure", 11), ("Data lifetime (years)", 10),
                ("Crypto agility", 11), ("Criticality", 11), ("Platform", 12), ("Vendor", 22), ("Hardware PQC support", 11),
                ("Measured by scanner", 10), ("High-severity TLS issues", 10), ("Interim controls applied", 10)]
    header(sy, sys_cols)
    s_last = FIRST + SYS_ROWS - 1
    for col, lst in (("C", "type"), ("E", "exposure"), ("G", "agility"), ("H", "criticality"), ("I", "platform"),
                     ("K", "hardware"), ("L", "yesno"), ("N", "yesno")):
        validation(sy, f"=list_{lst}", f"{col}{FIRST}:{col}{s_last}")
    validation(sy, "=vend_name", f"J{FIRST}:J{s_last}", strict=False)
    for name, col in (("sys_id", "A"), ("sys_name", "B"), ("sys_type", "C"), ("sys_owner", "D"), ("sys_exposure", "E"),
                      ("sys_life", "F"), ("sys_agility", "G"), ("sys_crit", "H"), ("sys_platform", "I"), ("sys_vendor", "J"),
                      ("sys_hw", "K"), ("sys_scanned", "L"), ("sys_tlshigh", "M"), ("sys_interim", "N")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Systems", col, SYS_ROWS))

    # ---- Crypto (input + per-component calculations) ------------------------------------------------
    cr = wb.create_sheet("Crypto")
    cr["A1"], cr["A1"].font = "Crypto: one row per algorithm a system uses", title_font
    cr["A2"] = ("Pick the system, the role and the algorithm (dropdown from the Algorithms sheet; other names are allowed "
                "and show as 'unknown' until you add them there). Grey columns are calculated.")
    header(cr, [("System ID", 20), ("Role", 14), ("Algorithm", 32), ("Status", 12), ("Family", 14), ("Ready", 7),
                ("Vulnerability", 9), ("Confidentiality exposed", 9), ("No forward secrecy", 9), ("Broken", 7),
                ("PQC in use", 7), ("Protocol negotiates PQC", 9), ("Unknown", 8), ("Hybrid / ML-KEM deployed", 9),
                ("Hit if quantum computer", 9), ("Hit if RSA broken", 9), ("Recommendation", 80)], calc_from=4)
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
        for col in "DEFGHIJKLMNOPQ":
            cr[f"{col}{r}"].fill = calc_fill
    color_rules(cr, f"D{FIRST}:D{c_last}")
    for name, col in (("cr_sys", "A"), ("cr_role", "B"), ("cr_status", "D"), ("cr_family", "E"), ("cr_ready", "F"), ("cr_v", "G"),
                      ("cr_conf", "H"), ("cr_nopfs", "I"), ("cr_broken", "J"), ("cr_pqc", "K"), ("cr_neg", "L"),
                      ("cr_unknown", "M"), ("cr_hybrid", "N"), ("cr_crqc", "O"), ("cr_rsa", "P")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Crypto", col, CRYPTO_ROWS))

    # ---- Results (per system) ------------------------------------------------------------------------
    rs = wb.create_sheet("Results")
    rs["A1"], rs["A1"].font = "Results per system (all calculated)", title_font
    rs["A2"] = "Score = 100 x vulnerability x MIN(1, weighted context). Sort or filter freely; do not type here."
    res_cols = [("System ID", 20), ("Name", 28), ("Components", 9), ("Vulnerability", 9), ("Data lifetime factor", 9),
                ("Exposure factor", 8), ("Agility factor", 8), ("Criticality factor", 8), ("No forward secrecy", 8),
                ("Risk score", 9), ("Priority", 10), ("Readiness %", 9), ("HNDL at risk", 8), ("Next step", 34),
                ("Configurability", 9), ("PQC capability", 9), ("Negotiation", 9), ("Hygiene", 8), ("Visibility", 8),
                ("Agility score", 9), ("Days to replace if broken", 9), ("Hit if quantum computer", 8), ("Hit if RSA broken", 8),
                ("Owner team", 18), ("Team days (quantum)", 9), ("Team days (RSA)", 9), ("Rank key", 6), ("Context", 8)]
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
        rs[f"D{r}"] = f(f"IF(C{r}=0,0,_xlfn.MAXIFS(cr_v,cr_sys,A{r}))")
        rs[f"E{r}"] = f(f"MIN(1,({S('F')}+{mig})/{horizon})")
        rs[f"F{r}"] = f(f'IF({S("E")}="internet",1,IF({S("E")}="partner",0.7,IF({S("E")}="internal",0.4,0.15)))')
        rs[f"G{r}"] = f(f'IF({S("G")}="high",0.2,IF({S("G")}="medium",0.5,IF({S("G")}="low",0.8,1)))')
        rs[f"H{r}"] = f(f'IF({S("H")}="high",1,IF({S("H")}="medium",0.6,0.3))')
        session = "OR(" + ",".join(f'{S("C")}="{t}"' for t in SESSION_TYPES) + ")"
        rs[f"I{r}"] = f(f"IF(AND({session},COUNTIFS(cr_sys,A{r},cr_nopfs,1)>0),1,0)")
        rs[f"AB{r}"] = f(f"MIN(1,w_life*E{r}+w_exp*F{r}+w_agi*G{r}+w_crit*H{r}+w_pfs*I{r})")
        rs[f"J{r}"] = f(f"ROUND(100*D{r}*AB{r},1)")
        rs[f"K{r}"] = f(f'IF(J{r}>=70,"critical",IF(J{r}>=50,"high",IF(J{r}>=30,"medium",IF(J{r}>0,"low","none"))))')
        rs[f"L{r}"] = f(f"IF(C{r}=0,0,ROUND(100*SUMIFS(cr_ready,cr_sys,A{r})/C{r},1))")
        rs[f"M{r}"] = f(f'IF(AND(COUNTIFS(cr_sys,A{r},cr_conf,1)>0,{S("F")}+{mig}>{horizon}),"yes","no")')
        interim = f'AND(J{r}>=30,OR({S("G")}="low",{S("G")}="hardcoded",{S("K")}="no",M{r}="yes"))'
        rs[f"N{r}"] = f(
            f'IF(C{r}=0,"Add its algorithms on the Crypto sheet",IF(COUNTIFS(cr_sys,A{r},cr_broken,1)>0,"Quick win: remove broken crypto",'
            f'IF(AND({interim},{S("N")}<>"yes"),"Interim protection: isolate / tunnel now",'
            f'IF(COUNTIFS(cr_sys,A{r},cr_conf,1)>0,"Key establishment: hybrid ML-KEM",'
            f'IF(COUNTIFS(cr_sys,A{r},cr_role,"signature",cr_ready,0)>0,"Signatures and PKI: ML-DSA",'
            f'IF(L{r}<100,"Data and agility: review remaining crypto","Quantum-ready"))))))')
        rs[f"O{r}"] = f(f'IF({S("G")}="high",1,IF({S("G")}="medium",0.6,IF({S("G")}="low",0.3,0)))')
        hw = f'IF({S("K")}="yes",1,IF({S("K")}="update",0.6,IF({S("K")}="unknown",0.3,0)))'
        vroad = f'IFERROR(INDEX(vend_roadmap,MATCH({S("J")},vend_name,0)),"")'
        rs[f"P{r}"] = f(f'IF(COUNTIFS(cr_sys,A{r},cr_pqc,1)>0,1,IF({S("K")}<>"",{hw},'
                        f'IF({vroad}="yes",0.7,IF({vroad}="no",0.2,0.5))))')
        protos = f'COUNTIFS(cr_sys,A{r},cr_role,"protocol")'
        rs[f"Q{r}"] = f(f"IF({protos}=0,0.5,COUNTIFS(cr_sys,A{r},cr_neg,1)/{protos})")
        rs[f"R{r}"] = f(f'IF(COUNTIFS(cr_sys,A{r},cr_broken,1)>0,0,IF(N({S("M")})>0,0.5,1))')
        typed = "OR(" + ",".join(f'{S("C")}="{t}"' for t in ("database", "storage", "pki", "code_signing")) + ")"
        rs[f"S{r}"] = f(f'((0.4*({S("D")}<>"")+0.3*OR({S("I")}<>"",{typed})+0.3*({S("L")}="yes"))'
                        f'*IF(COUNTIFS(cr_sys,A{r},cr_unknown,1)>0,0.5,1))')
        rs[f"T{r}"] = f(f"ROUND(100*(0.35*O{r}+0.25*P{r}+0.15*Q{r}+0.15*R{r}+0.1*S{r}),1)")
        vadd = (f'IF({S("J")}="",0,IF({vroad}="no",120,IF({vroad}="yes",0,30)))')
        hadd = f'IF({S("K")}="no",180,IF(OR({S("K")}="update",{S("K")}="unknown"),30,0))'
        rs[f"U{r}"] = f(f'IF({S("G")}="high",2,IF({S("G")}="medium",10,IF({S("G")}="low",60,180)))+{hadd}+{vadd}')
        rs[f"V{r}"] = f(f"IF(COUNTIFS(cr_sys,A{r},cr_crqc,1)>0,1,0)")
        rs[f"W{r}"] = f(f"IF(COUNTIFS(cr_sys,A{r},cr_rsa,1)>0,1,0)")
        rs[f"X{r}"] = f(f'IF({S("D")}="","unassigned",{S("D")})')
        rs[f"Y{r}"] = f(f"SUMIFS(res_days,res_owner,X{r},res_crqc,1)")
        rs[f"Z{r}"] = f(f"SUMIFS(res_days,res_owner,X{r},res_rsa,1)")
        rs[f"AA{r}"] = f'=IF({blank},-1,J{r}+(10000-ROW())/100000000)'
        for col in range(1, len(res_cols) + 1):
            rs.cell(row=r, column=col).fill = calc_fill
    for name, col in (("res_id", "A"), ("res_name", "B"), ("res_comps", "C"), ("res_score", "J"), ("res_prio", "K"),
                      ("res_ready", "L"), ("res_hndl", "M"), ("res_agility", "T"), ("res_days", "U"), ("res_crqc", "V"),
                      ("res_rsa", "W"), ("res_owner", "X"), ("res_team_q", "Y"), ("res_team_r", "Z"), ("res_rank", "AA"),
                      ("res_ctx", "AB"), ("res_next", "N")):
        wb.defined_names[name] = DefinedName(name, attr_text=_rng("Results", col, SYS_ROWS))
    color_rules(rs, f"K{FIRST}:K{s_last}")
    rs.auto_filter.ref = f"A{FIRST - 1}:AB{s_last}"
    rs.column_dimensions["AA"].hidden = True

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
        "R6": ("risk_removed", 'IF(SUMPRODUCT((res_comps>0)*N(+res_ctx))=0,100,ROUND(100*(1-SUM(res_score)/(100*SUMPRODUCT((res_comps>0)*N(+res_ctx)))),1))'),
        "R7": ("sys_ready", f'IF({systems}=0,0,ROUND(100*COUNTIFS(res_ready,100,res_comps,">0")/{systems},1))'),
        "R8": ("hndl", 'COUNTIF(res_hndl,"yes")'),
        "R9": ("ag_systems", (f'IF({systems}=0,0,SUMPRODUCT(N(+res_agility),(sys_crit="high")*1+(sys_crit="medium")*0.6+(sys_crit="low")*0.3)'
                             f'/SUMPRODUCT((sys_id<>"")*((sys_crit="high")*1+(sys_crit="medium")*0.6+(sys_crit="low")*0.3)))')),
        "R10": ("cadence", 'IF(cycle="Repeat, previous within about 6 months",1,IF(cycle="Repeat, previous older than 6 months",0.5,0.3))'),
        "R11": ("discovery", ('IF(SUMPRODUCT((sys_type="tls_endpoint")+(sys_type="vpn")+(sys_type="email")+(sys_type="application"))=0,0.5,'
                             '(SUMPRODUCT(((sys_type="tls_endpoint")+(sys_type="vpn")+(sys_type="email")+(sys_type="application"))*(sys_scanned="yes"))'
                             '/SUMPRODUCT((sys_type="tls_endpoint")+(sys_type="vpn")+(sys_type="email")+(sys_type="application"))))')),
        "R12": ("known", f'IF({comps}=0,0,1-SUMIFS(cr_unknown,cr_sys,"?*")/{comps})'),
        "R13": ("recover", ('IF(SUMPRODUCT((res_crqc=1)*((sys_crit="high")+(sys_crit="medium")*0.6+(sys_crit="low")*0.3))=0,1,'
                           'ROUND(SUMPRODUCT((res_crqc=1)*((sys_crit="high")+(sys_crit="medium")*0.6+(sys_crit="low")*0.3)*'
                           '((N(+res_days)<=3)*1+(N(+res_days)>3)*(N(+res_days)<=30)*0.75+(N(+res_days)>30)*(N(+res_days)<=90)*0.4+'
                           '(N(+res_days)>90)*(N(+res_days)<=180)*0.1))/SUMPRODUCT((res_crqc=1)*((sys_crit="high")+(sys_crit="medium")*0.6+(sys_crit="low")*0.3)),3))')),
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
        "R26": ("vend_high", 'COUNTIF(Vendors!$H$5:$H$54,"high")'),
        "R27": ("next_hint", ('IF(R19=1,"Give every system an owner and resolve unknown algorithms.",IF(R19=2,"Raise the agility score to 40+ (fix broken algorithms, document platforms).",'
                             'IF(R19=3,"Deploy hybrid ML-KEM on at least one priority system and reach 60+.",IF(R19=4,"Re-assess regularly, remove hard-coded crypto from critical systems, reach 80+.",'
                             '"Highest level reached: keep re-assessing."))))')),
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

    db.row_dimensions[6].height = 30
    kpi("B5", '=R5/100', "Quantum readiness (components)", "0.0%")
    kpi("C5", "=R14", "Crypto-agility score (0-100)", "0.0")
    kpi("D5", '="L"&R19&" "&R20', "Maturity level (1 Initial - 5 Agile)")
    db["D5"].font = Font(bold=True, size=18, color="1D2321")
    kpi("E5", "=R6/100", "Quantum risk removed", "0.0%")
    kpi("F5", "=R8", "Systems at harvest-now-decrypt-later risk")
    kpi("G5", "=R21", "Days to recover if a quantum computer arrived", '0" d"')
    db["B8"] = '="Next level: "&R27'
    db["B8"].font = Font(italic=True, color=ACCENT)
    db["B9"] = '="Critical systems fixable within 72 h: "&R23&"%  |  Systems hit if RSA broke: "&R25&" (recover in "&R22&" days)  |  High-risk vendors: "&R26'
    db["B9"].font = Font(color="5F6B67")

    # Roadmap progress table (B11..)
    db["B11"], db["B11"].font = "Roadmap progress", Font(bold=True, size=13)
    phase_rows = [
        ("0 Foundation", f'IF({comps}=0,0,1-SUMIFS(cr_unknown,cr_sys,"?*")/{comps})'),
        ("1 Quick wins", f'IF({comps}=0,0,1-SUMIFS(cr_broken,cr_sys,"?*")/{comps})'),
        ("2 Interim protection", ("IF(SUMPRODUCT((res_score>=30)*((sys_agility=\"low\")+(sys_agility=\"hardcoded\")+(sys_hw=\"no\")+(res_hndl=\"yes\")>0))=0,1,"
                                 "SUMPRODUCT((res_score>=30)*((sys_agility=\"low\")+(sys_agility=\"hardcoded\")+(sys_hw=\"no\")+(res_hndl=\"yes\")>0)*(sys_interim=\"yes\"))"
                                 "/SUMPRODUCT((res_score>=30)*((sys_agility=\"low\")+(sys_agility=\"hardcoded\")+(sys_hw=\"no\")+(res_hndl=\"yes\")>0)))")),
        ("3 Key establishment", ('IF(COUNTIF(cr_role,"key_exchange")+COUNTIF(cr_role,"protocol")=0,1,(SUMIFS(cr_ready,cr_role,"key_exchange")+SUMIFS(cr_ready,cr_role,"protocol"))'
                                '/(COUNTIF(cr_role,"key_exchange")+COUNTIF(cr_role,"protocol")))')),
        ("4 Data and agility", ('IF(COUNTIF(cr_role,"cipher")+COUNTIF(cr_role,"hash")+COUNTIF(cr_role,"mac")=0,1,(SUMIFS(cr_ready,cr_role,"cipher")+SUMIFS(cr_ready,cr_role,"hash")'
                               '+SUMIFS(cr_ready,cr_role,"mac"))/(COUNTIF(cr_role,"cipher")+COUNTIF(cr_role,"hash")+COUNTIF(cr_role,"mac")))')),
        ("5 Signatures and PKI", 'IF(COUNTIF(cr_role,"signature")=0,1,SUMIFS(cr_ready,cr_role,"signature")/COUNTIF(cr_role,"signature"))'),
    ]
    db["B12"], db["C12"] = "Phase", "Done"
    for c in ("B12", "C12"):
        db[c].font, db[c].fill = head_font, head_fill
    for i, (label, expr) in enumerate(phase_rows, 13):
        db[f"B{i}"] = label
        db[f"C{i}"] = f"=ROUND({expr},3)"
        db[f"C{i}"].number_format = "0%"
    db.conditional_formatting.add("C13:C18", DataBarRule(
        start_type="num", start_value=0, end_type="num", end_value=1, color="2A9D8F"))

    # Status counts (E12..)
    db["E12"], db["F12"] = "Crypto status", "Components"
    for c in ("E12", "F12"):
        db[c].font, db[c].fill = head_font, head_fill
    for i, s in enumerate(("broken", "vulnerable", "unknown", "hybrid", "resistant"), 13):
        db[f"E{i}"] = s
        db[f"F{i}"] = f'=COUNTIF(cr_status,"{s}")'
        db[f"E{i}"].fill = PatternFill("solid", fgColor=COLORS[s])

    # Top 10 risks (I11..)
    db["I11"], db["I11"].font = "Top 10 systems by risk", Font(bold=True, size=13)
    for j, h in enumerate(("System", "Score", "Priority", "Agility", "Days to replace", "Next step"), 9):
        c = db.cell(row=12, column=j, value=h)
        c.font, c.fill = head_font, head_fill
    for k in range(1, 11):
        r = 12 + k
        key = f"LARGE(res_rank,{k})"
        pos = f"MATCH({key},res_rank,0)"
        ok = f"{key}>=0"
        db[f"I{r}"] = f'=IF({ok},INDEX(res_name,{pos}),"")'
        db[f"J{r}"] = f'=IF({ok},INDEX(res_score,{pos}),"")'
        db[f"K{r}"] = f'=IF({ok},INDEX(res_prio,{pos}),"")'
        db[f"L{r}"] = f'=IF({ok},INDEX(res_agility,{pos}),"")'
        db[f"M{r}"] = f'=IF({ok},INDEX(res_days,{pos}),"")'
        db[f"N{r}"] = f'=IF({ok},INDEX(res_next,{pos}),"")'
    color_rules(db, "K13:K22")

    # Charts
    bar = BarChart()
    bar.type, bar.style, bar.title = "bar", 10, "Roadmap progress"
    bar.add_data(Reference(db, min_col=3, min_row=12, max_row=18), titles_from_data=True)
    bar.set_categories(Reference(db, min_col=2, min_row=13, max_row=18))
    bar.y_axis.scaling.min, bar.y_axis.scaling.max = 0, 1
    bar.y_axis.number_format = "0%"
    bar.legend = None
    bar.height, bar.width = 7.5, 13
    db.add_chart(bar, "B22")
    dough = DoughnutChart()
    dough.title = "Crypto status"
    dough.add_data(Reference(db, min_col=6, min_row=12, max_row=17), titles_from_data=True)
    dough.set_categories(Reference(db, min_col=5, min_row=13, max_row=17))
    dough.height, dough.width = 7.5, 10
    from openpyxl.chart.series import DataPoint
    for idx, s in enumerate(("broken", "vulnerable", "unknown", "hybrid", "resistant")):
        pt = DataPoint(idx=idx)
        pt.graphicalProperties.solidFill = {"broken": "C0392B", "vulnerable": "D9822B", "unknown": "8A9490",
                                             "hybrid": "2A9D8F", "resistant": "2E7D4F"}[s]
        dough.series[0].dPt.append(pt)
    db.add_chart(dough, "E22")
    risk = BarChart()
    risk.type, risk.style, risk.title = "bar", 10, "Risk score, top 10"
    risk.add_data(Reference(db, min_col=10, min_row=12, max_row=22), titles_from_data=True)
    risk.set_categories(Reference(db, min_col=9, min_row=13, max_row=22))
    risk.y_axis.scaling.min, risk.y_axis.scaling.max = 0, 100
    risk.x_axis.scaling.orientation = "maxMin"
    risk.legend = None
    risk.height, risk.width = 10, 13
    risk.series[0].graphicalProperties.solidFill = "B42318"
    db.add_chart(risk, "I26")
    days = BarChart()
    days.type, days.style, days.title = "bar", 10, "Days to replace if broken, top 10 risks"
    days.add_data(Reference(db, min_col=13, min_row=12, max_row=22), titles_from_data=True)
    days.set_categories(Reference(db, min_col=9, min_row=13, max_row=22))
    days.x_axis.scaling.orientation = "maxMin"
    days.legend = None
    days.height, days.width = 9, 23.5
    days.series[0].graphicalProperties.solidFill = "B8A021"
    db.add_chart(days, "B39")

    # ---- Start here --------------------------------------------------------------------------------
    sh = wb.create_sheet("Start here", 0)
    sh.sheet_view.showGridLines = False
    sh.column_dimensions["B"].width = 110
    lines = [
        ("PQC-Compass assessment workbook", title_font),
        ("Fill in your systems and their algorithms; every result recalculates immediately. No macros.", None),
        ("", None),
        ("1. Settings: organization name, assessment date, assessment cycle.", Font(bold=True)),
        ("2. Vendors (optional): suppliers that carry crypto for your systems, their PQC roadmap and contract terms.", Font(bold=True)),
        ("3. Systems: one row per system with its business context (exposure, data lifetime, agility, criticality, owner).", Font(bold=True)),
        ("4. Crypto: one row per algorithm a system uses (protocol, key exchange, signature, cipher, hash, MAC).", Font(bold=True)),
        ("5. Read the Dashboard and Results sheets: risk score, priority, next step, crypto-agility score and maturity level,", Font(bold=True)),
        ("   roadmap progress and how long it would take to recover if a quantum computer or an RSA break happened today.", Font(bold=True)),
        ("", None),
        (("White cells are input, grey cells are calculated. Unknown algorithm names show as 'unknown': add them on the "
         "Algorithms sheet with their status."), None),
        (("Scores follow the PQC-Compass methodology (NIST IR 8547, FIPS 203/204/205). For per-platform remediation steps, "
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
            for col, val in zip("ABCDEF", (v.name, v.pqc_roadmap if v.assessed else "unknown", v.pqc_available,
                                         v.agility_commitment if v.assessed else "unknown", v.support_until,
                                         v.contract_renewal)):
                if val is not None:
                    vd[f"{col}{i}"] = val
        crow = FIRST
        for i, a in enumerate(inventory.assets[:SYS_ROWS], FIRST):
            high_tls = sum(x.severity == "high" for x in a.tls_issues)
            vals = (a.id, a.name, a.type, a.owner or None, a.exposure, a.data_lifetime_years, a.crypto_agility, a.criticality,
                    a.platform, a.vendor, a.hardware_pqc_support, "yes" if a.tls and a.tls.source == "probe" else "no",
                    high_tls, "yes" if a.compensating_controls else "no")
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

