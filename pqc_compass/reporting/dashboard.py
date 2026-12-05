"""Self-contained HTML readiness dashboard (no external assets: works offline)."""

from __future__ import annotations

from html import escape
from pathlib import Path

from .. import __version__
from ..core.agility import LEVELS
from ..core.risk_engine import Assessment
from ..core.roadmap_gen import Phase

STATUS_ORDER = ["broken", "vulnerable", "unknown", "hybrid", "resistant"]
STATUS_LABEL = {"broken": "Broken today", "vulnerable": "Quantum-vulnerable", "unknown": "Unknown",
                "hybrid": "Hybrid PQC", "resistant": "Quantum-resistant"}

CSS = """
:root{--bg:#f7f7f5;--card:#fff;--ink:#1d2321;--muted:#5f6b67;--line:#e3e6e4;
--broken:#c0392b;--vulnerable:#d9822b;--unknown:#8a9490;--hybrid:#2a9d8f;--resistant:#2e7d4f;
--critical:#b42318;--high:#d9822b;--medium:#b8a021;--low:#5f8f6f;--none:#8a9490;--accent:#1f5f8b}
@media (prefers-color-scheme:dark){:root{--bg:#111514;--card:#1a201e;--ink:#e8ecea;--muted:#9aa5a1;--line:#2b3330;
--accent:#6fb3e0}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:26px;margin:0}h2{font-size:18px;margin:32px 0 12px}
.sub{color:var(--muted);margin:4px 0 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:20px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px}
.kpi .v{font-size:32px;font-weight:650;font-variant-numeric:tabular-nums}.kpi .l{color:var(--muted);font-size:13px}
.bar{display:flex;height:14px;border-radius:7px;overflow:hidden;background:var(--line)}
.bar span{display:block;height:100%}
.legend{display:flex;flex-wrap:wrap;gap:14px;margin-top:10px;font-size:13px;color:var(--muted)}
.dot{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:6px;vertical-align:middle}
.phase{display:grid;grid-template-columns:minmax(0,1fr) 120px;gap:6px 16px;padding:12px 0;border-top:1px solid var(--line)}
.phase:first-child{border-top:0}.phase .t{font-weight:600}.phase .m{color:var(--muted);font-size:13px}
.prog{height:8px;border-radius:4px;background:var(--line);overflow:hidden;grid-column:1/-1}
.prog span{display:block;height:100%;background:var(--accent)}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase;letter-spacing:.03em}
td.n{font-variant-numeric:tabular-nums;text-align:right}
.badge{display:inline-block;padding:1px 8px;border-radius:10px;font-size:12px;font-weight:600;color:#fff}
.chip{display:inline-block;margin:2px 4px 2px 0;padding:0 6px;border-radius:4px;font-size:12px;border:1px solid}
svg text{fill:var(--muted);font-size:11px}
footer{margin-top:40px;color:var(--muted);font-size:12px}
.agl{display:flex;gap:24px;align-items:flex-start;flex-wrap:wrap}.big{font-size:44px;font-weight:700;line-height:1}
.big small{font-size:16px;color:var(--muted);font-weight:500}
.ladder{display:grid;grid-template-columns:repeat(5,1fr);gap:4px}
.lvl{padding:6px 8px;border-radius:6px;background:var(--line);font-size:12px;color:var(--muted)}
.note{border-left:3px solid var(--medium);padding:6px 10px;background:var(--bg);margin:10px 0}
.lvl b{display:block;font-size:15px}.lvl.on{background:var(--accent);color:#fff}.lvl.cur{outline:2px solid var(--ink)}
"""


def _kpi(value: str, label: str) -> str:
    return f'<div class="card kpi"><div class="v">{escape(value)}</div><div class="l">{escape(label)}</div></div>'


def _status_bar(counts: dict[str, int]) -> str:
    total = sum(counts.values()) or 1
    segs = "".join(
        f'<span style="width:{100 * counts.get(s, 0) / total:.2f}%;background:var(--{s})" '
        f'title="{STATUS_LABEL[s]}: {counts.get(s, 0)}"></span>' for s in STATUS_ORDER)
    legend = "".join(f'<span><i class="dot" style="background:var(--{s})"></i>{STATUS_LABEL[s]} · {counts.get(s, 0)}</span>'
                     for s in STATUS_ORDER)
    return f'<div class="bar">{segs}</div><div class="legend">{legend}</div>'


def _trend(history: list[dict]) -> str:
    if len(history) < 2:
        return ('<p class="sub">Re-run the assessment after changes (with the same <code>--history</code> file) '
                'to see readiness trend over time.</p>')
    w, h, pad = 640, 180, 30
    n = len(history)
    xs = [pad + i * (w - 2 * pad) / (n - 1) for i in range(n)]

    def line(key: str, color: str) -> str:
        pts = " ".join(f"{x:.1f},{h - pad - (h - 2 * pad) * float(e.get(key, 0)) / 100:.1f}" for x, e in zip(xs, history))
        dots = "".join(f'<circle cx="{x:.1f}" cy="{h - pad - (h - 2 * pad) * float(e.get(key, 0)) / 100:.1f}" r="3.5" '
                       f'fill="{color}"><title>{escape(e["assessment_date"])}: {e.get(key)}%</title></circle>'
                       for x, e in zip(xs, history))
        return f'<polyline points="{pts}" fill="none" stroke="{color}" stroke-width="2.5"/>{dots}'

    grid = "".join(f'<line x1="{pad}" x2="{w - pad}" y1="{h - pad - (h - 2 * pad) * v / 100}" '
                   f'y2="{h - pad - (h - 2 * pad) * v / 100}" stroke="var(--line)"/>'
                   f'<text x="2" y="{h - pad - (h - 2 * pad) * v / 100 + 4}">{v}%</text>' for v in (0, 50, 100))
    anchors = ["start"] + ["middle"] * (n - 2) + ["end"]
    labels = "".join(f'<text x="{x - 8 if a == "end" else x:.1f}" y="{h - 8}" text-anchor="{a}">{escape(e["assessment_date"])}</text>'
                     for x, e, a in zip(xs, history, anchors))
    return (f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="Readiness trend">{grid}{labels}'
            f'{line("risk_reduction_pct", "var(--hybrid)")}{line("readiness_pct", "var(--accent)")}'
            f'{line("agility_score", "var(--medium)") if all("agility_score" in e for e in history) else ""}</svg>'
            '<div class="legend"><span><i class="dot" style="background:var(--accent)"></i>Readiness %</span>'
            '<span><i class="dot" style="background:var(--hybrid)"></i>Risk removed %</span>'
            '<span><i class="dot" style="background:var(--medium)"></i>Crypto-agility score</span></div>')


def _agility(ag) -> str:
    if ag is None:
        return ""
    ladder = "".join(
        f'<div class="lvl{" on" if n <= ag.level else ""}{" cur" if n == ag.level else ""}" title="{escape(m)}">'
        f'<b>{n}</b><span>{escape(nm)}</span></div>' for n, (nm, m) in LEVELS.items())
    blockers = "".join(f"<li>{escape(b)} <span class=\"sub\">({c} system(s))</span></li>" for b, c in ag.top_blockers[:5])
    nxt = f'<p><strong>Next level:</strong> {escape(ag.next_level)}</p>' if ag.next_level else "<p>Highest level reached.</p>"
    return (f'<h2>Crypto-agility: the end goal</h2><div class="card"><div class="agl"><div><div class="big">{ag.score}'
            f'<small>/100</small></div><div class="sub">Level {ag.level}: {escape(ag.level_name)}</div></div>'
            f'<div style="flex:1"><div class="ladder">{ladder}</div><p class="sub">{escape(ag.level_meaning)}</p>{nxt}</div></div>'
            f'{"<p><strong>Top blockers</strong></p><ul>" + blockers + "</ul>" if blockers else ""}'
            + "".join(f'<p class="note">{escape(n)}</p>' for n in getattr(ag, "notes", []))
            + (f'<p class="sub">PQC families in use by hard problem: '
               f'{escape(", ".join(f"{k} {v}" for k, v in ag.pqc_bases.items()))}</p>' if getattr(ag, "pqc_bases", None) else "")
            + '</div>')


def _break_section(sims, vendors, sim_link=None) -> str:
    html = ""
    if sims:
        def title(k, s):
            t = escape(s.scenario.title)
            return f'<a href="{escape(sim_link(k))}">{t}</a>' if sim_link else t

        rows = "".join(
            f'<tr><td>{title(k, s)}</td><td class="n">{len(s.broken)}</td>'
            f'<td class="n">{s.time_to_recover_days} days</td><td class="n">{s.critical_in_72h_pct}%</td>'
            f'<td>{escape(", ".join(x.asset_id for x in s.broken if x.hardcoded)) or "-"}</td></tr>'
            for k, s in sims.items())
        html += ('<h2>Prepare for the break</h2><div class="card tw"><p class="sub">If an algorithm broke today: '
                 'systems hit, estimated time to recover (busiest owner team), and critical systems fixed within 72 hours. '
                 'Planning assumptions; replace them with times measured in tabletop exercises.</p><table><thead><tr>'
                 '<th>Scenario</th><th>Systems hit</th><th>Time to recover</th><th>Critical in 72 h</th>'
                 f'<th>Would fail (hard-coded)</th></tr></thead><tbody>{rows}</tbody></table></div>')
    if vendors:
        rows = "".join(
            f'<tr><td><strong>{escape(v.name)}</strong></td><td><span class="badge" style="background:var(--'
            f'{ {"high": "critical", "medium": "medium", "low": "low"}[v.rating] })">{v.rating}</span></td>'
            f'<td>{escape(", ".join(v.systems) or "-")}</td><td>{escape(v.needed_by or "-")}</td>'
            f'<td>{escape(" ".join(v.issues))}</td></tr>' for v in vendors)
        html += ('<h2>Third-party / vendor risk</h2><div class="card tw"><table><thead><tr><th>Vendor</th><th>Rating</th>'
                 f'<th>Systems</th><th>Needed by</th><th>Issues</th></tr></thead><tbody>{rows}</tbody></table></div>')
    return html


def _regulation(assessment: Assessment) -> str:
    reg = assessment.regulation
    if reg is None:
        return ""
    m = reg.milestones
    dates = " · ".join(f"{label} {m[k].isoformat()}" for k, label in (
        ("plan", "plan"), ("key_establishment", "key establishment"), ("signatures", "signatures"),
        ("complete", "complete")) if m.get(k))
    notes = "".join(f"<li>{escape(n)}</li>" for n in reg.notes)
    return (f'<div class="card"><p style="margin:0"><strong>Threat horizon:</strong> quantum computer assumed '
            f'{reg.crqc_year} ({escape(reg.crqc_scenario)} scenario, used in Mosca\'s inequality) · '
            f'<strong>Regulatory profile:</strong> {escape(reg.profile.name)} ({escape(dates)}) · risk appetite '
            f'{escape(reg.risk_appetite)}{(" · sector " + escape(reg.sector)) if reg.sector else ""}</p>'
            f'<p class="sub" style="margin:6px 0 0">{escape(reg.profile.status)}</p>'
            + (f'<ul class="sub" style="margin:6px 0 0">{notes}</ul>' if notes else "") + "</div>")


def _blockers(assessment: Assessment) -> str:
    items = assessment.critical_blockers
    if not items:
        return ""
    rows = "".join(f'<tr><td><strong>{escape(r.asset.name)}</strong><br><span class="sub">{escape(r.asset.type)} · '
                   f'needed by {r.needed_by.isoformat() if r.needed_by else "-"}</span></td>'
                   f'<td class="n">{r.score}</td><td>{escape("; ".join(r.blockers))}</td></tr>' for r in items)
    return ('<h2>Critical blockers</h2><p class="sub">Critical systems (high criticality, PKI, code signing) whose '
            'quantum-vulnerable asymmetric crypto cannot simply be switched: these decide the real readiness, '
            'whatever the percentages say.</p><div class="card tw"><table><thead><tr><th>System</th><th>Score</th>'
            f'<th>Why it is blocked</th></tr></thead><tbody>{rows}</tbody></table></div>')


def render_dashboard(assessment: Assessment, phases: list[Phase], history: list[dict] | None = None,
                     hardware: list | None = None, agility=None, header_html: str = "", extra_html: str = "",
                     sims=None, vendors=None, sim_link=None) -> str:
    inv = assessment.inventory
    s = assessment.summary()
    history = history or []
    delta = ""
    if len(history) >= 2:
        d = round(history[-1]["readiness_pct"] - history[-2]["readiness_pct"], 1)
        delta = f" ({'+' if d >= 0 else ''}{d} since {history[-2]['assessment_date']})"

    phase_html = "".join(
        f'<div class="phase"><div><div class="t">{p.number}. {escape(p.title)}</div>'
        f'<div class="m">Target {escape(p.target)} · {len(p.items)} open item(s) · {p.ready}/{p.in_scope} done</div></div>'
        f'<div class="v" style="text-align:right;font-weight:650">{p.progress_pct}%</div>'
        f'<div class="prog"><span style="width:{p.progress_pct}%"></span></div></div>' for p in phases)

    rows = []
    for i, r in enumerate(assessment.risks, 1):
        a = r.asset
        chips = "".join(
            f'<span class="chip" style="border-color:var(--{c.status.value});color:var(--{c.status.value})" '
            f'title="{escape(c.reason)}">{escape(c.role.value)}: {escape(c.name)}</span>' for c in a.components)
        action = escape(r.findings[0].recommendation) if r.findings else "Quantum-ready"
        if r.no_pfs:
            action += ('<br><span class="badge" style="background:var(--critical)" title="Static key exchange: one stolen '
                       'private key, or a future quantum computer, decrypts every recorded session.">No forward secrecy</span>')
        tls_bad = [i for i in a.tls_issues if i.severity != "info"]
        if tls_bad:
            action += (f'<br><span class="badge" style="background:var(--medium)" '
                       f'title="{escape(" ".join(i.detail for i in tls_bad))}">TLS config: {len(tls_bad)} issue(s)</span>')
        if r.needs_interim:
            state = "applied" if r.interim_applied else "needed now"
            action += (f'<br><span class="badge" style="background:var(--{"hybrid" if r.interim_applied else "vulnerable"})"'
                       f' title="{escape(" ".join(r.interim_controls))}">Interim isolation {state}</span>')
        rows.append(
            f'<tr><td class="n">{i}</td><td><strong>{escape(a.name)}</strong><br><span class="sub">{escape(a.type)}'
            f'{(" · " + escape(a.platform)) if a.platform else ""} · {escape(a.exposure)} · {a.data_lifetime_years:g}y data</span></td>'
            f'<td><span class="badge" style="background:var(--{r.priority})">{r.priority}</span>'
            f'<br><span class="sub" title="NIST SP 800-30 level of risk">{escape(r.risk_level)}</span></td>'
            f'<td class="n">{r.score}</td><td class="n">{round(r.readiness * 100)}%</td>'
            f'<td>{"⚠ yes" if r.mosca_at_risk else "no"}</td><td>{chips}</td><td>{action}</td></tr>')

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PQC Readiness: {escape(inv.organization)}</title><style>{CSS}</style></head>
<body>{header_html}<main>
<h1>PQC readiness: {escape(inv.organization)}</h1>
<p class="sub">Assessment date {escape(s["assessment_date"])} · {s["assets"]} systems · {s["crypto_components"]} crypto components</p>
{_regulation(assessment)}
<div class="grid">
{_kpi(f'{s["readiness_pct"]}%', "Quantum readiness (components)" + delta)}
{_kpi(f'{s["critical_readiness_pct"]}%', "Critical systems ready (asymmetric crypto)")}
{_kpi(f'{s["weighted_readiness_pct"]}%', "Risk-weighted readiness (criticality x exposure x role)")}
{_kpi(str(s["critical_blockers"]), "Critical blockers")}
{_kpi(str(s["findings_current"]), "Findings exploitable today (current)")}
{_kpi(str(s["findings_transition_p1"]), "Quantum transition findings, priority P1")}
{_kpi(f'{agility.score}', f"Crypto-agility score · level {agility.level} {agility.level_name}") if agility else ""}
{_kpi(f'{s["risk_reduction_pct"]}%', "Quantum risk removed")}
{_kpi(f'{s["assets_ready_pct"]}%', "Systems fully quantum-ready")}
{_kpi(str(s["mosca_at_risk_assets"]), "Systems already at harvest-now-decrypt-later risk")}
{_kpi(str(sum(h.support == "no" for h in hardware or [])), "Devices that need replacement for PQC") if hardware else ""}
</div>
{_blockers(assessment)}
{_agility(agility)}
{_break_section(sims, vendors, sim_link)}
<h2>Crypto status</h2><div class="card">{_status_bar(s["status_counts"])}</div>
<h2>Roadmap progress</h2><div class="card">{phase_html}</div>
<h2>Trend</h2><div class="card">{_trend(history)}</div>
<h2>Risk register</h2><div class="card tw"><table>
<thead><tr><th>#</th><th>System</th><th>Priority</th><th>Score</th><th>Ready</th><th>HNDL risk</th><th>Crypto</th><th>Top action</th></tr></thead>
<tbody>{"".join(rows)}</tbody></table></div>
{extra_html}
<footer>Generated by PQC-Compass {__version__}. Classification is rule-based (NIST IR 8547, FIPS 203/204/205);
scores are a prioritisation aid, not a guarantee. See docs/methodology.md.</footer>
</main></body></html>
"""


def write_dashboard(assessment: Assessment, phases: list[Phase], out_dir: Path, history: list[dict] | None = None,
                    hardware: list | None = None, agility=None, sims=None, vendors=None) -> Path:
    path = out_dir / "dashboard.html"
    path.write_text(render_dashboard(assessment, phases, history, hardware, agility, sims=sims, vendors=vendors),
                    encoding="utf-8")
    return path
