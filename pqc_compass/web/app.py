"""Flask app. Run with ``pqc-compass serve`` (binds 127.0.0.1 by default).

Routes
  GET  /                                  organisations, upload form, the assessment cycle
  POST /assess                            upload inventory YAML or CycloneDX CBOM JSON -> new run
  POST /example                           load the bundled two-run example
  GET  /org/<slug>                        latest run of an organisation
  GET  /org/<slug>/run/<id>               report: KPIs, crypto-agility, journey, register, remediation, vendors, downloads
  GET  /org/<slug>/run/<id>/file/<name>   download a generated file or the uploaded inventory
  GET  /org/<slug>/run/<id>/simulate      break simulation / tabletop for a scenario (?scenario=crqc|rsa|ecc|lattice|sha256)
  GET  /org/<slug>/run/<id>/simulate/<scenario>/playbook.md   emergency replacement playbook (exercise report)
  POST /api/assess                        JSON API: upload -> summary + agility + report URL
  GET  /api/org/<slug>/history            readiness and agility per assessment date
  GET  /api/org/<slug>/bi/<table>.csv|json  BI table for the latest run (?run=<id>) or every assessment (?scope=all)
  GET  /api/org/<slug>/bi.zip             all BI tables as CSV (same parameters)
"""

from __future__ import annotations

import datetime as dt
import hmac
import io
import json
import os
import secrets
import shutil
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from html import escape
from importlib import resources
from pathlib import Path

from flask import Flask, Response, abort, g, jsonify, redirect, request, send_file, url_for

from ..core.agility import org_agility
from ..core.breaksim import SCENARIOS, emergency_playbook_markdown, simulate, simulate_all
from ..core.cbom_import import CbomError, is_cbom, parse_any
from ..core.hardware import build_hardware_plan
from ..core.inventory import InventoryError
from ..core.remediation import build_playbooks
from ..core.risk_engine import assess
from ..core.roadmap_gen import build_roadmap
from ..core.vendors import assess_vendors
from ..pipeline import run as run_pipeline
from ..reporting.bi import TABLES, build_tables, to_csv, zip_tables
from ..reporting.dashboard import CSS, render_dashboard
from ..reporting.workbook import build_workbook, cycle_for
from .store import Store, slugify

MAX_UPLOAD = 5 * 1024 * 1024


@dataclass
class Context:
    assessment: object
    phases: list
    playbooks: list
    hardware: list
    agility: object
DOWNLOADS = {
    "assessment.xlsx": "Live Excel assessment (edit it, results recalculate)", "results.xlsx": "Results workbook (static)", "bi-data.zip": "BI data (CSV for Power BI / Tableau)",
    "dashboard.html": "Dashboard (static HTML)", "summary.md": "Executive summary", "cbom.cdx.json": "CBOM (CycloneDX 1.7)",
    "risk_register.csv": "Risk register (CSV)", "risk_register.json": "Risk register (JSON)", "roadmap.md": "Roadmap",
    "roadmap.json": "Roadmap (JSON)", "remediation.md": "Remediation playbooks", "remediation.json": "Remediation (JSON)",
    "hardware_plan.json": "Hardware plan (JSON)", "agility.json": "Crypto-agility (JSON)",
    "emergency_playbook.md": "Emergency replacement playbook", "break_simulation.json": "Break simulation (JSON)",
    "vendor_risk.json": "Vendor risk (JSON)", "test_plan.md": "PQC test plan per system", "test_plan.json": "Test plan (JSON)",
    "vendor_questionnaire.xlsx": "Vendor PQC questionnaire (Excel, one sheet per vendor)",
    "vendor_questionnaire.md": "Vendor PQC questionnaire", "crypto_policy.md": "Crypto policy (draft)",
}
CYCLE = [("Discover", "Find crypto: scanners, CMDB, vendors"), ("CBOM", "Record it as an inventory / CycloneDX CBOM"),
         ("Evaluate", "Classify and score quantum risk"), ("Prioritize", "Roadmap by risk, deadlines and agility"),
         ("Remediate", "Change config, hybrid ML-KEM, replace hardware"), ("Re-assess", "Upload again and measure progress")]

WEB_CSS = CSS + """
.top{background:var(--card);border-bottom:1px solid var(--line)}
.top div{max-width:1100px;margin:0 auto;padding:10px 16px;display:flex;gap:16px;align-items:center;flex-wrap:wrap}
.top a{color:var(--ink);text-decoration:none}.top .brand{font-weight:700}.top .sp{flex:1}
a{color:var(--accent)}
.cycle{display:grid;grid-template-columns:repeat(6,minmax(0,1fr));gap:6px;margin-top:12px}
.cycle div{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 10px;font-size:13px;position:relative}
.cycle b{display:block;font-size:14px}.cycle span{color:var(--muted)}
.cycle .now{border-color:var(--accent);box-shadow:inset 0 0 0 1px var(--accent)}
@media (max-width:760px){.cycle{grid-template-columns:repeat(2,minmax(0,1fr))}}
form.up{display:flex;flex-wrap:wrap;gap:10px;align-items:center}
input[type=text],input[type=file],textarea{font:inherit;padding:7px 9px;border:1px solid var(--line);border-radius:6px;
background:var(--bg);color:var(--ink);max-width:100%}
button,.btn{font:inherit;padding:7px 14px;border-radius:6px;border:1px solid var(--accent);background:var(--accent);
color:#fff;cursor:pointer;text-decoration:none;display:inline-block}
button.ghost,.btn.ghost{background:transparent;color:var(--accent)}
.tabs{display:flex;flex-wrap:wrap;gap:6px;margin:14px 0}.tabs a{padding:6px 12px;border:1px solid var(--line);border-radius:16px;
text-decoration:none;color:var(--ink);font-size:13px;background:var(--card)}.tabs a.on{background:var(--accent);color:#fff;
border-color:var(--accent)}
.gantt{display:grid;grid-template-columns:minmax(120px,220px) 1fr 70px;gap:6px 10px;align-items:center;font-size:13px}
.gantt .bar{height:14px;border-radius:4px;min-width:3px}.gantt .lab{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.w72{background:var(--resistant)}.w30{background:var(--hybrid)}.w90{background:var(--medium)}.wmax{background:var(--critical)}
.err{background:#fdecea;color:#8a1c12;border:1px solid #f5c2bd;padding:10px 12px;border-radius:8px;margin-top:16px;white-space:pre-wrap}
details{border-top:1px solid var(--line);padding:10px 0}details:first-child{border-top:0}
summary{cursor:pointer;font-weight:600}pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:10px;
overflow-x:auto;font-size:12.5px}
tr.curr td{font-weight:650}
"""


def _auth_users() -> dict[str, str]:
    users = {}
    for pair in filter(None, (os.environ.get("PQC_COMPASS_USERS") or "").split(",")):
        if ":" in pair:
            u, p = pair.split(":", 1)
            users[u.strip()] = p
    if os.environ.get("PQC_COMPASS_PASSWORD"):
        users.setdefault("admin", os.environ["PQC_COMPASS_PASSWORD"])
    return users


def create_app(data_dir: str | Path | None = None, users: dict[str, str] | None = None) -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
    store = Store(data_dir or os.environ.get("PQC_COMPASS_DATA", "./data"))
    users = _auth_users() if users is None else users
    app.extensions["pqc_store"] = store

    # -- security -----------------------------------------------------------------
    @app.before_request
    def _guard():
        g.nonce = secrets.token_urlsafe(16)
        g.user = None
        if users:
            a = request.authorization
            ok = a is not None and a.username in users and hmac.compare_digest(users[a.username], a.password or "")
            if not ok:
                return Response("Authentication required", 401, {"WWW-Authenticate": 'Basic realm="PQC-Compass"'})
            g.user = a.username
        if request.method == "POST":
            origin = request.headers.get("Origin")
            if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
                abort(403)
        return None

    @app.after_request
    def _headers(resp):
        resp.headers.setdefault("Content-Security-Policy", f"default-src 'self'; style-src 'self' 'unsafe-inline'; "
                                f"script-src 'nonce-{getattr(g, 'nonce', '')}'; img-src 'self' data:; frame-ancestors 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "same-origin"
        return resp

    # -- helpers ------------------------------------------------------------------
    def page(title: str, body: str, org: dict | None = None) -> str:
        crumbs = f'<a href="{url_for("org_latest", slug=org["slug"])}">{escape(org["name"])}</a>' if org else ""
        user = f'<span class="sub">{escape(g.user)}</span>' if g.user else ""
        return (f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
                f'content="width=device-width,initial-scale=1"><title>{escape(title)}</title><style>{WEB_CSS}</style></head>'
                f'<body>{_topbar(crumbs, user)}<main>{body}</main></body></html>')

    def _topbar(crumbs: str, user: str) -> str:
        return (f'<nav class="top"><div><a class="brand" href="{url_for("home")}">PQC-Compass</a>{crumbs}'
                f'<span class="sp"></span>{user}</div></nav>')

    def cycle(now: str | None = None) -> str:
        return '<div class="cycle">' + "".join(
            f'<div class="{"now" if n == now else ""}"><b>{i}. {n}</b><span>{escape(d)}</span></div>'
            for i, (n, d) in enumerate(CYCLE, 1)) + "</div>"

    def upload_form(org: dict | None = None) -> str:
        org_field = (f'<input type="hidden" name="organization" value="{escape(org["name"])}">' if org else
                     '<input type="text" name="organization" placeholder="Organisation (optional, overrides file)">')
        return (f'<form class="up" method="post" action="{url_for("upload")}" enctype="multipart/form-data">{org_field}'
                '<input type="file" name="file" accept=".yaml,.yml,.json" required>'
                f'<button type="submit">{"Upload new version" if org else "Assess"}</button></form>'
                '<p class="sub">Inventory YAML (see the template) or a CycloneDX 1.6/1.7 CBOM JSON from any tool. '
                'Max 5 MB. Files stay on this server.</p>')

    def do_assess(text: str, name: str, org_name: str | None) -> tuple[dict, int]:
        inv = parse_any(text, name=name)
        if org_name:
            inv.organization = org_name.strip()[:120]
        org = store.get_or_create_org(inv.organization)
        date = inv.assessment_date.isoformat()
        prev = [h for h in store.history(org["slug"]) if h["assessment_date"] < date]
        tmp = Path(tempfile.mkdtemp(dir=store.data))
        try:
            (tmp / "history.json").write_text(json.dumps(prev), encoding="utf-8")
            res = run_pipeline(inv, tmp, history_path=tmp / "history.json")
            fmt = "cbom" if text.lstrip().startswith("{") and is_cbom(json.loads(text)) else "inventory"
            run_id = store.add_run(org, date, Path(name).name[:120], fmt, text, res.assessment.summary(),
                                   res.agility.to_dict(), g.user)
            dest = store.run_dir(org["slug"], run_id)
            dest.parent.mkdir(parents=True, exist_ok=True)
            (tmp / ("input.json" if fmt == "cbom" else "input.yaml")).write_text(text, encoding="utf-8")
            shutil.move(str(tmp), dest)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return org, run_id

    @lru_cache(maxsize=32)
    def context_for(slug: str, run_id: int) -> tuple[Context, list[dict]]:
        r = store.run(slug, run_id)
        if r is None:
            abort(404)
        inv = parse_any(r["inventory_text"], name=r["source_name"] or "upload")
        inv.organization = r["org_name"]
        assessment = assess(inv)
        hist = store.history(slug, upto_run=run_id)
        prev = [h for h in hist if h["assessment_date"] < r["assessment_date"]]
        agility = org_agility(assessment, prev + [{"assessment_date": r["assessment_date"]}])
        ctx = Context(assessment, build_roadmap(assessment), build_playbooks(assessment.risks),
                      build_hardware_plan(assessment), agility)
        return ctx, [h for h in hist if h["assessment_date"] <= r["assessment_date"]]

    def read_upload() -> tuple[str, str]:
        f = request.files.get("file")
        if f is None or not f.filename:
            raise CbomError("Choose a file to upload.")
        raw = f.read(MAX_UPLOAD + 1)
        if len(raw) > MAX_UPLOAD:
            raise CbomError("File is larger than 5 MB.")
        try:
            return raw.decode("utf-8-sig"), f.filename
        except UnicodeDecodeError as exc:
            raise CbomError("File must be UTF-8 text (YAML or JSON).") from exc

    # -- pages --------------------------------------------------------------------
    @app.get("/")
    def home(error: str | None = None):
        rows = []
        for o in store.orgs():
            lt = o["latest"]
            if not lt:
                continue
            rows.append(f'<tr><td><a href="{url_for("org_latest", slug=o["slug"])}"><strong>{escape(o["name"])}</strong></a></td>'
                        f'<td class="n">{o["runs"]}</td><td>{escape(lt["assessment_date"])}</td>'
                        f'<td class="n">{lt["summary"]["readiness_pct"]}%</td><td class="n">{lt["agility"].get("score", "-")}</td>'
                        f'<td>Level {lt["agility"].get("level", "-")} {escape(str(lt["agility"].get("level_name", "")))}</td></tr>')
        orgs = (f'<div class="card tw"><table><thead><tr><th>Organisation</th><th>Runs</th><th>Latest</th><th>Readiness</th>'
                f'<th>Agility</th><th>Maturity</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>' if rows else
                '<div class="card"><p class="sub">No assessments yet. Upload your inventory or CBOM, or load the example.</p></div>')
        err = f'<div class="err">{escape(error)}</div>' if error else ""
        body = f"""<h1>Crypto-agility assessment</h1>
<p class="sub">Upload your crypto inventory or CBOM. PQC-Compass classifies every algorithm, scores quantum risk, builds the
roadmap and per-system remediation, and measures how close you are to the end goal: <strong>crypto-agility</strong>, being able
to swap algorithms by configuration, quickly and verifiably. Every upload is kept, so each cycle shows progress.</p>
{cycle()}{err}
<h2>New assessment</h2><div class="card">{upload_form()}
<form method="post" action="{url_for("example")}" style="margin-top:8px"><button class="ghost" type="submit">Load the example bank (two runs)</button></form></div>
<h2>Prefer Excel?</h2><div class="card"><p class="sub">Download the live assessment workbook, list your systems and their algorithms,
and the risk scores, roadmap progress, crypto-agility level and break simulation calculate in the workbook itself (no macros).</p>
<a class="btn" href="{url_for("workbook_template")}">Download the Excel assessment</a></div>
<h2>Organisations</h2>{orgs}"""
        return page("PQC-Compass", body)

    @app.get("/template.xlsx")
    def workbook_template():
        data = io.BytesIO()
        with tempfile.TemporaryDirectory() as d:
            data.write(build_workbook(Path(d) / "t.xlsx").read_bytes())
        data.seek(0)
        return send_file(data, as_attachment=True, download_name="PQC-Compass-Assessment.xlsx",
                         mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")

    @app.post("/assess")
    def upload():
        try:
            text, name = read_upload()
            org, run_id = do_assess(text, name, request.form.get("organization"))
        except (CbomError, InventoryError, ValueError) as exc:
            return home(error=f"Could not assess the file:\n{exc}"), 400
        return redirect(url_for("report", slug=org["slug"], run_id=run_id), 303)

    @app.post("/example")
    def example():
        base = resources.files("pqc_compass") / "data" / "examples"
        org, run_id = None, 0
        for fn in ("nile_bank.yaml", "nile_bank_2027-06.yaml"):
            org, run_id = do_assess((base / fn).read_text(encoding="utf-8"), fn, None)
        return redirect(url_for("report", slug=org["slug"], run_id=run_id), 303)

    @app.errorhandler(413)
    def too_large(_):
        return home(error="File is larger than 5 MB."), 413

    @app.get("/org/<slug>")
    def org_latest(slug: str):
        runs = store.runs(slugify(slug))
        if not runs:
            abort(404)
        latest = max(runs, key=lambda r: (r["assessment_date"], r["id"]))
        return redirect(url_for("report", slug=latest["slug"], run_id=latest["id"]))

    @app.get("/org/<slug>/run/<int:run_id>")
    def report(slug: str, run_id: int):
        r = store.run(slug, run_id)
        if r is None:
            abort(404)
        org = store.org(slug)
        ctx, hist = context_for(slug, run_id)
        extra = (_journey(org, store.runs(slug), run_id) + _remediation(ctx) + _hardware(ctx)
                 + _downloads(slug, run_id, r))
        header = _topbar(f'<a href="{url_for("org_latest", slug=slug)}">{escape(org["name"])}</a>',
                         f'<span class="sub">{escape(g.user)}</span>' if g.user else "")
        actions = (f'<div style="max-width:1100px;margin:12px auto 0;padding:0 16px;display:flex;gap:8px;flex-wrap:wrap">'
                   f'<a class="btn" href="{url_for("simulation", slug=slug, run_id=run_id)}">Break simulation</a>'
                   f'<a class="btn ghost" href="{url_for("download", slug=slug, run_id=run_id, name="assessment.xlsx")}">'
                   f'Live Excel assessment</a></div>')
        html = render_dashboard(ctx.assessment, ctx.phases, hist, ctx.hardware, ctx.agility,
                                header_html=header + actions + f'<div style="max-width:1100px;margin:0 auto;padding:0 16px">'
                                f'{cycle("Re-assess" if len(hist) > 1 else "Evaluate")}</div>', extra_html=extra,
                                sims=simulate_all(ctx.assessment), vendors=assess_vendors(ctx.assessment),
                                sim_link=lambda k: url_for("simulation", slug=slug, run_id=run_id, scenario=k))
        html = html.replace(f"<style>{CSS}</style>", f"<style>{WEB_CSS}</style>")
        return html

    @app.get("/org/<slug>/run/<int:run_id>/file/<name>")
    def download(slug: str, run_id: int, name: str):
        r = store.run(slug, run_id)
        if r is None or (name not in DOWNLOADS and name not in ("input.yaml", "input.json")):
            abort(404)
        if name == "assessment.xlsx":  # built on demand so the cycle reflects this organisation's earlier runs
            ctx, hist = context_for(slug, run_id)
            today = ctx.assessment.inventory.assessment_date
            prev = [dt.date.fromisoformat(h["assessment_date"]) for h in hist]
            data = io.BytesIO()
            with tempfile.TemporaryDirectory() as d:
                data.write(build_workbook(Path(d) / name, ctx.assessment.inventory, cycle_for(prev, today)).read_bytes())
            data.seek(0)
            return send_file(data, as_attachment=True, download_name=f"{slugify(slug)}-{r['assessment_date']}-{name}",
                             mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        path = store.run_dir(slug, run_id) / name
        if not path.is_file():
            abort(404)
        return send_file(path.resolve(), as_attachment=name != "dashboard.html",
                         download_name=f"{slugify(slug)}-{r['assessment_date']}-{name}")

    @app.get("/org/<slug>/run/<int:run_id>/simulate")
    def simulation(slug: str, run_id: int):
        if store.run(slug, run_id) is None:
            abort(404)
        key = request.args.get("scenario", "crqc")
        if key not in SCENARIOS:
            abort(404)
        org = store.org(slug)
        ctx, _ = context_for(slug, run_id)
        sim = simulate(ctx.assessment, key)
        return page(f"Break simulation: {org['name']}", _simulation_body(slug, run_id, sim), org)

    @app.get("/org/<slug>/run/<int:run_id>/simulate/<scenario>/playbook.md")
    def simulation_playbook(slug: str, run_id: int, scenario: str):
        r = store.run(slug, run_id)
        if r is None or scenario not in SCENARIOS:
            abort(404)
        ctx, _ = context_for(slug, run_id)
        md = emergency_playbook_markdown(simulate(ctx.assessment, scenario))
        return Response(md, mimetype="text/markdown", headers={
            "Content-Disposition": f'attachment; filename="{slugify(slug)}-{r["assessment_date"]}-{scenario}-playbook.md"'})

    def _simulation_body(slug: str, run_id: int, sim) -> str:
        tabs = "".join(f'<a class="{"on" if k == sim.scenario.key else ""}" '
                       f'href="{url_for("simulation", slug=slug, run_id=run_id, scenario=k)}">{escape(sc.title)}</a>'
                       for k, sc in SCENARIOS.items())
        broken = sim.broken
        hard = [s for s in broken if s.hardcoded]
        kpis = "".join(f'<div class="card kpi"><div class="v">{escape(v)}</div><div class="l">{escape(lbl)}</div></div>' for v, lbl in (
            (str(len(broken)), "Systems hit"), (f"{sim.time_to_recover_days} d", "Estimated time to recover"),
            (f"{sim.critical_in_72h_pct}%", "Critical systems fixed within 72 h"),
            (str(len(hard)), "Would fail the 72-hour target (hard-coded, hardware, vendor)"),
            (str(len(sim.systems) - len(broken)), "Degraded but still protected")))
        top = max((s.days for s in broken), default=1) or 1

        def cls(d: int) -> str:
            return "w72" if d <= 3 else "w30" if d <= 30 else "w90" if d <= 90 else "wmax"

        gantt = "".join(f'<div class="lab" title="{escape(s.name)}"><strong>{escape(s.asset_id)}</strong> '
                        f'<span class="sub">{escape(s.owner)}</span></div>'
                        f'<div><div class="bar {cls(s.days)}" style="width:{max(1.0, 100 * s.days / top):.1f}%" '
                        f'title="{escape("; ".join(s.reasons))}"></div></div><div class="n">{s.days} d</div>' for s in broken)
        owners = "".join(f'<div class="lab"><strong>{escape(o)}</strong></div><div><div class="bar {cls(d)}" '
                         f'style="width:{max(1.0, 100 * d / max(sim.by_owner.values())):.1f}%"></div></div><div class="n">{d} d</div>'
                         for o, d in sorted(sim.by_owner.items(), key=lambda kv: -kv[1]))
        rows = "".join(f'<tr><td class="n">{i}</td><td><strong>{escape(s.name)}</strong><br><span class="sub">{escape(s.owner)} · '
                       f'{escape(s.criticality)} · {escape(s.exposure)}</span></td><td>{escape(s.wave)}</td><td class="n">{s.days}</td>'
                       f'<td>{escape("; ".join(s.hit))}</td><td>{escape(s.action)}</td><td>{escape(s.rollback)}</td></tr>'
                       for i, s in enumerate(broken, 1))
        degraded = [s for s in sim.systems if s.impact == "degraded"]
        legend = ('<div class="legend"><span><i class="dot w72"></i>within 72 h</span><span><i class="dot w30"></i>30 days</span>'
                  '<span><i class="dot w90"></i>90 days</span><span><i class="dot wmax"></i>beyond 90 days</span></div>')
        return f"""<p><a href="{url_for("report", slug=slug, run_id=run_id)}">&larr; Back to the report</a></p>
<h1>Break simulation</h1>
<p class="sub">Prepare for the break, not just the threat: pick a scenario and see which systems fail, how long each takes to
fix, who does it and how long until you have recovered. Use it as a tabletop exercise and as input to the Business
Continuity Plan.</p>
<div class="tabs">{tabs}</div>
<div class="card"><strong>{escape(sim.scenario.title)}.</strong> {escape(sim.scenario.story)}</div>
<div class="grid">{kpis}</div>
<h2>Time to replace, per system</h2><div class="card">{('<div class="gantt">' + gantt + '</div>' + legend) if broken else
'<p>No system uses the affected algorithms.</p>'}</div>
{f'<h2>Workload per owner team</h2><div class="card"><div class="gantt">{owners}</div><p class="sub">Teams work in parallel; '
 f'time to recover is the busiest team.</p></div>' if owners else ''}
<h2>Emergency replacement order</h2><div class="card tw"><table><thead><tr><th>#</th><th>System</th><th>Wave</th><th>Days</th>
<th>Hit</th><th>Action</th><th>Rollback</th></tr></thead><tbody>{rows}</tbody></table>
{('<p class="sub">Degraded but still protected: ' + escape(", ".join(s.name for s in degraded)) + '</p>') if degraded else ''}
<p style="margin-top:12px"><a class="btn" href="{url_for("simulation_playbook", slug=slug, run_id=run_id, scenario=sim.scenario.key)}">
Download emergency playbook / exercise report (Markdown)</a></p></div>
<h2>Planning assumptions</h2><div class="card"><ul>{"".join(f"<li>{escape(a)}</li>" for a in sim.assumptions)}</ul>
<p class="sub">Run the exercise with the owners, record how long each swap really takes, and update crypto_agility,
hardware and vendor data. The next upload then measures real recovery time, and the crypto-agility score includes it.</p></div>"""

    # -- JSON API -------------------------------------------------------------------
    @app.post("/api/assess")
    def api_assess():
        try:
            text, name = read_upload()
            org, run_id = do_assess(text, name, request.form.get("organization"))
        except (CbomError, InventoryError, ValueError) as exc:
            return jsonify({"error": str(exc)}), 400
        r = store.run(org["slug"], run_id)
        return jsonify({"organization": org["name"], "run_id": run_id, "summary": r["summary"], "agility": r["agility"],
                        "report_url": url_for("report", slug=org["slug"], run_id=run_id, _external=True)})

    def tables_for(slug: str, run_id: int) -> dict[str, list[dict]]:
        ctx, hist = context_for(slug, run_id)
        return build_tables(ctx.assessment, ctx.phases, ctx.hardware, ctx.agility, simulate_all(ctx.assessment),
                            assess_vendors(ctx.assessment), hist)

    def bi_tables(slug: str) -> dict[str, list[dict]]:
        if store.org(slug) is None:
            abort(404)
        hist = store.history(slug)
        if not hist:
            abort(404)
        if request.args.get("scope") == "all":
            out: dict[str, list[dict]] = {k: [] for k in TABLES}
            for h in hist:  # latest upload per assessment date
                for k, rows in tables_for(slug, h["run_id"]).items():
                    if k != "history":
                        out[k] += rows
            out["history"] = tables_for(slug, hist[-1]["run_id"])["history"]
            return out
        run_id = request.args.get("run", type=int) or hist[-1]["run_id"]
        if store.run(slug, run_id) is None:
            abort(404)
        return tables_for(slug, run_id)

    @app.get("/api/org/<slug>/bi/<table>.<fmt>")
    def api_bi(slug: str, table: str, fmt: str):
        if table not in TABLES or fmt not in ("csv", "json"):
            abort(404)
        rows = bi_tables(slug)[table]
        if fmt == "json":
            return jsonify(rows)
        return Response(to_csv(rows), mimetype="text/csv",
                        headers={"Content-Disposition": f'inline; filename="{slugify(slug)}-{table}.csv"'})

    @app.get("/api/org/<slug>/bi.zip")
    def api_bi_zip(slug: str):
        data = zip_tables(bi_tables(slug))
        return Response(data, mimetype="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{slugify(slug)}-bi-data.zip"'})

    @app.get("/api/org/<slug>/history")
    def api_history(slug: str):
        if store.org(slug) is None:
            abort(404)
        return jsonify(store.history(slug))

    # -- report sections ----------------------------------------------------------------
    def _journey(org: dict, runs: list[dict], current: int) -> str:
        rows = "".join(
            f'<tr class="{"curr" if x["id"] == current else ""}"><td>{escape(x["assessment_date"])}</td>'
            f'<td>{escape(x["source_name"] or "")} <span class="sub">({x["input_format"]})</span></td>'
            f'<td class="n">{x["summary"]["readiness_pct"]}%</td><td class="n">{x["summary"]["risk_reduction_pct"]}%</td>'
            f'<td class="n">{x["agility"].get("score")}</td><td>{x["agility"].get("level")} {escape(str(x["agility"].get("level_name", "")))}</td>'
            f'<td><a href="{url_for("report", slug=org["slug"], run_id=x["id"])}">report</a> · '
            f'<a href="{url_for("download", slug=org["slug"], run_id=x["id"], name="input.json" if x["input_format"] == "cbom" else "input.yaml")}">inventory</a></td></tr>'
            for x in reversed(runs))
        return (f'<h2>Journey: every assessment cycle</h2><div class="card tw"><table><thead><tr><th>Date</th><th>Uploaded file</th>'
                f'<th>Readiness</th><th>Risk removed</th><th>Agility</th><th>Level</th><th></th></tr></thead><tbody>{rows}</tbody>'
                f'</table><p style="margin-top:14px"><strong>Next cycle:</strong> fix, update the inventory (or re-export your CBOM) '
                f'and upload it again.</p>{upload_form(org)}</div>')

    def _remediation(ctx: Context) -> str:
        risks = {r.asset.id: r for r in ctx.assessment.risks}
        items = []
        for pb in sorted(ctx.playbooks, key=lambda p: -risks[p.asset_id].score):
            stages = "".join(f'<p><strong>{escape(s.title)}</strong></p><pre>{escape(s.config)}</pre>'
                             f'<p class="sub">Verify: {escape(s.verify)}<br>Done when: {escape(s.exit_when)}</p>' for s in pb.stages)
            items.append(f'<details><summary>{escape(pb.asset_name)} <span class="sub">· {escape(pb.platform)} · score '
                         f'{risks[pb.asset_id].score}</span></summary><p><strong>Where:</strong> {escape("; ".join(pb.where))}</p>'
                         + (f'<p><strong>Before you start:</strong></p><ul>{"".join(f"<li>{escape(x)}</li>" for x in pb.prerequisites)}</ul>'
                            if pb.prerequisites else "") + stages + "</details>")
        return f'<h2>Remediation per system</h2><div class="card">{"".join(items) or "<p>No playbooks needed.</p>"}</div>'

    def _hardware(ctx: Context) -> str:
        if not ctx.hardware:
            return ""
        rows = "".join(f'<tr><td>{escape(h.asset_name)}</td><td>{escape(h.status)}</td><td>{escape(h.support)}</td>'
                       f'<td>{escape(h.due)}</td><td class="n">{"" if h.cost is None else f"{h.cost:,.0f}"}</td>'
                       f'<td>{escape(h.action)}</td></tr>' for h in ctx.hardware)
        return (f'<h2>Hardware plan</h2><div class="card tw"><table><thead><tr><th>Device</th><th>Status</th><th>PQC support</th>'
                f'<th>Due</th><th>Cost</th><th>Action</th></tr></thead><tbody>{rows}</tbody></table></div>')

    def _downloads(slug: str, run_id: int, r: dict) -> str:
        have = {p.name for p in store.run_dir(slug, run_id).glob("*")}
        links = " · ".join(f'<a href="{url_for("download", slug=slug, run_id=run_id, name=n)}">{escape(label)}</a>'
                           for n, label in DOWNLOADS.items() if n in have)
        api = url_for("api_bi", slug=slug, table="systems", fmt="csv", _external=True)
        return (f'<h2>Downloads</h2><div class="card">{links}<p class="sub">Power BI / Tableau: connect to the CSV files, '
                f'or to the live API, e.g. <code>{escape(api)}?scope=all</code> (tables: {", ".join(TABLES)}). '
                'See docs/bi/ for the schema and dashboard guides.</p></div>')

    return app
