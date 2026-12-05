"""Command-line interface: ``pqc-compass <command>``."""

from __future__ import annotations

import argparse
import os
import shutil
import sys
from importlib import resources
from pathlib import Path

import yaml

from . import __version__
from .core.inventory import InventoryError
from .core.risk_engine import RiskConfig


def _template_path() -> Path:
    return Path(str(resources.files("pqc_compass") / "data" / "manual_input.yaml"))


def cmd_init(args: argparse.Namespace) -> int:
    dest = Path(args.path)
    if dest.exists() and not args.force:
        print(f"{dest} already exists (use --force to overwrite)", file=sys.stderr)
        return 1
    shutil.copyfile(_template_path(), dest)
    print(f"Wrote inventory template to {dest}. Fill it in, then run: pqc-compass assess {dest}")
    return 0


def cmd_assess(args: argparse.Namespace) -> int:
    from .pipeline import run

    try:
        result = run(args.inventory, args.out, RiskConfig(crqc_year=args.crqc_year),
                     history_path=args.history)
    except (InventoryError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    s = result.assessment.summary()
    print(f"\n  {s['organization']}  ({s['assessment_date']})")
    reg = result.assessment.regulation
    print(f"  Threat horizon    : quantum computer assumed {reg.crqc_year} ({reg.crqc_scenario} scenario)")
    print(f"  Regulatory profile: {reg.profile.name}; key establishment by {reg.key_establishment}, "
          f"complete by {reg.complete}")
    print(f"  Quantum readiness : {s['readiness_pct']}% of components, {s['critical_readiness_pct']}% of critical "
          f"systems, {s['weighted_readiness_pct']}% risk-weighted")
    print(f"  Critical blockers : {s['critical_blockers']}")
    print(f"  Crypto-agility    : {result.agility.score}/100, level {result.agility.level} ({result.agility.level_name})")
    print(f"  Risk removed      : {s['risk_reduction_pct']}%")
    print(f"  Systems ready     : {s['assets_ready_pct']}%")
    print(f"  HNDL at-risk      : {s['mosca_at_risk_assets']} system(s)")
    pc = s["priority_counts"]
    print(f"  Priorities        : {pc['critical']} critical, {pc['high']} high, {pc['medium']} medium, {pc['low']} low\n")
    print("  Top risks:")
    for r in result.assessment.risks[:5]:
        print(f"    {r.score:5.1f}  {r.priority:<8}  {r.asset.name}")
    print("\n  Outputs:")
    for name, path in result.files.items():
        print(f"    {name:<20} {path}")
    if args.fail_under is not None and s["readiness_pct"] < args.fail_under:
        print(f"\n  Readiness {s['readiness_pct']}% is below --fail-under {args.fail_under}%", file=sys.stderr)
        return 3
    return 0


def cmd_workbook(args: argparse.Namespace) -> int:
    from .core.cbom_import import load_any
    from .reporting.workbook import build_workbook

    try:
        inv = load_any(args.inventory) if args.inventory else None
    except (InventoryError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 2
    path = build_workbook(args.out, inv, crqc_year=args.crqc_year)
    what = f"prefilled with {len(inv.assets)} systems from {args.inventory}" if inv else "blank"
    print(f"Wrote the live Excel assessment ({what}) to {path}. Open it in Excel or LibreOffice: "
          "fill the Systems and Crypto sheets, results update on the Dashboard.")
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        from .web import create_app
    except ImportError:
        print("The web app needs Flask: pip install 'pqc-compass[web]'", file=sys.stderr)
        return 2
    app = create_app(args.data)
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print("  Listening on a non-local address: put PQC-Compass behind your SSO / reverse proxy with TLS,", file=sys.stderr)
        print("  or set PQC_COMPASS_USERS=user:password[,user2:password2] for basic login.", file=sys.stderr)
    print(f"  PQC-Compass on http://{args.host}:{args.port}  (data: {Path(args.data).resolve()})")
    app.run(host=args.host, port=args.port, debug=False)
    return 0


def _dump_assets(assets: list[dict], out: str | None) -> None:
    text = yaml.safe_dump({"assets": assets}, sort_keys=False, allow_unicode=True)
    if out:
        Path(out).write_text(text, encoding="utf-8")
        print(f"Wrote {len(assets)} asset(s) to {out}. Review, then merge into your inventory.")
    else:
        print(text)


def cmd_scan_certs(args: argparse.Namespace) -> int:
    from .scanners.certs import scan_cert_path

    _dump_assets(scan_cert_path(args.path), args.out)
    return 0


def cmd_scan_tls(args: argparse.Namespace) -> int:
    from .scanners.tls import probe

    assets = []
    for target in args.targets:
        host, _, port = target.partition(":")
        try:
            assets.append(probe(host, int(port or 443), enumerate_suites=not args.no_suites, groups=not args.no_groups,
                                web_pki=not args.no_web_pki))
        except OSError as exc:
            print(f"  {target}: {exc}", file=sys.stderr)
    _dump_assets(assets, args.out)
    return 0 if assets else 1


def cmd_scan_ssh(args: argparse.Namespace) -> int:
    from .scanners.ssh import probe

    assets = []
    for target in args.targets:
        host, _, port = target.partition(":")
        try:
            assets.append(probe(host, int(port or 22)))
        except (OSError, ValueError) as exc:
            print(f"  {target}: {exc}", file=sys.stderr)
    _dump_assets(assets, args.out)
    return 0 if assets else 1


def cmd_scan_domain(args: argparse.Namespace) -> int:
    from .scanners.domain import scan_domain

    print(f"Discovering {args.domain} (Certificate Transparency, DNS) and probing its services...", file=sys.stderr)
    res = scan_domain(args.domain, args.max_hosts, use_ct=not args.no_ct, enumerate_suites=args.full_suites,
                      log=lambda m: print(m, file=sys.stderr))
    for line in res.skipped:
        print(f"  skipped {line}", file=sys.stderr)
    text = yaml.safe_dump(res.inventory(), sort_keys=False, allow_unicode=True)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"Wrote {len(res.assets)} service(s) from {len(res.hosts)} host(s) to {args.out}. Review exposure, "
              f"criticality and data lifetime, add internal systems, then run: pqc-compass assess {args.out}",
              file=sys.stderr)
    else:
        print(text)
    return 0 if res.assets else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pqc-compass", description="Crypto inventory -> quantum risk -> PQC migration roadmap.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    i = sub.add_parser("init", help="write a blank inventory template")
    i.add_argument("path", nargs="?", default="inventory.yaml")
    i.add_argument("--force", action="store_true")
    i.set_defaults(func=cmd_init)

    a = sub.add_parser("assess", help="assess an inventory and write CBOM, risk register, roadmap and dashboard")
    a.add_argument("inventory")
    a.add_argument("-o", "--out", default="output")
    a.add_argument("--history", help="JSON file that accumulates runs to track progress over time")
    a.add_argument("--crqc-year", type=int, help="year a quantum computer is assumed to break RSA/ECC (threat estimate; "
                   "default from the inventory's crqc_scenario / risk_appetite, otherwise 2035)")
    a.add_argument("--fail-under", type=float, help="exit non-zero if readiness %% is below this (for CI)")
    a.set_defaults(func=cmd_assess)

    x = sub.add_parser("workbook", help="write the live Excel assessment (enter systems and algorithms, results recalculate)")
    x.add_argument("inventory", nargs="?", help="optional inventory or CBOM to prefill it with")
    x.add_argument("-o", "--out", default="PQC-Compass-Assessment.xlsx")
    x.add_argument("--crqc-year", type=int, help="override the threat year (default from the inventory, else 2035)")
    x.set_defaults(func=cmd_workbook)

    c = sub.add_parser("scan-certs", help="turn local certificate files into inventory entries (offline)")
    c.add_argument("path")
    c.add_argument("-o", "--out")
    c.set_defaults(func=cmd_scan_certs)

    t = sub.add_parser("scan-tls", help="enumerate TLS versions, cipher suites and groups of live endpoints (host[:port]) into inventory entries")
    t.add_argument("targets", nargs="+")
    t.add_argument("--no-suites", action="store_true", help="skip per-suite enumeration (faster)")
    t.add_argument("--no-groups", action="store_true", help="skip key-exchange group probing (needs openssl CLI)")
    t.add_argument("--no-web-pki", action="store_true", help="skip HSTS/HPKP headers, CT SCTs and CAA DNS checks")
    t.add_argument("-o", "--out")
    t.set_defaults(func=cmd_scan_tls)

    sh = sub.add_parser("scan-ssh", help="read the key exchange, host-key and cipher lists SSH servers offer (host[:port])")
    sh.add_argument("targets", nargs="+")
    sh.add_argument("-o", "--out")
    sh.set_defaults(func=cmd_scan_ssh)

    d = sub.add_parser("scan-domain", help="outside-in: find a domain's public services (CT logs, DNS) and probe TLS, "
                                           "mail STARTTLS, SSH and IKEv2 into a starting inventory")
    d.add_argument("domain")
    d.add_argument("-o", "--out")
    d.add_argument("--max-hosts", type=int, default=50)
    d.add_argument("--no-ct", action="store_true", help="skip the Certificate Transparency lookup (crt.sh)")
    d.add_argument("--full-suites", action="store_true", help="enumerate every TLS 1.0-1.2 cipher suite (slow)")
    d.set_defaults(func=cmd_scan_domain)

    w = sub.add_parser("serve", help="run the self-hosted web app: upload inventory/CBOM, keep every run, dashboard, break simulation, BI exports")
    w.add_argument("--host", default="127.0.0.1")
    w.add_argument("--port", type=int, default=8080)
    w.add_argument("--data", default=os.environ.get("PQC_COMPASS_DATA", "./data"), help="where runs and the SQLite DB are stored")
    w.set_defaults(func=cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
