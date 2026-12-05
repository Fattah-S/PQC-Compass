# PQC-Compass

[![CI](https://github.com/Fattah-S/PQC-Compass/actions/workflows/ci.yml/badge.svg)](https://github.com/Fattah-S/PQC-Compass/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%20%7C%203.12%20%7C%203.13-blue)
![CycloneDX](https://img.shields.io/badge/CBOM-CycloneDX%201.7-6f42c1)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**A self-hosted assessment tool that takes your crypto inventory or CBOM, tells you what is quantum-vulnerable and
what to fix first, gives the remediation per system, and measures your journey to the end goal: crypto-agility.**

Crypto-agility means you can swap an algorithm by configuration, quickly and verifiably, whenever one weakens
(including a PQC algorithm). Moving to PQC once is a milestone; being agile is the goal. PQC-Compass measures both:

- **PQC readiness**: how much of your crypto is quantum-safe today;
- **Crypto-agility score (0-100) and maturity level (1 Initial ... 5 Agile)**: how easily you can move again.

It is built around the assessment cycle, repeated until you are agile:

```
Discover -> CBOM -> Evaluate -> Prioritize -> Remediate -> Re-assess (upload again) -> ...
```

Your crypto, risk or security team runs it on-prem, uploads the inventory, and every upload is stored, so the
dashboard shows the whole journey: readiness, risk removed and agility per cycle.

For each upload it produces:

1. a **CycloneDX 1.7 CBOM** (schema-valid), and it also **imports CBOMs** from other tools (1.6 / 1.7 JSON);
2. a **risk register** ranked by a transparent quantum-risk score (harvest-now-decrypt-later aware);
3. a **phased roadmap** aligned to NIST IR 8547, with requirements, owners and dates;
4. **remediation per system**: where to change it and observe / visibility / hybrid / enforce configuration;
5. a **hardware plan** for devices that cannot do PQC;
6. the **crypto-agility score, level, next-level requirements and top blockers**;
7. a **break simulation** ("what if RSA / ECC / ML-KEM / SHA-256 broke today?") with time to recover, and an
   **emergency replacement playbook** for tabletop exercises and the Business Continuity Plan;
8. **third-party / vendor risk**: each vendor's PQC roadmap, dates and crypto-agility commitment, with contract actions;
9. a **live Excel assessment**: the same assessment as a workbook. Enter systems and algorithms, and the scores,
   roadmap progress, agility level and break simulation recalculate in Excel itself (no macros, nothing to install).

Classification and scoring are **rule-based and deterministic** (NIST IR 8547 final, FIPS 203/204/205): the same
inventory always gives the same result, and every number can be traced to a rule. Everything runs **offline**.

![Web report](docs/web-report.png)

## How it works

```mermaid
flowchart LR
    A[Inventory YAML<br/>or CycloneDX CBOM] --> B[Classifier<br/>NIST IR 8547, FIPS 203-205]
    S[scan-domain / scan-tls / scan-ssh / scan-certs] --> A
    B --> C[Risk engine<br/>Mosca, HNDL, exposure, agility]
    C --> D[Roadmap and<br/>remediation playbooks]
    C --> E[Crypto-agility score<br/>and maturity level]
    C --> F[Break simulation and<br/>emergency playbook]
    C --> G[Vendor and<br/>hardware plans]
    D & E & F & G --> H[Web dashboard, HTML, CBOM,<br/>live Excel assessment, CSV]
    H -. next cycle: fix, re-upload .-> A
```

## Quick start: Excel only

No Python, no server: download [`templates/PQC-Compass-Assessment.xlsx`](templates/PQC-Compass-Assessment.xlsx)
and open it in Excel (2019 or later, or Microsoft 365) or LibreOffice.

1. **Settings**: organisation, assessment date and cycle, sector, regulatory profile, risk appetite, quantum-computer scenario.
2. **Systems**: one row per system (exposure, data lifetime, crypto-agility, criticality, owner, vendor, hardware).
3. **Crypto**: one row per algorithm a system uses; pick role and algorithm from the dropdowns.
4. Read **Dashboard** and **Results**.

![Excel dashboard](docs/excel-dashboard.png)

Everything is an ordinary formula, so results change as you type: per-system risk score, priority, readiness,
harvest-now-decrypt-later flag, next roadmap step and crypto-agility factors; organisation readiness, risk removed,
crypto-agility score and maturity level, roadmap progress by phase, the top 10 risks and days to recover if a quantum
computer arrived (or RSA broke) today. The **Algorithms** sheet is generated from the PQC-Compass classifier; add your
own names there. The formulas implement the same methodology as the Python engine, and CI recalculates the workbook in
LibreOffice and checks it against the engine on the example bank.

To get the workbook prefilled from an inventory or CBOM: `pqc-compass workbook my_org.yaml -o my_org.xlsx`, or the
*Live Excel assessment* button on a web report. The workbook covers the assessment; the web app and CLI add what
formulas cannot do: TLS scanning, CBOM import and export, per-platform remediation playbooks, the hardware plan and
the run history.

## Quick start: web app

```bash
pip install -e '.[web]'          # Python 3.10+
pqc-compass serve                 # http://127.0.0.1:8080, data in ./data
```

Open the page, upload your inventory YAML or a CBOM JSON (or click *Load the example bank*), and you get the report.
Upload the updated inventory after each round of fixes to see progress.

With Docker:

```bash
docker build -t pqc-compass .
docker run -p 127.0.0.1:8080:8080 -v pqc-data:/data pqc-compass
```

**Storage.** Inventories, every run and the report files are kept on the server in `<data>/pqc-compass.db`
(SQLite) and `<data>/runs/<organisation>/<run>/`. Nothing is sent anywhere.

**Access.** The server binds to 127.0.0.1 by default. For team use, put it behind your SSO / reverse proxy with TLS,
or set `PQC_COMPASS_USERS=alice:pass1,bob:pass2` for a basic login (uploads record who made them).

**API.** `POST /api/assess` (multipart `file`, optional `organization`) returns summary, agility and the report URL,
so a pipeline can push a fresh CBOM after every build. `GET /api/org/<org>/history` returns the trend.

## Quick start: command line

```bash
pip install -e .
pqc-compass init my_org.yaml           # writes a commented template
# ...fill in your systems...
pqc-compass assess my_org.yaml -o output --history history.json     # also accepts a CBOM .json
open output/dashboard.html
```

Try it with the fictional example bank:

```bash
pqc-compass assess examples/nile_bank.yaml         -o out/2026-12 --history out/history.json
pqc-compass assess examples/nile_bank_2027-06.yaml -o out/2027-06 --history out/history.json
```

The second run shows component readiness rising from **44.7% to 69.6%** (risk-weighted 22.4% to 54.7%, critical
systems 0% to 12.5%) and crypto-agility from **49.6 (level 3, Evaluated) to 65.5 (level 4, Migrating)** after the
bank moves its web, API and VPN key exchange to hybrid ML-KEM. Sample outputs are in [`docs/sample-output/`](docs/sample-output/).

![Static dashboard](docs/dashboard.png)

## The inventory

One entry per system: a few business questions plus the algorithms it uses.

```yaml
organization:
  name: Your Organization
  assessment_date: 2026-12-03     # change on each re-assessment

assets:
  - id: online-banking
    name: Online banking portal
    type: tls_endpoint            # vpn, ssh, certificate, pki, code_signing, database, storage, application ...
    owner: Digital Channels
    exposure: internet            # internet | partner | internal | isolated
    data_lifetime_years: 10       # how long the data must stay secret
    crypto_agility: medium        # high | medium | low | hardcoded
    criticality: high
    crypto:
      protocol: TLS 1.2
      key_exchange: ECDHE-P256
      signature: RSA-2048
      cipher: AES-128-GCM
      hash: SHA-256
```

See [`templates/manual_input.yaml`](templates/manual_input.yaml) for every allowed value.

Systems that are at risk but can't be migrated soon (hard-coded crypto, no vendor PQC release) get **interim
controls** in the output: isolate, front with a PQC gateway, tunnel, and track a dated exception. When you apply
them, list them under `compensating_controls` and the *Interim protection* phase moves forward. The risk score
doesn't drop, because the crypto is still vulnerable.

### Discover instead of typing

```bash
pip install -e '.[scan]'
pqc-compass scan-certs /etc/ssl/certs -o certs.yaml      # offline: parse PEM/DER certificates
pqc-compass scan-tls example.com:443 vpn.example.com:443 -o tls.yaml   # versions, cipher suites, groups
pqc-compass scan-ssh git.example.com:22 -o ssh.yaml       # key exchange, host keys, ciphers offered
pqc-compass scan-domain example.com -o example.yaml       # outside-in: find and probe a whole domain
```

`scan-domain` is the outside-in view: it finds the domain's public hosts from Certificate Transparency (crt.sh), MX
records and common names, then probes TLS on 443, mail with SMTP STARTTLS on 25, SSH on 22 (does it offer
`mlkem768x25519-sha256`?) and IKEv2 on UDP 500 for VPN-like names (does the gateway accept an ML-KEM additional key
exchange, RFC 9370?). The result is a starting inventory that `assess` turns into the full report. It lists what an
outside scan cannot see (internal PKI, code signing, HSMs, data at rest, site-to-site VPNs, origins behind a CDN):
add those systems by hand, which is where most of the quantum risk usually sits.

Scanner output is inventory YAML: review it, set exposure, data lifetime and `platform`, and merge it into your file.
`scan-tls` enumerates what each endpoint **accepts** (TLS versions, cipher suites, key-exchange groups including
X25519MLKEM768) and flags weak settings: TLS 1.0/1.1, RC4, 3DES, export, no forward secrecy, CBC-SHA1, no
hybrid ML-KEM group, and classical fallback still accepted (a future downgrade path). It also checks web PKI
hardening: HSTS, CAA records, Certificate Transparency SCTs, and flags the obsolete HPKP header.
For each system you can record how TLS inspection sees the traffic (`tls_inspection`: none / inline / passive,
ML-KEM support of the inspection device, decrypt mirroring); an inspection device without ML-KEM is flagged
because it would strip PQC. Only scan systems you are authorised to test.

### Where to change it

Each system with quantum-vulnerable key exchange gets a playbook in `remediation.md`: the exact file, Group Policy
path or setting for its platform (nginx, Apache, HAProxy, OpenSSL, Windows/IIS, Java, OpenSSH, strongSwan,
appliances), the version it needs, and a safe rollout:

1. **Observe**: log what clients negotiate and list legacy clients that would break;
2. **Visibility**: check that IDS / NGFW / TLS-inspection tools support ML-KEM, or move monitoring to logs at the
   TLS termination point (passive decryption with server keys does not work with forward secrecy or PQC);
3. **Hybrid**: offer `X25519MLKEM768` first with a classical fallback, remove weak suites;
4. **Enforce** (optional): PQC-only once legacy traffic is gone.

```nginx
# nginx built with OpenSSL 3.5+
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

## How the score works

The score follows **NIST SP 800-30 Rev.1** with **FIPS 199** impact levels. For each security objective
(confidentiality, integrity) that has quantum-vulnerable, broken or unclassified crypto:

- **Likelihood** = SP 800-30 Table G-5 of the likelihood of initiation (from exposure) and the likelihood of adverse
  impact (broken today, or Mosca's ratio `(data lifetime + migration time) / years to CRQC`, one level up without
  forward secrecy, one level down for signatures).
- **Impact** = FIPS 199 low / moderate / high from criticality, or set per system (`impact_confidentiality`,
  `impact_integrity`, up to `very-high`); PKI and code signing get Very High integrity impact.
- **Risk level** = SP 800-30 Table I-2 of likelihood and impact; the system takes the higher of the two (high-water
  mark).

The 0-100 score lies inside SP 800-30's range for that level (Very Low 0-4, Low 5-20, Moderate 21-79, High 80-95,
Very High 96-100); a documented context (lifetime, exposure, agility, criticality, forward secrecy) only orders
systems within the level. Quantum-safe crypto scores 0. The CRQC year is a threat scenario (early 2030, moderate
2035, late 2040 or any year), set separately from regulatory deadlines. See
[docs/methodology.md](docs/methodology.md#3-risk-score-corerisk_enginepy-nist-sp-800-30-and-fips-199) for what is
NIST-defined and what is our calibration.

**Three readiness measures, not one.** Component readiness is easy to read but flattered by symmetric crypto
(80 AES + 20 RSA = 80%). The report also shows the share of *critical systems* whose asymmetric crypto is
quantum-safe, a *risk-weighted* readiness (criticality × exposure × role), and the **critical blockers** by name.
In the example bank's second run: 69.6% of components, 54.7% risk-weighted, 12.5% of critical systems.

**Regulatory profiles.** Roadmap deadlines follow a profile: `reference` (default, not a legal requirement),
`us-federal`, `us-nss` (CNSA 2.0), `eu`, `uk`, `canada`, `australia`, `uae`, plus sector, risk appetite and your
regulator's own dates (`organization.deadlines`). Each system is flagged when its migration estimate passes its
deadline.

**Claims need evidence.** A vendor or device "supports PQC" counts in full only once verified
(`pqc_support_verified`, vendor `verified`); until then it gets no more credit than "unknown" and shows as a blocker.

**Forward secrecy is not quantum safety.** ECDHE stops a stolen server key from decrypting old traffic, but it is
elliptic-curve, so a quantum computer can still solve each recorded key exchange. Only hybrid ML-KEM
(X25519MLKEM768) protects against both. The report explains this per system.

Full rules, weights and references: [`docs/methodology.md`](docs/methodology.md).

## Roadmap phases

| # | Phase | Target |
|---|---|---|
| 0 | Foundation: inventory, owners, governance, resolve unknowns | +3 months |
| 1 | Quick wins: remove crypto broken today (TLS 1.0/1.1, SHA-1, 3DES, RSA-1024) | +6 months |
| 2 | Interim protection: isolate, tunnel and track exceptions for at-risk systems that can't migrate soon | +6 months |
| 3 | Key establishment: hybrid ML-KEM (X25519MLKEM768) for TLS, VPN, SSH | profile date (reference: end of 2029) |
| 4 | Data at rest, applications, crypto-agility | profile date (reference: end of 2030) |
| 5 | Signatures and PKI: ML-DSA, SLH-DSA, LMS/XMSS | profile date (reference: end of 2031; all by 2035) |

### Hardware, MACsec and VPN preshared keys

- **Hardware gaps:** record `hardware_pqc_support` (yes / update / no / unknown), `end_of_support` and
  `replacement_cost` per device. The roadmap gets a replacement plan: replace at the normal refresh when end of support
  comes before the PQC deadline, flag devices that will still be in service after it, and sum the budget per year.
- **MACsec / EAP-TLS:** asset type `macsec`. The data path (GCM-AES) is symmetric; the playbook covers GCM-AES-XPN-256 and
  EAP-TLS 1.3 with ML-KEM for 802.1X-derived keys.
- **Post-quantum preshared keys:** `X25519+PSK` (WireGuard `PresharedKey`) or `ECDH-P384+PPK` (IKEv2, RFC 8784) count as
  hybrid, and VPNs that can't do ML-KEM yet get this as their interim step.

## Prepare for the break

The question is not only whether your crypto is secure today, but how fast you can replace it. The *Break simulation*
page (and `break_simulation.json`, `emergency_playbook.md`) takes a scenario:

| Scenario | What breaks |
|---|---|
| `crqc` | A quantum computer arrives: every RSA, ECC and DH key exchange and signature |
| `rsa` | RSA of any size |
| `ecc` | ECDH, ECDSA, EdDSA (hybrid ML-KEM still holds through its PQC half) |
| `lattice` | ML-KEM / ML-DSA (hybrids keep their classical half) |
| `sha256` | SHA-256 (hashes and MACs) |

and shows the systems hit, the estimated days to replace each (from `crypto_agility`, hardware and vendor facts),
the work per owner team, the time to recover, which critical systems can be fixed within 72 hours, and which would
fail because the crypto is hard-coded. It generates the emergency playbook: roles, hour 0-4 / 4-24 / 24-72 timeline,
systems in order with action and rollback. Run it as a tabletop exercise, record real change times, and update the
inventory; recoverability is part of the crypto-agility score.

![Break simulation](docs/break-simulation.png)

## Vendors

Add a `vendors:` list (name, `pqc_roadmap`, `pqc_available`, `agility_commitment`, `support_until`,
`contract_renewal`) and set `vendor:` on systems. Each vendor gets a rating and actions, for example contract clauses
at the next renewal: PQC by a date, algorithms changeable by configuration, a CBOM with each release, notification of
crypto vulnerabilities. Vendors named on systems but not described are flagged as not assessed.
`vendor_questionnaire.xlsx` (one sheet per vendor) and `.md` hold the questions behind those fields, prefilled with
what is known; each answer names the inventory field it goes into.

## Test before switching, and a policy to govern it

`test_plan.md` lists, for each system with asymmetric crypto, what to prove before switching: interoperability,
performance and size, rollback, crypto module validation, the negotiated algorithm measured on the wire, and the
signature chain. Record results per system (`pqc_tests: {interop: passed, performance: failed}` or the Test columns on
the Excel Systems sheet); a system is *ready to switch* when every applicable test has passed. `crypto_policy.md` is a
draft policy built from the assessment: approved and disallowed algorithms (NIST IR 8547, FIPS 203/204/205,
SP 800-208), the profile's deadlines, crypto-agility and third-party requirements, testing and exceptions.

## Outputs

| File | What it is |
|---|---|
| `cbom.cdx.json` | CycloneDX 1.7 CBOM: systems, crypto assets, dependencies, quantum status as properties |
| `risk_register.csv` / `.json` | Ranked systems with score, priority, findings and top action |
| `roadmap.md` / `.json` | Phases, requirements checklist, work items by risk, progress % |
| `remediation.md` / `.json` | Per-system playbook: where to change it, prerequisites, observe / visibility / hybrid / enforce config |
| `break_simulation.json` | Every break scenario: systems hit, days per system, owners, time to recover |
| `emergency_playbook.md` | Emergency replacement playbook for the quantum-computer scenario (roles, timeline, order, rollback) |
| `vendor_risk.json` | Vendor ratings, issues and contract / procurement actions (also in `roadmap.md`) |
| `vendor_questionnaire.xlsx` / `.md` | PQC questionnaire per vendor, prefilled, answers mapped to inventory fields |
| `test_plan.md` / `.json` | Pre-switch tests per system with recorded results and "ready to switch" |
| `crypto_policy.md` | Draft cryptography and PQC transition policy built from the assessment |
| `assessment.xlsx` | Live Excel assessment prefilled with this inventory: edit it and the results recalculate |
| `results.xlsx` | Static workbook with every result table, filterable and colour-coded |
| `bi/*.csv`, `bi-data.zip` | Tidy tables for Power BI / Tableau (schema in docs/bi/schema.md) |
| `agility.json` | Crypto-agility score, maturity level, next-level requirements, per-system factors and blockers |
| `hardware_plan.json` | Devices that need a PQC update or replacement, due dates aligned to end of support, budget per year (also in `roadmap.md`) |
| `dashboard.html` | Self-contained visual report (no internet needed) |
| `summary.md` | Executive summary (deterministic text from the results) |
| `history.json` | Run history for trend tracking (with `--history`) |

Use `--fail-under 80` in CI to fail a pipeline when readiness drops below a target.

## Data for Power BI or Tableau

Each assessment also writes `results.xlsx` (every table, filterable) and tidy CSV tables in `bi/` / `bi-data.zip`,
with `organization` and `assessment_date` on every row so runs can be appended. The web app serves them at
`GET /api/org/<org>/bi/<table>.csv` (`?run=<id>`, `?scope=all` for every run) and `GET /api/org/<org>/bi.zip`.
Columns are described in [`docs/bi/schema.md`](docs/bi/schema.md) and are only added, never renamed. Connect
Power BI or Tableau to these files or URLs if you already use them; the live Excel assessment above needs neither.

## Status and roadmap

Version 0.1.0, see [CHANGELOG.md](CHANGELOG.md). Planned next: testssl.sh JSON import, CDN vs origin detection,
certificate hygiene checks (expiry, renewal automation, shared wildcard keys, DKIM key size), import from
source-code crypto scanners.

## Contributing and security

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in
[SECURITY.md](SECURITY.md). Never attach a real crypto inventory to an issue.

## References

NIST IR 8547 (final, Oct 2026) · FIPS 203/204/205 · NIST SP 1800-38 · NIST SP 800-208 · OMB M-26-15 · NSA PQC advisory (Dec 2026) ·
CISA PQC product categories (Jan 2026) · CycloneDX 1.7 CBOM. Details in [`docs/methodology.md`](docs/methodology.md).

## License

MIT
