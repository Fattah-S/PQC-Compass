# PQC-Compass

**Find your quantum-vulnerable crypto, see what to fix first, and track your progress to post-quantum cryptography.**

PQC-Compass takes a simple inventory of the systems an organisation runs (TLS endpoints, VPNs, certificates,
databases, apps) and produces:

1. a **CycloneDX 1.7 CBOM** (Cryptography Bill of Materials), schema-valid;
2. a **risk register** ranked by a transparent quantum-risk score (harvest-now-decrypt-later aware);
3. a **phased migration roadmap** with requirements, owners and target dates aligned to NIST IR 8547;
4. a **readiness dashboard** with metrics you can track across re-assessments.

Classification is **rule-based** (NIST IR 8547 final, FIPS 203/204/205). An optional LLM, local by default,
only writes the executive summary. It never decides what is vulnerable. Everything runs **offline**.

![Dashboard](docs/dashboard.png)

## Quick start

```bash
pip install -e .            # Python 3.10+
pqc-compass init my_org.yaml           # writes a commented template
# ...fill in your systems...
pqc-compass assess my_org.yaml -o output --history history.json
open output/dashboard.html
```

Try it with the fictional example bank:

```bash
pqc-compass assess examples/nile_bank.yaml         -o out/2026-12 --history out/history.json
pqc-compass assess examples/nile_bank_2027-06.yaml -o out/2027-06 --history out/history.json
```

The second run shows readiness rising from **44.7% to 69.6%** after the bank moves its web, API and VPN key
exchange to hybrid ML-KEM. Sample outputs are in [`docs/sample-output/`](docs/sample-output/).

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
```

Scanner output is inventory YAML: review it, set exposure, data lifetime and `platform`, and merge it into your file.
`scan-tls` enumerates what each endpoint **accepts** (TLS versions, cipher suites, key-exchange groups including
X25519MLKEM768) and flags weak settings: TLS 1.0/1.1, RC4, 3DES, export, no forward secrecy, CBC-SHA1, and no
hybrid ML-KEM group. Only scan systems you are authorised to test.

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

```
score = 100 × V × min(1, 0.40·L + 0.25·E + 0.20·A + 0.15·C + 0.15·P)
```

- **V**: algorithm vulnerability. A gate, so quantum-safe crypto scores 0. Key exchange counts more than signatures
  because recorded traffic can be decrypted later.
- **L**: Mosca's inequality, `(data lifetime + migration time) / years to CRQC` (default horizon 2035, `--crqc-year`).
- **E**: exposure. **A**: crypto-agility. **C**: criticality.
- **P**: no forward secrecy (static RSA key exchange). One stolen private key decrypts every recorded session.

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
| 3 | Key establishment: hybrid ML-KEM (X25519MLKEM768) for TLS, VPN, SSH | end of 2029 |
| 4 | Data at rest, applications, crypto-agility | end of 2030 |
| 5 | Signatures and PKI: ML-DSA, SLH-DSA, LMS/XMSS | end of 2031 (all by 2035) |

### Hardware, MACsec and VPN preshared keys

- **Hardware gaps:** record `hardware_pqc_support` (yes / update / no / unknown), `end_of_support` and
  `replacement_cost` per device. The roadmap gets a replacement plan: replace at the normal refresh when end of support
  comes before the PQC deadline, flag devices that will still be in service after it, and sum the budget per year.
- **MACsec / EAP-TLS:** asset type `macsec`. The data path (GCM-AES) is symmetric; the playbook covers GCM-AES-XPN-256 and
  EAP-TLS 1.3 with ML-KEM for 802.1X-derived keys.
- **Post-quantum preshared keys:** `X25519+PSK` (WireGuard `PresharedKey`) or `ECDH-P384+PPK` (IKEv2, RFC 8784) count as
  hybrid, and VPNs that can't do ML-KEM yet get this as their interim step.

## Outputs

| File | What it is |
|---|---|
| `cbom.cdx.json` | CycloneDX 1.7 CBOM: systems, crypto assets, dependencies, quantum status as properties |
| `risk_register.csv` / `.json` | Ranked systems with score, priority, findings and top action |
| `roadmap.md` / `.json` | Phases, requirements checklist, work items by risk, progress % |
| `remediation.md` / `.json` | Per-system playbook: where to change it, prerequisites, observe / visibility / hybrid / enforce config |
| `hardware_plan.json` | Devices that need a PQC update or replacement, due dates aligned to end of support, budget per year (also in `roadmap.md`) |
| `dashboard.html` | Self-contained visual report (no internet needed) |
| `summary.md` | Executive summary |
| `history.json` | Run history for trend tracking (with `--history`) |

Use `--fail-under 80` in CI to fail a pipeline when readiness drops below a target.

### Executive summary with a local LLM (optional)

```bash
ollama pull llama3.1
pqc-compass assess my_org.yaml --advisor ollama --model llama3.1
```

The model sees only the computed results and is told not to change them. Inventory data stays on your machine.

## Project status and next steps

MVP (v0.1): manual inventory, rule-based classifier, risk engine, roadmap, CBOM, dashboard, history,
certificate scanner, TLS scanner (versions, suites, groups), cipher-suite hygiene, per-platform remediation
playbook with client-compatibility rollout, local LLM summary.

Planned:
- testssl.sh JSON import (complete legacy cipher sweep)
- crt.sh / Certificate Transparency discovery
- SSH and IKE probing, source-code crypto detection (import existing CBOM tools' output)
- Import of existing CycloneDX CBOMs from build pipelines
- Configurable weights via YAML; more report languages

## Development

```bash
pip install -e '.[dev]'
pytest
ruff check .
```

## References

NIST IR 8547 (final, Oct 2026) · FIPS 203/204/205 · NIST SP 1800-38 · NIST SP 800-208 · OMB M-26-15 · NSA PQC advisory (Dec 2026) ·
CISA PQC product categories (Jan 2026) · CycloneDX 1.7 CBOM. Details in [`docs/methodology.md`](docs/methodology.md).

## License

MIT
