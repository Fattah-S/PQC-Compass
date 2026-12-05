# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Outside-in scanning: `scan-domain` (hosts from Certificate Transparency, MX and common names; TLS, SMTP STARTTLS,
  SSH and IKEv2 probes; lists what cannot be seen from outside), `scan-ssh` (SSH algorithm lists, ML-KEM hybrid key
  exchange), IKEv2 ML-KEM additional key exchange probe (RFC 9370) and `starttls="smtp"` in the TLS probe.
- Findings tagged current (exploitable today) or transition (P1/P2/P3) or review, in the register, BI, summary,
  dashboard and Excel.
- PQC test plan per system (`test_plan.md` / `.json`): interoperability, performance and size, rollback, crypto
  module validation, negotiated algorithm and signature chain, with system-specific steps; results recorded with
  `pqc_tests` and "ready to switch" per system. Excel: Test columns on Systems and a Test plan sheet (checked in CI).
- Vendor PQC questionnaire (`vendor_questionnaire.xlsx`, one sheet per vendor, and `.md`), prefilled, each answer
  mapped to its inventory field.
- Draft crypto policy (`crypto_policy.md`) built from the assessment: approved and disallowed algorithms, profile
  deadlines, crypto-agility and third-party requirements, testing and exceptions.

### Fixed
- SSH host-key names were classified as quantum-safe (`ssh-ed25519`, `ssh-rsa` matched the SSH protocol rule); now
  EdDSA / RSA, and `ssh-rsa` (SHA-1 signatures) is broken. `diffie-hellman-group14` (2048-bit) was rated broken and
  `group1` (1024-bit) vulnerable; the group number is now mapped to its size.

### Changed (methodology review)
- Risk score based on NIST SP 800-30 Rev.1 and FIPS 199: per security objective, likelihood (Table G-5: initiation
  from exposure, adverse impact from algorithm status and Mosca's ratio) and FIPS 199 impact give the level of risk
  (Table I-2); the system takes the highest (high-water mark). The score lies in SP 800-30's semi-quantitative
  range for that level and priority follows the level (critical = Very High, high = High, medium = Moderate).
  New optional `impact_confidentiality` / `impact_integrity` per system; PKI and code signing get Very High integrity
  impact. The methodology lists what is NIST-defined and what is calibration.
- Context weights (used only to order systems within a NIST level) sum to 1 (validated); missing forward secrecy
  takes 15% of the remaining headroom, so the context never saturates early. Scenario tests on ten realistic systems.
- Threat horizon separated from regulatory deadlines: CRQC scenarios (early 2030, moderate 2035, late 2040 or any
  year) for Mosca's inequality; regulatory profiles (reference, US federal, CNSA 2.0, EU, UK, Canada, Australia,
  UAE) with sector, risk appetite and organisation overrides for roadmap, hardware and vendor dates.
- Readiness: component, critical-system and risk-weighted readiness, critical blockers with reasons, and a
  deadline-at-risk flag per system.
- Review fixes: Table G-5 cell (Very Low initiation x Moderate adverse impact = Very Low) corrected after checking
  NIST SP 1800-1E; EU profile gets a 2030 signature date for PKI and code signing (`trust_anchors` milestone,
  overridable); vendor and hardware plans reuse each system's deadline; the Excel vendor rating now follows the
  engine's rules (it used one key-establishment date for every vendor and missed the high-risk-system rule) and is
  checked in CI; the risk-removed worst case counts only the objectives a system has crypto for.
- PQC claims from vendors and devices count in full only once verified (`pqc_support_verified`, vendor `verified`).
- The Excel assessment implements all of the above and stays equal to the engine (checked in CI); its formulas no
  longer rely on array coercion of empty cells.

## [0.1.0] - 2026-12-03

First public release.

### Assessment engine
- Inventory as YAML, or import of any CycloneDX 1.6 / 1.7 CBOM (JSON); CycloneDX 1.7 CBOM export (schema-valid).
- Rule-based classification aligned with NIST IR 8547 (final), FIPS 203/204/205, SP 800-208, SP 800-131A;
  PQC families (lattice, code-based, hash-based), broken candidates (SIKE/SIDH, Rainbow), hybrids (X25519MLKEM768,
  sntrup761x25519, post-quantum PSK / RFC 8784).
- Quantum-risk score with Mosca / harvest-now-decrypt-later, exposure, agility, criticality and forward secrecy.
- Phased roadmap (foundation, quick wins, interim protection, key establishment, data and agility, signatures/PKI)
  with progress per phase.
- Crypto-agility score (0-100) and maturity level (1 Initial ... 5 Agile) with next-level requirements and blockers;
  warning when all PQC relies on one hard problem.

### Remediation and resilience
- Per-platform remediation playbooks (nginx, Apache, HAProxy, OpenSSL, Windows, Java, OpenSSH, strongSwan,
  WireGuard, MACsec, appliances): observe, security visibility, hybrid, enforce.
- TLS scanning of versions, cipher suites and groups; web PKI checks (HSTS, CAA, Certificate Transparency; HPKP
  flagged as obsolete); downgrade findings; TLS inspection status.
- Hardware PQC-support gaps and replacement plan with budget.
- Break simulation (quantum computer, RSA, ECC, lattice, SHA-256) with time to recover, and an emergency
  replacement playbook for tabletop exercises and the BCP.
- Third-party / vendor risk with contract actions.

### Delivery
- Self-hosted web app: upload, every run stored (SQLite), journey dashboard, break-simulation page, optional login.
- Live Excel assessment (`templates/PQC-Compass-Assessment.xlsx`, `pqc-compass workbook`, web download): input
  sheets with dropdowns and formula-driven results, roadmap progress, agility level, break simulation and a
  dashboard with charts; no macros. Checked against the Python engine by recalculating it in LibreOffice in CI.
- Static HTML dashboard, Markdown and JSON reports, a static results workbook, tidy CSV tables and a read-only API
  for BI tools.
- Docker image definition; CLI `init`, `assess`, `workbook`, `scan-certs`, `scan-tls`, `serve`.

[0.1.0]: https://github.com/Fattah-S/PQC-Compass/releases/tag/v0.1.0
