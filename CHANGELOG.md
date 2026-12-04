# Changelog

All notable changes are listed here. The project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed (methodology review)
- Risk score: the four base weights sum to 1 (validated); missing forward secrecy takes 15% of the remaining
  headroom instead of a fifth weight inside a cap, so scores no longer saturate early (cap hit in 2 of 2,016 factor
  combinations instead of 38). Scenario tests on ten realistic systems.
- Threat horizon separated from regulatory deadlines: CRQC scenarios (early 2030, moderate 2035, late 2040 or any
  year) for Mosca's inequality; regulatory profiles (reference, US federal, CNSA 2.0, EU, UK, Canada, Australia,
  UAE) with sector, risk appetite and organisation overrides for roadmap, hardware and vendor dates.
- Readiness: component, critical-system and risk-weighted readiness, critical blockers with reasons, and a
  deadline-at-risk flag per system.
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
