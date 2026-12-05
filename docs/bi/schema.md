# BI data schema (version 1)

PQC-Compass writes the same tables three ways:

- `bi/<table>.csv` and `bi-data.zip` in every `assess` output folder;
- sheets in `results.xlsx`;
- the web API: `GET /api/org/<org>/bi/<table>.csv` (or `.json`), latest assessment by default,
  `?run=<id>` for one run, `?scope=all` for every assessment (one per date, latest upload wins);
  `GET /api/org/<org>/bi.zip` for all tables.

Rules: UTF-8, comma-separated, header row, booleans as `true`/`false`, dates as `YYYY-MM-DD`, empty string when a
value is not known. Every row carries `organization` and `assessment_date`, so tables from several assessments can be
appended. Columns are only ever added, never renamed or removed, within a schema version.

**Keys and relationships.** A system is identified by (`organization`, `assessment_date`, `asset_id`). Link
`components`, `findings`, `tls_issues`, `work_items`, `hardware` and `simulation` to `systems` on those three columns
(many-to-one). `vendors.vendor` matches `systems.vendor`. `history` and `agility` have one row per assessment.

| Table | One row per | Columns |
|---|---|---|
| `systems` | system | asset_id, name, type, owner, exposure, criticality, crypto_agility, platform, vendor, data_lifetime_years, risk_score (0-100, inside the NIST SP 800-30 range of its level), priority (critical/high/medium/low/none), risk_level (SP 800-30: Very Low..Very High or None), impact_confidentiality, impact_integrity, readiness_pct, worst_status, hndl_at_risk, no_forward_secrecy, agility_score (0-100), interim_needed, interim_applied, hardware_pqc_support, pqc_support_verified, critical, needed_by, deadline_at_risk, blockers, end_of_support, tls_issue_count |
| `components` | algorithm in a role on a system | asset_id, role, algorithm, family, status (broken/vulnerable/unknown/hybrid/resistant), quantum_ready, nist_level |
| `findings` | open finding | asset_id, role, algorithm, status, kind (current/transition/review), urgency (P1/P2/P3 for transition), recommendation |
| `tls_issues` | TLS / web PKI / inspection issue | asset_id, severity (high/medium/info), code, detail, fix |
| `phases` | roadmap phase | phase, phase_key, title, target, progress_pct, in_scope, done, open_items |
| `work_items` | open roadmap item | phase, phase_key, asset_id, owner, role, current, status, action, risk_score, priority |
| `hardware` | device needing PQC update/replacement | asset_id, owner, support, end_of_support, needed_by, due, action, status (on-track/at-risk/out-of-support/ask-vendor), reason, cost, score |
| `vendors` | vendor | vendor, rating (high/medium/low), systems (`;`-separated), system_count, needed_by, max_risk_score, pqc_roadmap, pqc_available, agility_commitment, support_until, contract_renewal, assessed, issues, actions |
| `simulation_summary` | break scenario | scenario (crqc/rsa/ecc/lattice/sha256), title, systems_hit, degraded, unaffected, time_to_recover_days, critical_fixed_72h_pct, recoverability (0-1) |
| `simulation` | system hit in a scenario | scenario, asset_id, owner, criticality, impact (broken/degraded), days, wave, hardcoded, action |
| `agility` | assessment | agility_score, level (1-5), level_name, next_level, process_reassessment_cadence, process_automated_discovery, process_unknowns_resolved, process_recoverability, pqc_bases |
| `history` | assessment date | readiness_pct, risk_reduction_pct, critical_readiness_pct, weighted_readiness_pct, assets_ready_pct, total_risk_score, agility_score, agility_level |
