# Tableau dashboard guide

The PQC-Compass tables work in Tableau Desktop / Cloud / Server without changes. This is a guide, not a `.twb` file.

## 1. Connect

- **Files:** *Connect > Text file*, pick `bi/systems.csv`. Drag the other CSVs from the same folder onto the canvas.
- **Live from the web app:** download `GET /api/org/<org>/bi.zip?scope=all`
  on a schedule (e.g. a small script or Tableau Prep flow) into a folder Tableau reads, or connect Tableau Prep to the
  CSV URLs. Every row has `organization` and `assessment_date`, so appending runs is safe.

## 2. Relationships (logical layer)

Make `systems` the base table and relate `components`, `findings`, `tls_issues`, `work_items`, `simulation` to it on
`asset_id` **and** `assessment_date` (and `organization` if you mix organisations). Keep `history`, `phases`,
`vendors`, `simulation_summary` as separate data sources or related on `assessment_date`.

## 3. Calculated fields

```
Readiness %        SUM(IIF([quantum_ready], 1, 0)) / COUNT([algorithm]) * 100      (components)
Priority order     CASE [priority] WHEN "critical" THEN 1 WHEN "high" THEN 2 WHEN "medium" THEN 3 WHEN "low" THEN 4 ELSE 5 END
Wave order         CASE [wave] WHEN "72 hours" THEN 1 WHEN "30 days" THEN 2 WHEN "90 days" THEN 3 ELSE 4 END
Latest assessment  { FIXED : MAX([assessment_date]) } = [assessment_date]
```

## 4. Suggested sheets and dashboard

| Sheet | Build |
|---|---|
| Trend | history: `assessment_date` (exact date) on Columns; Measure Values readiness_pct, risk_reduction_pct, agility_score on Rows (line). |
| Risk heatmap | systems: `criticality` on Rows, `exposure` on Columns, AVG(risk_score) on Color (square marks), filter Latest assessment. |
| Crypto status | components: `role` on Rows, CNT on Columns, `status` on Color (stacked bars). |
| Roadmap | phases: `title` on Rows sorted by `phase`, `progress_pct` on Columns. |
| Break simulation | simulation: `scenario` as filter (single value list), `asset_id` on Rows sorted by `days`, `days` on Columns, `wave` on Color. |
| Vendors | vendors: text table with `rating` on Color. |

Combine them on one dashboard with `scenario` and `organization` filters applied to all sheets. Use the same colours
as in `powerbi.md`.
