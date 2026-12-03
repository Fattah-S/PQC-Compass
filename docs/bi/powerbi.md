# Power BI dashboard guide

Build an interactive PQC / crypto-agility dashboard from the PQC-Compass tables in about 15 minutes.
This is a guide with ready-to-paste Power Query and DAX, not a `.pbit` template file.

## 1. Load the data

1. Run an assessment (`pqc-compass assess ... -o output`) or use the web app.
2. Power BI Desktop > *Transform data* > *Manage Parameters* > create two Text parameters:
   - `PqcSource`: the folder with the CSV files, ending with a backslash (e.g. `C:\pqc\output\bi\`), or the web API
     base for an organisation (e.g. `https://pqc.example.internal/api/org/<org>/bi/`).
   - `PqcQuery`: empty for the latest assessment, `?scope=all` (web API only) for every assessment.
3. Paste each section of [`pqc_compass.pq`](pqc_compass.pq) into its own blank query (Advanced Editor) and give it
   the name shown in the file (`PqcLoad` first, then `Systems`, `Components`, ...). *Close & Apply*.
4. If the web app uses basic login, choose *Basic* authentication when Power BI asks. Schedule refresh through an
   on-premises data gateway if the server is internal.

For a trend across assessments from files instead of the API, put each run's `bi` folder side by side and use
*Get data > Folder*, then *Combine*; every row already has `assessment_date`.

## 2. Relationships

Model view: link `Systems` to `Components`, `Findings`, `TlsIssues`, `WorkItems`, `Simulation` on `asset_id`
(one-to-many, single direction). With `?scope=all`, add a column `system_key = [assessment_date] & "|" & [asset_id]`
in each table and relate on it instead. Leave `History`, `Phases`, `Vendors`, `SimulationSummary` unrelated (or
relate on `assessment_date` through a date table).

## 3. Measures

Paste the measures from [`measures.dax`](measures.dax).

## 4. Suggested pages

| Page | Visuals |
|---|---|
| **Overview** | Cards: Readiness %, Latest agility score, Agility change, HNDL at-risk systems, Time to recover (days), High-risk vendors. Line chart: History[assessment_date] vs readiness_pct, risk_reduction_pct, agility_score. |
| **Risk heatmap** | Matrix: rows Systems[criticality], columns Systems[exposure], values Average risk score, conditional formatting (background colour scale). Table of systems sorted by risk_score with priority colours. |
| **Crypto status** | Stacked bar: Components[role] by count of rows, legend Components[status]. Slicer on family. |
| **Roadmap** | Bar: Phases[title] vs progress_pct (sorted by phase). Table: WorkItems filtered by phase slicer, with owner and action. |
| **Prepare for the break** | Slicer: Simulation[scenario]. Bar: Simulation[asset_id] vs days, colour by wave. Card: Time to recover. Table of hard-coded systems (hardcoded = true). |
| **Vendors** | Table: Vendors with rating colour, needed_by, issues, actions. |

Suggested colours (match the PQC-Compass reports): critical `#B42318`, high `#D9822B`, medium `#B8A021`,
low `#5F8F6F`; broken `#C0392B`, vulnerable `#D9822B`, hybrid `#2A9D8F`, resistant `#2E7D4F`.
Save the result as your own `.pbit` template to reuse it for every organisation.
