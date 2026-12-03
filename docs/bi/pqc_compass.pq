// PQC-Compass: Power Query (M) for Power BI Desktop or Excel.
// Use: Home > Transform data > New Source > Blank Query > Advanced Editor, paste ONE section per query,
// and name each query after the table (Systems, Components, ...). Create the parameter first.
//
// Parameter "PqcSource" (Home > Manage Parameters > New, type Text). Either:
//   a folder that holds the CSV files, e.g.  C:\pqc\output\bi\
//   or the web API base for one organisation, e.g.  https://pqc.example.internal/api/org/nile-example-bank/bi/
// For trends from the web app, add  ?scope=all  through the PqcQuery parameter below.
//
// Parameter "PqcQuery" (Text): "" for the latest assessment, "?scope=all" for every assessment.

// ---- query: PqcLoad (a function used by the table queries) ----
(table as text, types as list) as table =>
let
    IsWeb = Text.StartsWith(PqcSource, "http"),
    Raw = if IsWeb
          then Web.Contents(PqcSource & table & ".csv" & PqcQuery)
          else File.Contents(PqcSource & table & ".csv"),
    Csv = Csv.Document(Raw, [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]),
    Promoted = Table.PromoteHeaders(Csv, [PromoteAllScalars = true]),
    Present = List.Select(types, each List.Contains(Table.ColumnNames(Promoted), _{0})),
    Typed = Table.TransformColumnTypes(Promoted, Present, "en-US")
in
    Typed

// ---- query: Systems ----
let
    Source = PqcLoad("systems", {
        {"assessment_date", type date}, {"data_lifetime_years", type number}, {"risk_score", type number},
        {"readiness_pct", type number}, {"agility_score", type number}, {"hndl_at_risk", type logical},
        {"no_forward_secrecy", type logical}, {"interim_needed", type logical}, {"interim_applied", type logical},
        {"tls_issue_count", Int64.Type}})
in
    Source

// ---- query: Components ----
let
    Source = PqcLoad("components", {{"assessment_date", type date}, {"quantum_ready", type logical}, {"nist_level", Int64.Type}})
in
    Source

// ---- query: Findings ----
let
    Source = PqcLoad("findings", {{"assessment_date", type date}})
in
    Source

// ---- query: TlsIssues ----
let
    Source = PqcLoad("tls_issues", {{"assessment_date", type date}})
in
    Source

// ---- query: Phases ----
let
    Source = PqcLoad("phases", {{"assessment_date", type date}, {"phase", Int64.Type}, {"progress_pct", type number},
                                {"in_scope", Int64.Type}, {"done", Int64.Type}, {"open_items", Int64.Type}})
in
    Source

// ---- query: WorkItems ----
let
    Source = PqcLoad("work_items", {{"assessment_date", type date}, {"phase", Int64.Type}, {"risk_score", type number}})
in
    Source

// ---- query: Vendors ----
let
    Source = PqcLoad("vendors", {{"assessment_date", type date}, {"system_count", Int64.Type},
                                 {"max_risk_score", type number}, {"assessed", type logical}})
in
    Source

// ---- query: SimulationSummary ----
let
    Source = PqcLoad("simulation_summary", {{"assessment_date", type date}, {"systems_hit", Int64.Type},
        {"degraded", Int64.Type}, {"unaffected", Int64.Type}, {"time_to_recover_days", Int64.Type},
        {"critical_fixed_72h_pct", type number}, {"recoverability", type number}})
in
    Source

// ---- query: Simulation ----
let
    Source = PqcLoad("simulation", {{"assessment_date", type date}, {"days", Int64.Type}, {"hardcoded", type logical}})
in
    Source

// ---- query: History ----
let
    Source = PqcLoad("history", {{"assessment_date", type date}, {"readiness_pct", type number},
        {"risk_reduction_pct", type number}, {"assets_ready_pct", type number}, {"total_risk_score", type number},
        {"agility_score", type number}, {"agility_level", Int64.Type}})
in
    Source
