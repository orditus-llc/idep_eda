# iDEP telemetry analysis

An analysis of usage telemetry from [iDEP](https://bioinformatics.sdstate.edu/idep/) 2.5.0, a Shiny app for gene expression analysis. It looks at when people use iDEP, how they move through its tabs, where errors and crashes happen, and which settings they change.

Everything runs inside one Quarto document, `telemetry_insights.qmd`: there are no separate cleaning scripts. The same telemetry snapshot is also used by the nginx analysis (`nginx_analysis/03_clean_telemetry.R`).

## Data

The telemetry data isn't in this repository (`data_sets/` stays local). Each snapshot is a SQLite file, `idep_telemetry_<date>.sqlite`, with one table, `event_log`, with columns `time`, `app_name`, `session`, `type` and `details` (JSON). The report opens it read-only.

## Setup (once)

1. Install the R packages:
   ```r
   install.packages(c("DBI", "RSQLite", "dplyr", "tidyr", "ggplot2", "knitr", "rmarkdown"))
   ```
2. Install [Quarto](https://quarto.org) to render the report.

## Run (for each new snapshot)

1. **Add the data.** Put the snapshot in `telemetry_analysis/data_sets/`. If SQLite left `-shm` and `-wal` files next to it, keep them with it.
2. **Point the report at it.** The file name is set in the `read-data` chunk of `telemetry_insights.qmd`. Change it to the new snapshot:
   ```r
   db_path <- "data_sets/idep_telemetry_12_7_2026.sqlite"
   ```
3. **Render the report** from this folder:
   ```
   quarto render telemetry_insights.qmd
   ```
   This writes `telemetry_insights.html`, a single self-contained file.
4. **Check the numbers in the text.** Most numbers in the findings are computed, but read the Summary and the findings after a new snapshot to make sure the wording still fits the data (for example, statements about trends or about when a bug stopped).

To work through it interactively, run the chunks in order in RStudio or VS Code. The data path also works when the working directory is the repo root.

## What the report does

**Data Wrangling** (the cleaning, in order):

1. Read every table in the database and preview it.
2. Clean the data: pull every JSON key out of `details` into its own column.
3. Add the current tab: tag every event with the tab the user was on, from the `navbar` switches (sessions start on Data).
4. Remove sessions with no activity: mark automatic events (species set at start-up, default panels when a tab opens, the dropdown burst on Data, Prep scatter axes set on data load) and drop sessions with no real user action.
5. Measure time on each tab: one row per tab visit, with pauses over 10 minutes capped at 10 minutes.
6. Group errors into incidents: errors in the same session and tab less than 2 seconds apart are one incident, labelled with the step before it and its most specific message.

**Initial Insights**: time of day, session length, errors, how users use iDEP, analysis paths, own data vs. demo data, and where iDEP falls short.

**Summary**: who is counted and the key findings.

## Files

| File | What it is |
|---|---|
| `telemetry_insights.qmd` | The analysis and report |
| `telemetry_insights.html` | The rendered report |
| `claude_memory.rmd` | Working notes on the data, the decisions made and the findings so far |
