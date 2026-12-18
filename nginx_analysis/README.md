# iDEP nginx analysis

Who uses iDEP (and the other Shiny apps on the server), from where, and who
comes back, based on the server's nginx access logs. The report is
`nginx_analysis.qmd`.

## Data handling

- **Raw logs and IP addresses never go into this repo.** `01_anonymize_nginx.R`
  is the only script that reads a raw log. It looks up each IP's location
  offline, replaces the IP with a salted hash (`ip_id`) and drops it.
- **The anonymized and clean `.rds` files don't go into the repo either.**
  They are pseudonymized, not anonymous, and belong in access-controlled
  storage. `.gitignore` covers logs, `.rds`/`.parquet`, `data_sets/`, `.Renviron`
  and salt files.
- Only code and aggregated output (charts, summary tables) are shared. Check
  the rendered HTML for row-level output before sharing it.

## Setup (once)

1. Install R packages:
   ```r
   install.packages(c("data.table", "openssl", "scales", "ggplot2", "knitr",
                      "plotly", "reactable", "htmltools", "crosstalk", "DBI", "RSQLite",
                      "rmarkdown"))
   ```
   and [Quarto](https://quarto.org) to render the report.
2. Download the free DB-IP Lite databases (city and ASN, CSV) from
   <https://db-ip.com/db/lite.php>:
   `dbip-city-lite-YYYY-MM.csv.gz` and `dbip-asn-lite-YYYY-MM.csv.gz`.
3. Add a secret salt to your **user** `.Renviron`. The shared salt is on the Orditus shared google drive, under Internships/Thomas.
4.  On Windows R reads
   `C:\Users\<you>\Documents\.Renviron`; elsewhere it's `~/.Renviron`.
   ```r
   salt <- paste(openssl::rand_bytes(32), collapse = "")
   cat("\nIDEP_IP_SALT=", salt, "\n", sep = "", file = "~/.Renviron", append = TRUE)
   rm(salt)
   ```
   Restart R and check `nchar(Sys.getenv("IDEP_IP_SALT"))` prints `64`.
   Back the salt up privately and **never change it**: the same salt gives
   the same `ip_id` for the same IP in every log, which is what makes
   "returning" work across snapshots. Never put it in a script, commit or
   message.
5. Optional: tell the scripts where your files are, in the same `.Renviron`.
   Anything not set defaults to `nginx_analysis/data_sets/` (gitignored).
   ```
   NGINX_RAW_DIR=<folder with the raw logs, nginx_log_*.txt>
   GEO_DB_DIR=<folder with the DB-IP downloads>
   IDEP_DATA_OUT=<folder for the anonymized and clean .rds files>
   TELEMETRY_DB=<path to idep_telemetry_*.sqlite>
   ```
   `TELEMETRY_DB` defaults to the newest `idep_telemetry_*.sqlite` in
   `telemetry_analysis/data_sets/`.

## Run (for each new log)

Run the steps in order from the repo root. Each script can also be run from
anywhere, or `source()`d in RStudio / VS Code.

1. **Add the inputs.** Put the new raw log (`nginx_log_<date>.txt`) in the
   raw-log folder. If the DB-IP files are more than a month or two old,
   download the current month's. For the telemetry parts of the report, put
   the matching telemetry snapshot (`idep_telemetry_<date>.sqlite`) in
   `telemetry_analysis/data_sets/` (or point `TELEMETRY_DB` at it).

2. **Anonymize the log** (~5 min):
   ```
   Rscript nginx_analysis/01_anonymize_nginx.R
   ```
   Parses the log, looks up each IP's country, city and network owner in the
   DB-IP files, flags campus networks, then replaces each IP with its salted
   `ip_id` and drops the IP. Writes `nginx_anon_<date>.rds` (tables
   `requests` and `ips`). Uses the newest `nginx_log_*.txt`; pass a file name
   to pick another. This is the only step that reads a raw log, so after it
   the raw log can go back to secure storage.

3. **Clean the logs:**
   ```
   Rscript nginx_analysis/02_clean_nginx.R
   ```
   Stacks every `nginx_anon_*.rds` into one table (the same salt gives the
   same `ip_id` in every log, so connections match across logs); pass file
   names to use only those. It labels which app each request was for and what
   kind of request it was, removes bots in layers (removed rows are kept and
   labelled in `removed_by`), builds one row per live app session with its
   traffic source, and collects landing page visits, uploads/downloads and
   local installs. Writes `nginx_clean_combined.rds` (or
   `nginx_clean_<date>.rds` for a single log).

4. **Summarize the telemetry:**
   ```
   Rscript nginx_analysis/03_clean_telemetry.R
   ```
   Reduces iDEP's own event log to one row per telemetry session (start, end,
   steps reached, browser, species), plus its downloads, tabs opened and
   crash. Writes `telemetry_sessions_<date>.rds`. Uses `TELEMETRY_DB`, else
   the newest `idep_telemetry_*.sqlite`; pass a path to pick another.

5. **Render the report:**
   ```
   cd nginx_analysis
   quarto render nginx_analysis.qmd
   ```
   Reads the newest `nginx_clean_*.rds` and `telemetry_sessions_*.rds` and
   writes `nginx_analysis.html`, a single self-contained file.

6. **Check before sharing.** Open the HTML and make sure it shows only
   aggregated tables and charts: no `ip_id`s, IP addresses or row-level
   request data.

## What's in the report

| Tab | What it shows |
|---|---|
| Summary | Headline numbers, app sessions per day, top countries, where sessions come from |
| Areas | Sessions by country and type of network, traffic sources, landing-page drop-off, referring websites (including ChatGPT), local installs |
| Universities | Top university and research networks for iDEP and ShinyGO, and the full list |
| Old iDEP | Use of the old iDEP versions: trend, who uses old vs. 2.5.0, where from, what they do |
| Returning | Connections that come back across days and logs |
| Features | iDEP 2.5.0 step by step, downloads by part of the app, plot formats, most used downloads |
| Telemetry | The same questions from iDEP's telemetry, and a cross-check against the nginx sessions |
| Telemetry by area | Linking telemetry sessions to nginx connections, and telemetry by network, source, country and university |
| Deep dives | UK demo data, China and Pathway, returning connections, universities, AI assistants, crashes |
| Data Wrangling | The cleaning code from 02 and tables of what was cleaned out |

## Files

| File | What it does |
|---|---|
| `paths.R` | Folder settings shared by the scripts and the report |
| `01_anonymize_nginx.R` | Parses the log, location/network lookup, hashes IPs, drops them |
| `02_clean_nginx.R` | Labels app and request kind, removes bots in layers, builds app sessions |
| `03_clean_telemetry.R` | One row per iDEP telemetry session (start, end, steps reached, browser, species), plus its downloads, tabs opened and crash (tab and message), for the cross-check, the Telemetry tabs and Deep dives |
| `nginx_analysis.qmd` | The report: shows the cleaning code, its tables, and the analysis |
| `NGINX_ANONYMIZATION.md` | Why the code is shared but the anonymized data isn't, and how the salt keeps reruns reproducible |
| `nginx_memory.rmd` | Working notes on the data, decisions made and findings so far |

## Credit

IP Geolocation by DB-IP (<https://db-ip.com>), CC BY 4.0.
