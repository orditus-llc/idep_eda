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
                      "plotly", "reactable", "htmltools", "DBI", "RSQLite", "rmarkdown"))
   ```
   and [Quarto](https://quarto.org) to render the report.
2. Download the free DB-IP Lite databases (city and ASN, CSV) from
   <https://db-ip.com/db/lite.php>:
   `dbip-city-lite-YYYY-MM.csv.gz` and `dbip-asn-lite-YYYY-MM.csv.gz`.
3. Add a secret salt to your **user** `.Renviron`. On Windows R reads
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
4. Optional: tell the scripts where your files are, in the same `.Renviron`.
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

Put the new raw log (`nginx_log_<date>.txt`) in the raw-log folder, then from
the repo root:

```
Rscript nginx_analysis/01_anonymize_nginx.R    # raw log -> nginx_anon_<date>.rds  (~5 min)
Rscript nginx_analysis/02_clean_nginx.R        # all logs combined: labels, bot filter, sessions -> nginx_clean_combined.rds
Rscript nginx_analysis/03_clean_telemetry.R    # telemetry -> telemetry_sessions_<date>.rds
cd nginx_analysis
quarto render nginx_analysis.qmd
```

01 and 03 use the newest matching input by default; pass a file name to
pick another. 02 stacks every `nginx_anon_*.rds` (the same salt gives the
same `ip_id` in every log, so connections match across logs); pass file
names to use only those. The report reads the newest `nginx_clean_*.rds` and
`telemetry_sessions_*.rds`.

## Files

| File | What it does |
|---|---|
| `paths.R` | Folder settings shared by the scripts and the report |
| `01_anonymize_nginx.R` | Parses the log, location/network lookup, hashes IPs, drops them |
| `02_clean_nginx.R` | Labels app and request kind, removes bots in layers, builds app sessions |
| `03_clean_telemetry.R` | One row per iDEP telemetry session (start, end, steps reached, browser) and its downloads, for the cross-check and the Telemetry tab |
| `nginx_analysis.qmd` | The report: shows the cleaning code, its tables, and the analysis |

## Credit

IP Geolocation by DB-IP (<https://db-ip.com>), CC BY 4.0.
