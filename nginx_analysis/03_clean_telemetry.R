# 03_clean_telemetry.R
#
# Step 3 of the nginx analysis: pull iDEP's own session log (telemetry) down
# to one row per telemetry session with its start time. The report compares
# it with nginx's cleaned iDEP 2.5.0 sessions to check the bot filter.
#
# Run from anywhere:
#   Rscript nginx_analysis/03_clean_telemetry.R [path/to/idep_telemetry_*.sqlite]
# (defaults to TELEMETRY_DB, else the newest idep_telemetry_*.sqlite in
#  telemetry_analysis/data_sets/; see paths.R)
#
# Writes telemetry_sessions_<snapshot date>.rds to the data folder: a table
# with `session` (telemetry's own random ID), `start` (UTC) and `day`.
#
# Packages: data.table, DBI, RSQLite
#   install.packages(c("data.table", "DBI", "RSQLite"))

# ---- telemetry-setup ----

suppressPackageStartupMessages({
  library(data.table)
  library(DBI)
  library(RSQLite)
})

# Folder this script lives in (works with Rscript and with source())
script_dir <- local({
  file_arg <- sub("^--file=", "", grep("^--file=", commandArgs(FALSE), value = TRUE))
  if (length(file_arg)) return(dirname(normalizePath(file_arg)))
  if (!is.null(sys.frame(1)$ofile)) return(dirname(normalizePath(sys.frame(1)$ofile)))
  # Fallback: running line by line from the repo root or from nginx_analysis/
  if (dir.exists("nginx_analysis")) return(normalizePath("nginx_analysis"))
  normalizePath(".")
})
source(file.path(script_dir, "paths.R"))  # data_dir, telemetry_db

args <- commandArgs(TRUE)
if (length(args)) telemetry_db <- args[1]
if (is.na(telemetry_db) || !file.exists(telemetry_db)) {
  stop("Telemetry database not found. Set TELEMETRY_DB in ~/.Renviron or pass its path.")
}

dir.create(data_dir, showWarnings = FALSE, recursive = TRUE)
out_path <- file.path(data_dir, sub(r'(^idep_telemetry_(.*)\.sqlite$)', r'(telemetry_sessions_\1.rds)',
                                    basename(telemetry_db)))

# ---- telemetry-sessions ----

# Start of each telemetry session (event_log.time is in epoch seconds)
con <- dbConnect(SQLite(), telemetry_db, flags = SQLITE_RO)  # read-only
tele <- as.data.table(dbGetQuery(con, "SELECT session, MIN(time) AS start FROM event_log GROUP BY session"))
dbDisconnect(con)
tele[, start := as.POSIXct(start, origin = "1970-01-01", tz = "UTC")]
tele[, day := as.Date(start)]
setattr(tele, "source", basename(telemetry_db))

saveRDS(tele, out_path)
message(sprintf("Saved %s: %s telemetry sessions, %s to %s",
                basename(out_path), format(nrow(tele), big.mark = ","),
                min(tele$day), max(tele$day)))
