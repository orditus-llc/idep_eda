# 03_clean_telemetry.R
#
# Step 3 of the nginx analysis: pull iDEP's own session log (telemetry) down
# to one row per telemetry session: start, end, how far it got, browser. The
# report compares it with nginx's cleaned iDEP 2.5.0 sessions (to check the
# bot filter) and in its Telemetry tab.
#
# Run from anywhere:
#   Rscript nginx_analysis/03_clean_telemetry.R [path/to/idep_telemetry_*.sqlite]
# (defaults to TELEMETRY_DB, else the newest idep_telemetry_*.sqlite in
#  telemetry_analysis/data_sets/; see paths.R)
#
# Writes telemetry_sessions_<snapshot date>.rds to the data folder, a list:
#   sessions:  `session` (telemetry's own random ID), `start`, `end` (UTC),
#              `minutes`, `day`, flags uploaded / loaded_data / demo_data /
#              reached_preprocess / reached_deg / reached_pathway / downloaded /
#              had_error / crashed,
#              `demo_id` (which demo data set, if a demo was loaded),
#              `species` (iDEP's species ID, the last one selected),
#              `last_tab` (the last tab switched to), `deg_enrichment` (used
#              the enrichment part of the DEG tab)
#              and `browser` (e.g. "Chrome 151")
#   downloads: `session`, `time`, `day`, `name` (the app's download ID)
#   tabs:      `session`, `tab`: every tab a session switched to (one row each)
#   crashes:   `session`, `time`, `message`, `tab`: the first fatal error of
#              each session that crashed, and the tab it happened on
#   source:    the telemetry file's name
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

# One row per telemetry session: start and end (event_log.time is in epoch
# seconds), and how far it got. `details` is JSON whose values are one-item
# lists, so values are read with $.key[0]. A tab counts as reached when the
# session switched to it (`input` event with id "navbar"); before the first
# switch everyone is on the Data tab. An error with fatal = "TRUE" crashed the
# session; "FALSE" is an error message the app showed and survived.
con <- dbConnect(SQLite(), telemetry_db, flags = SQLITE_RO)  # read-only
tele <- as.data.table(dbGetQuery(con, "
  SELECT session,
         MIN(time) AS start,
         MAX(time) AS end,
         MAX(type = 'file_upload') AS uploaded,
         MAX(type = 'data_loaded') AS loaded_data,
         MAX(type = 'data_loaded' AND json_extract(details, '$.source[0]') = 'demo') AS demo_data,
         MAX(type = 'input' AND json_extract(details, '$.id[0]') = 'navbar'
             AND json_extract(details, '$.value[0]') = 'Prep') AS reached_preprocess,
         MAX(type = 'input' AND json_extract(details, '$.id[0]') = 'navbar'
             AND json_extract(details, '$.value[0]') = 'DEG') AS reached_deg,
         MAX(type = 'input' AND json_extract(details, '$.id[0]') = 'navbar'
             AND json_extract(details, '$.value[0]') = 'Pathway') AS reached_pathway,
         MAX(type = 'download') AS downloaded,
         MAX((type = 'input' AND json_extract(details, '$.id[0]') LIKE 'deg-%enrich%') OR
             (type = 'feature_used' AND json_extract(details, '$.feature_id[0]') LIKE 'deg-%enrich%'))
           AS deg_enrichment,
         MAX(type = 'error' AND json_extract(details, '$.fatal[0]') = 'FALSE') AS had_error,
         MAX(type = 'error' AND json_extract(details, '$.fatal[0]') = 'TRUE') AS crashed,
         MAX(CASE WHEN type = 'data_loaded'
                  THEN CAST(json_extract(details, '$.demo_id[0]') AS TEXT) END) AS demo_id,
         MAX(CASE WHEN type = 'browser' THEN json_extract(details, '$.value[0]') END) AS browser
  FROM event_log GROUP BY session"))

# Every download, by the app's name for it (the same names nginx sees)
downloads <- as.data.table(dbGetQuery(con, "
  SELECT session, time, json_extract(details, '$.id[0]') AS name
  FROM event_log WHERE type = 'download'"))

# Every tab switch, and every species selected (both in time order)
nav <- as.data.table(dbGetQuery(con, "
  SELECT session, time, CAST(json_extract(details, '$.value[0]') AS TEXT) AS tab
  FROM event_log
  WHERE type = 'input' AND json_extract(details, '$.id[0]') = 'navbar'
  ORDER BY session, time"))
species <- as.data.table(dbGetQuery(con, "
  SELECT session, CAST(json_extract(details, '$.species_id[0]') AS TEXT) AS species
  FROM event_log WHERE type = 'species_selected'
  ORDER BY session, time"))
# The first fatal error (crash) of each session that crashed
crashes <- as.data.table(dbGetQuery(con, "
  SELECT session, MIN(time) AS time,
         CAST(json_extract(details, '$.message[0]') AS TEXT) AS message
  FROM event_log
  WHERE type = 'error' AND json_extract(details, '$.fatal[0]') = 'TRUE'
  GROUP BY session"))
dbDisconnect(con)

# The tab a session was on when it crashed: its last switch before the
# crash, or Data if it hadn't switched yet
crashes <- nav[crashes, on = .(session, time), roll = Inf,
               .(session, time, message = i.message, tab = fcoalesce(x.tab, "Data"))]
crashes[, message := trimws(gsub("[[:space:][:cntrl:]]+", " ", message))]
crashes[, time := as.POSIXct(time, origin = "1970-01-01", tz = "UTC")]

tabs <- unique(nav[, .(session, tab)])
tele[nav[, .(last_tab = tab[.N]), by = session], on = "session", last_tab := i.last_tab]
tele[species[, .(species = species[.N]), by = session], on = "session", species := i.species]

flags <- c("uploaded", "loaded_data", "demo_data", "reached_preprocess", "reached_deg",
           "reached_pathway", "downloaded", "deg_enrichment", "had_error", "crashed")
tele[, (flags) := lapply(.SD, as.logical), .SDcols = flags]
tele[, `:=`(start = as.POSIXct(start, origin = "1970-01-01", tz = "UTC"),
            end   = as.POSIXct(end,   origin = "1970-01-01", tz = "UTC"))]
tele[, minutes := as.numeric(difftime(end, start, units = "mins"))]
tele[, day := as.Date(start)]
downloads[, time := as.POSIXct(time, origin = "1970-01-01", tz = "UTC")]
downloads[, day := as.Date(time)]

out <- list(sessions = tele, downloads = downloads, tabs = tabs, crashes = crashes,
            source = basename(telemetry_db))
saveRDS(out, out_path)
message(sprintf("Saved %s: %s telemetry sessions and %s downloads, %s to %s",
                basename(out_path), format(nrow(tele), big.mark = ","),
                format(nrow(downloads), big.mark = ","), min(tele$day), max(tele$day)))
