# paths.R
#
# Where the nginx scripts and the report find their files. Sourced by
# 01_anonymize_nginx.R, 02_clean_nginx.R, 03_clean_telemetry.R and
# nginx_analysis.qmd, which first set `script_dir` (the nginx_analysis/ folder).
#
# Every folder defaults to nginx_analysis/data_sets/ (gitignored). To use other
# folders, set any of these in your user .Renviron (on Windows R reads
# C:\Users\<you>\Documents\.Renviron), then restart R:
#   NGINX_RAW_DIR=<folder with the raw logs, nginx_log_*.txt>
#   GEO_DB_DIR=<folder with the DB-IP Lite downloads>
#   IDEP_DATA_OUT=<folder for the anonymized and clean .rds files; team shared storage>
#   TELEMETRY_DB=<path to the telemetry snapshot, idep_telemetry_*.sqlite>

# R skips the user .Renviron when it starts in a folder that has its own
# .Renviron, so load it explicitly if nothing from it is set yet
if (!nzchar(Sys.getenv("IDEP_IP_SALT")) && file.exists("~/.Renviron")) readRenviron("~/.Renviron")

env_path <- function(var, default) {
  v <- Sys.getenv(var)
  if (nzchar(v)) v else default
}

raw_dir  <- env_path("NGINX_RAW_DIR", file.path(script_dir, "data_sets"))
geo_dir  <- env_path("GEO_DB_DIR",    file.path(script_dir, "data_sets"))
data_dir <- env_path("IDEP_DATA_OUT", file.path(script_dir, "data_sets"))

# Most recently modified file in `dir` whose name matches `pattern`
newest_file <- function(dir, pattern) {
  f <- list.files(dir, pattern = pattern, full.names = TRUE)
  if (!length(f)) stop("No file matching ", pattern, " in ", normalizePath(dir, mustWork = FALSE))
  f[which.max(file.mtime(f))]
}

telemetry_db <- env_path("TELEMETRY_DB", "")
if (!nzchar(telemetry_db)) {
  tele_dir <- file.path(script_dir, "..", "telemetry_analysis", "data_sets")
  telemetry_db <- if (dir.exists(tele_dir)) {
    tryCatch(newest_file(tele_dir, r'(^idep_telemetry_.*\.sqlite$)'), error = function(e) NA_character_)
  } else NA_character_
}
