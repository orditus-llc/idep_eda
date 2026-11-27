# anonymize_nginx.R
#
# Step 0 of the nginx analysis: turn a raw nginx access log into an anonymized
# table. Everything that needs a real IP address happens here (location
# lookup, network owner, campus flag), then each IP is replaced by a salted
# hash and dropped. nginx_analysis.qmd only ever reads the output of this
# script, never the raw log.
#
# Run once per new log, from anywhere:
#   Rscript nginx_analysis/anonymize_nginx.R data_sets/nginx_log_10_24_2026.txt
# (the log path is relative to nginx_analysis/; it defaults to the newest
#  nginx_log_*.txt in data_sets/)
#
# Needs, all in nginx_analysis/data_sets/ (gitignored):
#   - the raw log, nginx_log_*.txt
#   - DB-IP Lite databases (CC BY 4.0, https://db-ip.com), monthly downloads:
#       https://download.db-ip.com/free/dbip-city-lite-YYYY-MM.csv.gz
#       https://download.db-ip.com/free/dbip-asn-lite-YYYY-MM.csv.gz
# and a secret salt in your user ~/.Renviron (never in the repo):
#   IDEP_IP_SALT=<64 random hex characters>
# Create it once with
#   salt <- paste(openssl::rand_bytes(32), collapse = "")
#   cat("\nIDEP_IP_SALT=", salt, "\n", sep = "", file = "~/.Renviron", append = TRUE)
#   rm(salt)
# then restart R. Keep the same salt for every log so the same IP always gets
# the same ID; a new salt changes every ID.
#
# Writes data_sets/nginx_anon_<log date>.rds, a list of two tables:
#   requests: one row per request, keyed by ip_id (no IP addresses)
#   ips:      one row per ip_id with location, network owner and flags
#
# Packages: data.table, openssl
#   install.packages(c("data.table", "openssl"))

suppressPackageStartupMessages({
  library(data.table)
  library(openssl)
})

# ---- Locate folders ---------------------------------------------------------

# Folder this script lives in (works with Rscript and with source())
script_dir <- local({
  file_arg <- sub("^--file=", "", grep("^--file=", commandArgs(FALSE), value = TRUE))
  if (length(file_arg)) return(dirname(normalizePath(file_arg)))
  if (!is.null(sys.frame(1)$ofile)) return(dirname(normalizePath(sys.frame(1)$ofile)))
  # Fallback: running line by line from the repo root or from nginx_analysis/
  if (dir.exists("nginx_analysis")) return(normalizePath("nginx_analysis"))
  normalizePath(".")
})
data_dir <- file.path(script_dir, "data_sets")

args <- commandArgs(TRUE)
log_path <- if (length(args)) {
  if (file.exists(args[1])) args[1] else file.path(script_dir, args[1])
} else {
  logs <- list.files(data_dir, pattern = "^nginx_log_.*\\.txt$", full.names = TRUE)
  if (!length(logs)) stop("No nginx_log_*.txt found in ", data_dir)
  logs[which.max(file.mtime(logs))]
}
if (!file.exists(log_path)) stop("Log not found: ", log_path)

# Newest DB-IP downloads in data_sets/
newest <- function(pattern) {
  f <- list.files(data_dir, pattern = pattern, full.names = TRUE)
  if (!length(f)) stop("Missing ", pattern, " in ", data_dir, " (see header for download links)")
  sort(f, decreasing = TRUE)[1]
}
city_db <- newest("^dbip-city-lite-.*\\.csv\\.gz$")
asn_db  <- newest("^dbip-asn-lite-.*\\.csv\\.gz$")

out_path <- file.path(data_dir, sub("^nginx_log_(.*)\\.txt$", "nginx_anon_\\1.rds", basename(log_path)))

# ---- Salt ------------------------------------------------------------------

# R loads ~/.Renviron at start-up, but skips it when R starts in a folder that
# has its own .Renviron, so load it explicitly if the salt isn't set yet
if (!nzchar(Sys.getenv("IDEP_IP_SALT")) && file.exists("~/.Renviron")) readRenviron("~/.Renviron")
salt <- Sys.getenv("IDEP_IP_SALT")
if (nchar(salt) < 32) {
  stop("IDEP_IP_SALT is missing or too short. Create it once in ",
       normalizePath("~/.Renviron", mustWork = FALSE), " (see the top of this script), ",
       "restart R and check that nchar(Sys.getenv(\"IDEP_IP_SALT\")) prints 64.")
}

# Salted hash (HMAC-SHA256), shortened to 16 hex characters. The same input
# always gives the same ID; without the salt it can't be reversed or guessed.
hash_id <- function(x) substr(as.character(sha256(x, key = salt)), 1, 16)

# ---- 1. Parse the log --------------------------------------------------------

message("Reading ", basename(log_path), " ...")
lines <- readLines(log_path, warn = FALSE, encoding = "UTF-8")

# nginx "combined" format:
# $remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent"
combined <- r'(^(\S+) - (\S+) \[([^]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-) "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)"$)'
is_access <- grepl(combined, lines, perl = TRUE)
message(sprintf("  %s lines, %s access lines, %s other lines dropped (container start-up messages)",
                format(length(lines), big.mark = ","), format(sum(is_access), big.mark = ","),
                sum(!is_access)))

parts <- regmatches(lines[is_access], regexec(combined, lines[is_access], perl = TRUE))
rm(lines); invisible(gc())
parts <- do.call(rbind, parts)

req <- data.table(
  ip          = parts[, 2],
  remote_user = parts[, 3],
  time_local  = parts[, 4],
  request     = parts[, 5],
  status      = as.integer(parts[, 6]),
  bytes       = suppressWarnings(as.numeric(parts[, 7])),  # "-" -> NA
  referrer    = parts[, 8],
  user_agent  = parts[, 9]
)
rm(parts); invisible(gc())

# Timestamps are in the server's local time with an offset; store as UTC
req[, time := as.POSIXct(time_local, format = "%d/%b/%Y:%H:%M:%S %z", tz = "UTC")]
stopifnot(!anyNA(req$time))

# Split "GET /path?query HTTP/1.1"; malformed requests (scanners sending
# binary junk) don't have three parts and get NA path/protocol
req[, c("method", "path", "protocol") := {
  ok <- grepl(r'(^[A-Z]+ \S+ HTTP/[0-9.]+$)', request, perl = TRUE)
  list(ifelse(ok, sub(" .*", "", request), NA_character_),
       ifelse(ok, sub(r'(^\S+ (\S+) .*$)', r'(\1)', request, perl = TRUE), NA_character_),
       ifelse(ok, sub(r'(^.* )', "", request, perl = TRUE), NA_character_))
}]
req[, malformed := is.na(method)]
# Keep a short, harmless excerpt of malformed requests for bot analysis
req[malformed == TRUE, path := substr(request, 1, 60)]

# remote_user is almost always "-"; anything else could be a login name
req[, has_remote_user := remote_user != "-"]
req[, c("remote_user", "time_local", "request") := NULL]
req[referrer == "-", referrer := NA_character_]
req[user_agent == "-", user_agent := NA_character_]

# ---- 2. Look up each unique IP ----------------------------------------------

ips <- data.table(ip = unique(req$ip))
message(sprintf("  %s unique IP addresses", format(nrow(ips), big.mark = ",")))
if (any(grepl(":", ips$ip))) warning("IPv6 addresses found; they get no location (IPv4 lookup only)")

ip_to_num <- function(ip) {
  o <- tstrsplit(ip, ".", fixed = TRUE, fill = NA)
  if (length(o) != 4) return(rep(NA_real_, length(ip)))
  o <- lapply(o, as.numeric)
  o[[1]] * 16777216 + o[[2]] * 65536 + o[[3]] * 256 + o[[4]]
}
ips[, ip_num := ip_to_num(ip)]

# Range lookup: for each IP, find the database row whose start is the largest
# start <= the IP (a rolling join), then confirm the IP is <= that row's end.
range_lookup <- function(ips, db) {
  db <- db[!grepl(":", start)]                 # IPv4 ranges only
  db[, `:=`(start_num = ip_to_num(start), end_num = ip_to_num(end))]
  setkey(db, start_num)
  q <- ips[!is.na(ip_num), .(ip, ip_num)]
  hit <- db[q, on = .(start_num = ip_num), roll = Inf]  # start_num now holds ip_num
  hit <- hit[start_num <= end_num]
  hit[, c("start", "end", "start_num", "end_num") := NULL]
  hit
}

message("Looking up locations (", basename(city_db), ") ...")
city <- fread(city_db, header = FALSE, encoding = "UTF-8",
              col.names = c("start", "end", "continent", "country", "region", "city", "lat", "lon"))
geo <- range_lookup(ips, city)
rm(city); invisible(gc())

message("Looking up network owners (", basename(asn_db), ") ...")
asn <- fread(asn_db, header = FALSE, encoding = "UTF-8",
             col.names = c("start", "end", "asn", "asn_org"))
net <- range_lookup(ips, asn)
rm(asn); invisible(gc())

ips <- merge(ips, geo, by = "ip", all.x = TRUE)
ips <- merge(ips, net, by = "ip", all.x = TRUE)
for (col in c("continent", "country", "region", "city", "asn_org")) {
  set(ips, which(ips[[col]] == ""), col, NA_character_)
}

# Flags that need the real IP, computed before it's dropped
in_cidr <- function(num, base, bits) {
  floor(num / 2^(32 - bits)) == floor(ip_to_num(base) / 2^(32 - bits))
}
ips[, is_private := in_cidr(ip_num, "10.0.0.0", 8) | in_cidr(ip_num, "172.16.0.0", 12) |
                    in_cidr(ip_num, "192.168.0.0", 16) | in_cidr(ip_num, "127.0.0.0", 8)]
ips[, is_sdsu := grepl("South Dakota State", asn_org, ignore.case = TRUE)]

# ---- 3. Hash ----------------------------------------------------------------

message("Hashing IPs ...")
ips[, ip_id := hash_id(ip)]
# The /24 network (e.g. a lab or campus building) gets its own ID, so shared
# networks can still be studied. The "net:" prefix keeps it distinct from ip_id.
ips[, subnet_id := hash_id(paste0("net:", sub(r'(\.\d+$)', ".0/24", ip)))]
stopifnot(!anyDuplicated(ips$ip_id))  # no collisions

req[ips, on = "ip", ip_id := i.ip_id]

# IPs can also appear inside URLs, referrers and user agents (e.g. someone
# browsing to the server by IP, or Log4Shell scanners that put an IP in the
# user agent). Replace any address that is in this log with "<ip>". Only exact
# matches to client IPs are replaced, so browser version numbers that look
# like IPs (Chrome/154.0.0.0) are left alone.
ipv4_re <- r'(\b(?:\d{1,3}\.){3}\d{1,3}\b)'
scrub <- function(x) {
  # Work on the distinct values only (user agents repeat a lot), then map back
  u <- unique(x[!is.na(x)])
  u <- u[grepl(ipv4_re, u, perl = TRUE)]
  if (!length(u)) return(x)
  found <- regmatches(u, gregexpr(ipv4_re, u, perl = TRUE))
  leaks <- vapply(found, function(f) any(f %in% ips$ip), logical(1))
  if (!any(leaks)) return(x)
  u <- u[leaks]
  clean <- mapply(function(s, f) {
    for (a in intersect(f, ips$ip)) s <- gsub(a, "<ip>", s, fixed = TRUE)
    s
  }, u, found[leaks], USE.NAMES = FALSE)
  idx <- match(x, u)
  x[!is.na(idx)] <- clean[idx[!is.na(idx)]]
  x
}
req[, path := scrub(path)]
req[, referrer := scrub(referrer)]
req[, user_agent := scrub(user_agent)]

# ---- 4. Drop the IPs and save -------------------------------------------------

req[, ip := NULL]
ips[, c("ip", "ip_num") := NULL]
setcolorder(req, c("ip_id", "time", "method", "path", "protocol", "status", "bytes",
                   "referrer", "user_agent", "malformed", "has_remote_user"))
setcolorder(ips, c("ip_id", "subnet_id"))
setkey(req, time)

# Final check: no raw IP column survives anywhere
stopifnot(!"ip" %in% c(names(req), names(ips)))

anon <- list(
  requests = req,
  ips      = ips,
  info     = list(
    source_log   = basename(log_path),
    created      = Sys.time(),
    geo_database = c(basename(city_db), basename(asn_db)),
    attribution  = "IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
  )
)
saveRDS(anon, out_path)

message(sprintf("Saved %s: %s requests from %s IP IDs (%s%% located, %s%% with network owner)",
                basename(out_path),
                format(nrow(req), big.mark = ","), format(nrow(ips), big.mark = ","),
                round(100 * mean(!is.na(ips$country))), round(100 * mean(!is.na(ips$asn_org)))))
message(sprintf("Time range (UTC): %s to %s", min(req$time), max(req$time)))
