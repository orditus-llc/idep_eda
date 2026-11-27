# 02_clean_nginx.R
#
# Step 2 of the nginx analysis: label and clean the anonymized requests.
#   - which app each request was for, and what kind of request it was
#   - remove bots in layers (removed rows are kept, labelled in `removed_by`)
#   - one row per app session that went live
# Every cleaning table for the report's Data Wrangling Info tab is collected
# in the list `info`.
#
# Run after 01_anonymize_nginx.R, from anywhere:
#   Rscript nginx_analysis/02_clean_nginx.R [nginx_anon_10_24_2026.rds]
# (defaults to the newest nginx_anon_*.rds in the data folder, see paths.R)
#
# Writes nginx_clean_<log date>.rds to the same folder, a list of:
#   requests:    every request with its labels; people = is.na(removed_by)
#   connections: one row per shared connection (ip_id), with network_type
#   sessions:    one row per live app session
#   info:        cleaning tables for the report
#
# The "# ---- name ----" lines mark the steps nginx_analysis.qmd shows.
#
# Packages: data.table, scales
#   install.packages(c("data.table", "scales"))

# ---- clean-setup ----

suppressPackageStartupMessages({
  library(data.table)
  library(scales)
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
source(file.path(script_dir, "paths.R"))  # data_dir, newest_file()

args <- commandArgs(TRUE)
anon_path <- if (length(args)) {
  if (file.exists(args[1])) args[1] else file.path(data_dir, args[1])
} else {
  newest_file(data_dir, r'(^nginx_anon_.*\.rds$)')
}
out_path <- file.path(dirname(anon_path), sub("^nginx_anon_", "nginx_clean_", basename(anon_path)))

# Tables for the report's Data Wrangling Info tab are collected here
info <- list()

# ---- read-data ----

# The anonymized table from 01_anonymize_nginx.R: no IP addresses, each IP
# replaced by a salted hash (ip_id) = one shared connection
anon <- readRDS(anon_path)

requests    <- anon$requests  # one row per request
connections <- anon$ips       # one row per shared connection (ip_id)

info$overview <- data.table(
  Item  = c("Source log", "First request (UTC)", "Last request (UTC)", "Requests",
            "Shared connections (hashed IPs)", "Countries", "Location database"),
  Value = c(anon$info$source_log,
            format(min(requests$time), "%Y-%m-%d %H:%M"),
            format(max(requests$time), "%Y-%m-%d %H:%M"),
            format(nrow(requests), big.mark = ","),
            format(nrow(connections), big.mark = ","),
            uniqueN(connections$country),
            paste(anon$info$geo_database, collapse = ", ")))

info$per_day <- requests[, .(Requests = .N), by = .(Day = as.Date(time))]
info$status  <- requests[, .(Requests = .N), by = .(Status = status)][order(-Requests)]

# ---- label-app ----

# Path without query string or #fragment
requests[, path_clean := sub("[?#].*$", "", path)]

# First folder of the path, e.g. "/idep96/x" -> "idep96"
requests[, seg1 := fifelse(startsWith(path, "/"),
                           sub(r'(^/([^/?#]*).*$)', r'(\1)', path, perl = TRUE),
                           NA_character_)]

# First folder of the referrer, only when it's a page on this server
requests[, ref_seg := fifelse(
  grepl(r'(^https?://(www\.)?bioinformatics\.sdstate\.edu/)', referrer, perl = TRUE),
  sub(r'(^https?://[^/]+/([^/?#]*).*$)', r'(\1)', referrer, perl = TRUE),
  NA_character_)]

# Which folder names are apps
is_app <- function(x) grepl(r'(^(idep\d*|idep[a-z]|go\d*|goc|go2gmt|reads|combine)$)', x)

# Container ID, plus the link from proxy ID (heartbeats, status) to container
requests[seg1 == "app_proxy", container := sub(r'(^/app_proxy/([^/?#]+).*$)', r'(\1)', path)]
proxy_link <- unique(requests[grepl("sp_proxy_id=", path, fixed = TRUE),
  .(proxy_id = sub(r'(^.*sp_proxy_id=([^&#]+).*$)', r'(\1)', path), container)])
requests[seg1 == "heartbeat", proxy_id := sub(r'(^/heartbeat/([^/?#]+).*$)', r'(\1)', path)]
requests[startsWith(path, "/api/proxy/"), proxy_id := sub(r'(^/api/proxy/([^/?#]+).*$)', r'(\1)', path)]
requests[proxy_link, on = "proxy_id", container := i.container]

# Clue 1: the path names the app
requests[, app := fcase(
  seg1 %chin% "app_i", sub(r'(^/app_i/([^/?#]+).*$)', r'(\1)', path),
  is_app(seg1),        seg1,
  default = NA_character_)]

# Clue 2: containers get the app of the first landing page that shows up as a
# referrer inside them (data is sorted by time)
container_app <- requests[seg1 %chin% "app_proxy",
                          .(landing = ref_seg[is_app(ref_seg)][1]), by = container]
requests[container_app, on = "container", app := i.landing]

# Clue 3: anything else falls back to its referrer
requests[is.na(app) & is.na(container) & is_app(ref_seg), app := ref_seg]

# /idep/ and /go/ are the current versions
requests[app == "idep", app := "idep250"]
requests[app == "go",   app := "go86"]

app_levels <- c("iDEP 2.5.0", "iDEP (old version)", "ShinyGO", "Other app", "Unknown app", "No app")
requests[, app_group := factor(fcase(
  app %chin% "idep250",         "iDEP 2.5.0",
  grepl(r'(^idep\d+$)', app),   "iDEP (old version)",
  grepl(r'(^go\d+$)', app),     "ShinyGO",
  !is.na(app),                  "Other app",
  !is.na(container),            "Unknown app",
  default =                     "No app"), levels = app_levels)]

info$linking <- data.table(
  Check = c("Heartbeats linked to an app session", "App sessions with a known app"),
  Share = percent(c(requests[seg1 %chin% "heartbeat", mean(!is.na(container))],
                    container_app[, mean(!is.na(landing))]), accuracy = 0.1))

info$app_groups <- requests[, .(Requests = .N, `App sessions` = uniqueN(container, na.rm = TRUE)),
                            keyby = .(App = app_group)]
info$app_versions <- requests[!is.na(app), .(Requests = .N, `App sessions` = uniqueN(container, na.rm = TRUE)),
                              by = .(Group = app_group, Version = app)][order(Group, -`App sessions`)]

# ---- label-kind ----

probe_re <- paste0(
  r'((?i)(\.(env|git|svn|php\d?|aspx?|jsp|cgi|pl|exe|bak|sql|ini|ya?ml|do|action|sh)\b)',
  r'(|wp-|wordpress|cgi-bin|\+cscot\+|\$\{jndi|xmlrpc|phpmyadmin)',
  r'(|/(admin|administrator|config|login|portal|backend|vendor|laravel|@fs|\.well-known)',
  r'(|scripts|servlet|cms|dashboard|users|settings|blog|old|v2|_nuxt|static|graphql)',
  r'(|console|actuator|owa|boaform|hnap1|solr|manager|telescope|debug|remote)\b))')

static_re <- r'((?i)\.(js|css|png|gif|jpe?g|svg|ico|woff2?|ttf|eot|otf|map|webp)$)'

requests[, kind := fcase(
  malformed | !startsWith(path, "/"),
    "Invalid request",
  is.na(container) & grepl(probe_re, path, perl = TRUE),
    "Scanner probe",
  seg1 %chin% "heartbeat" | startsWith(path, "/api/proxy/") |
    grepl("/websocket/|/__sockjs__/|/session/[^/]+/dataobj/", path),
    "Live app traffic",
  grepl("/session/[^/]+/upload/", path),
    "Upload",
  grepl("/session/[^/]+/download/", path) |
    (grepl(r'((?i)\.(gz|zip|pdf|db|csv|tsv|xlsx?|gmt)$)', path_clean, perl = TRUE)),
    "Download",
  seg1 %chin% "app_i",
    "App launch",
  grepl(static_re, path_clean, perl = TRUE) | grepl(r'(^/[0-9a-f]{40}/)', path, perl = TRUE),
    "Background file",
  method %chin% c("GET", "HEAD") & grepl(r'((/|\.html?)$)', path_clean, perl = TRUE),
    "Page",
  default = "Other")]

# Helper columns no longer needed
requests[, c("path_clean", "seg1", "ref_seg", "proxy_id") := NULL]

info$kinds <- dcast(requests, kind ~ app_group, fun.aggregate = length, value.var = "kind")
info$kinds[, Total := rowSums(.SD), .SDcols = app_levels]
setorder(info$kinds, -Total)
setnames(info$kinds, "kind", "Kind")

# ---- bot-filter ----

bot_ua_re <- paste0(
  r'((?i)bot|crawl|spider|slurp|monitor|uptime|pingdom|statuscake|downnotifier)',
  r'(|curl|wget|python|go-http|java/|okhttp|libwww|httpclient|scrapy|axios|node-fetch)',
  r'(|headless|phantom|zgrab|masscan|nmap|nikto|sqlmap|nessus|censys|expanse|scan)',
  r'(|fetch|http\.rb|ruby|perl|php/|postman|chatgpt|perplexity|googleimageproxy)',
  r'(|facebookexternalhit|whatsapp|telegram|discord|preview|lighthouse|pagespeed)')

cloud_re <- paste0(
  r'((?i)amazon|google llc|microsoft|digitalocean|linode|akamai|ovh|hetzner|alibaba)',
  r'(|tencent|oracle|vultr|choopa|contabo|leaseweb|m247|datacamp|cloudflare|huawei cloud)',
  r'(|scaleway|hostinger|ionos|psychz|colocrossing|g-core|byteplus|bytedance)')

old_browser_re <- r'(MSIE|Trident/|Windows NT 5\.|Windows NT 6\.0)'

# Flags per user agent and per shared connection (computed on unique values)
ua_flags <- unique(requests[, .(user_agent)])
ua_flags[, `:=`(ua_bot = is.na(user_agent) | grepl(bot_ua_re, user_agent, perl = TRUE),
                ua_old = grepl(old_browser_re, user_agent, perl = TRUE))]
conn_flags <- connections[, .(ip_id, is_private, is_sdsu,
                              is_cloud = grepl(cloud_re, asn_org, perl = TRUE))]

# Client = shared connection + user agent (internal to this step)
requests[, client := paste(ip_id, user_agent)]
# (na.omit: scanners also poke at "/websocket/" outside any app)
live_containers <- na.omit(requests[grepl("/websocket/", path, fixed = TRUE), unique(container)])

clients <- requests[, .(
  live   = any(container %chin% live_containers),
  probe  = any(kind %chin% c("Scanner probe", "Invalid request")),
  robots = any(path == "/robots.txt"),
  assets = any(kind == "Background file")), by = .(client, ip_id, user_agent)]
peak <- requests[, .N, by = .(client, minute = as.integer(as.numeric(time) %/% 60))
                 ][, .(peak_per_min = max(N)), by = client]
clients[peak, on = "client", peak_per_min := i.peak_per_min]
clients[ua_flags, on = "user_agent", `:=`(ua_bot = i.ua_bot, ua_old = i.ua_old)]
clients[conn_flags, on = "ip_id", `:=`(is_private = i.is_private, is_sdsu = i.is_sdsu, is_cloud = i.is_cloud)]

clients[, behaviour := fcase(
  live,                   NA_character_,
  ua_old,                 "Old browser (Internet Explorer, Windows XP/Vista)",
  robots,                 "Fetched robots.txt",
  is_cloud,               "Cloud or hosting network",
  !assets,                "Never loaded the page's own files",
  peak_per_min > 120,     "More than 120 requests in a minute",
  default = NA_character_)]

clients[, layer := fcase(
  ua_bot,                      "1. Self-identified bots",
  probe & !live,               "2. Scanners",
  is_private | (is_sdsu & !live), "3. Infrastructure",
  !is.na(behaviour),           "4. Behaves like a bot",
  default = NA_character_)]

requests[clients, on = "client", `:=`(removed_by = i.layer, bot_reason = i.behaviour)]
# Invalid requests and probes go even when the client otherwise looks human
requests[is.na(removed_by) & kind %chin% c("Scanner probe", "Invalid request"),
         removed_by := "2. Scanners"]
requests[is.na(removed_by) & !is.na(container) & !container %chin% live_containers,
         removed_by := "5. App session never went live"]
requests[removed_by != "4. Behaves like a bot", bot_reason := NA_character_]

human <- requests[is.na(removed_by)]

# Waterfall: what's left after each layer
layers <- c("1. Self-identified bots", "2. Scanners", "3. Infrastructure",
            "4. Behaves like a bot", "5. App session never went live")
info$waterfall <- rbindlist(lapply(c("0. All traffic", layers), function(L) {
  left <- requests[is.na(removed_by) | removed_by > L]
  data.table(Step = L, Requests = nrow(left),
             `Shared connections` = uniqueN(left$ip_id),
             `App sessions` = uniqueN(left$container, na.rm = TRUE))
}))
info$waterfall[, `Requests removed` := shift(Requests) - Requests]
info$waterfall[, `Connections removed` := shift(`Shared connections`) - `Shared connections`]
info$waterfall[, `App sessions removed` := shift(`App sessions`) - `App sessions`]
setcolorder(info$waterfall, c("Step", "Requests removed", "Connections removed",
                              "App sessions removed", "Requests", "Shared connections",
                              "App sessions"))

info$behaviour <- requests[removed_by == "4. Behaves like a bot",
                           .(Requests = .N, `Shared connections` = uniqueN(ip_id)),
                           by = .(Reason = bot_reason)][order(-Requests)]

info$top_bots <- requests[removed_by == "1. Self-identified bots",
                          .(Requests = .N, `Shared connections` = uniqueN(ip_id)),
                          by = .(`User agent` = fifelse(is.na(user_agent), "(empty)",
                                                        substr(user_agent, 1, 90)))
                          ][order(-Requests)][1:15]

info$kept_cloud <- clients[is_cloud == TRUE, .(
  `Cloud clients` = .N, `Kept (live app session)` = sum(is.na(layer)))]

info$human_apps <- human[, .(`App sessions` = uniqueN(container, na.rm = TRUE),
                             `Shared connections` = uniqueN(ip_id),
                             Requests = .N), keyby = .(App = app_group)]

requests[, client := NULL]
human[, client := NULL]

# ---- sessions ----

uni_re <- paste0(
  r'((?i)univ|college|institut|research|education|academ|school|polytechn|hochschul)',
  r'(|ecole|science|ciencia|jisc|knowledge network|forschung|renater|garr|surf b\.v)',
  r'(|sunet|cernet|rnp|aarnet|canarie|internet2|rediris|red\.es|nordunet|funet|switch)')

connections[, network_type := fcase(
  grepl(cloud_re, asn_org, perl = TRUE), "Cloud / hosting",
  grepl(uni_re, asn_org, perl = TRUE),   "University / research",
  default =                              "Internet provider / other")]

sessions <- human[!is.na(container), .(
  ip_id     = ip_id[1],
  app       = app[!is.na(app)][1],
  app_group = app_group[1],
  start     = min(time),
  end       = max(time),   # heartbeats keep coming until the tab closes
  uploads   = sum(kind == "Upload"),
  downloads = sum(kind == "Download")), by = container]
sessions[, minutes := as.numeric(difftime(end, start, units = "mins"))]
sessions[, day := as.Date(start)]
sessions[connections, on = "ip_id", `:=`(
  continent = i.continent, country = i.country, region = i.region, city = i.city,
  lat = i.lat, lon = i.lon, asn_org = i.asn_org, network_type = i.network_type)]

# A shared connection is "returning" if it opened apps on 2+ different days
conn_days <- sessions[, .(days = uniqueN(day)), by = ip_id]
sessions[conn_days, on = "ip_id", returning := i.days >= 2]

# ---- save-clean ----

saveRDS(list(requests    = requests,
             connections = connections,
             sessions    = sessions,
             info        = info,
             source      = list(anon_file   = basename(anon_path),
                                source_log  = anon$info$source_log,
                                attribution = anon$info$attribution,
                                created     = Sys.time())),
        out_path)

message(sprintf("Saved %s: %s requests (%s kept as people), %s app sessions",
                basename(out_path), format(nrow(requests), big.mark = ","),
                format(nrow(human), big.mark = ","), format(nrow(sessions), big.mark = ",")))
