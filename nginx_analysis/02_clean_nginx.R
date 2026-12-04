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
#   Rscript nginx_analysis/02_clean_nginx.R [nginx_anon_10_24_2026.rds ...]
# (defaults to every nginx_anon_*.rds in the data folder, see paths.R; the
#  logs are stacked into one table, each request labelled by its `log`)
#
# Writes to the same folder nginx_clean_combined.rds (several logs) or
# nginx_clean_<log date>.rds (one log), a list of:
#   requests:    every request with its labels and log; people = is.na(removed_by)
#   connections: one row per shared connection (ip_id), with network_type
#   sessions:    one row per live app session, with where it came from (source)
#                and whether its connection had sessions in several logs
#   landing_visits: app landing page loads, their source and whether an app opened
#   app_actions: uploads and downloads inside app sessions, with part of the app and type
#   local_installs: database downloads by tools (Docker / local installs)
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
anon_paths <- if (length(args)) {
  ifelse(file.exists(args), args, file.path(data_dir, args))
} else {
  list.files(data_dir, pattern = r'(^nginx_anon_.*\.rds$)', full.names = TRUE)
}
if (!length(anon_paths)) stop("No nginx_anon_*.rds in ", normalizePath(data_dir, mustWork = FALSE))
# One log: nginx_clean_<log date>.rds; several logs: nginx_clean_combined.rds
out_path <- file.path(dirname(anon_paths[1]),
                      if (length(anon_paths) > 1) "nginx_clean_combined.rds"
                      else sub("^nginx_anon_", "nginx_clean_", basename(anon_paths)))

# Tables for the report's Data Wrangling Info tab are collected here
info <- list()

# ---- read-data ----

# The anonymized tables from 01_anonymize_nginx.R: no IP addresses, each IP
# replaced by a salted hash (ip_id) = one shared connection. Several logs are
# stacked; the same salt gives the same ip_id for the same IP in every log.
anons <- lapply(anon_paths, readRDS)
anons <- anons[order(vapply(anons, function(a) as.numeric(min(a$requests$time)), 0))]
# Each log is labelled by its file date, e.g. "10_24_2026"
log_label <- function(a) sub(r'(^nginx_log_(.*)\.txt$)', r'(\1)', a$info$source_log)
log_levels <- vapply(anons, log_label, "")

requests <- rbindlist(lapply(anons, function(a) a$requests[, log := log_label(a)]))
requests[, log := factor(log, levels = log_levels)]
setkey(requests, time)

# One row per shared connection (ip_id). The location comes from the IP, so
# it's the same in every log as long as the same location database was used.
connections <- rbindlist(lapply(anons, function(a) a$ips[, log := log_label(a)]))
conn_logs   <- connections[, .(n_logs = uniqueN(log)), by = ip_id]
connections <- unique(connections, by = "ip_id")[, log := NULL]
geo_dbs     <- unique(unlist(lapply(anons, function(a) a$info$geo_database)))
source_logs <- vapply(anons, function(a) a$info$source_log, "")
attribution <- anons[[1]]$info$attribution
rm(anons); invisible(gc())

info$overview <- data.table(
  Item  = c("Source logs", "First request (UTC)", "Last request (UTC)", "Requests",
            "Shared connections (hashed IPs)", "Shared connections in more than one log",
            "Countries", "Location database"),
  Value = c(paste(source_logs, collapse = ", "),
            format(min(requests$time), "%Y-%m-%d %H:%M"),
            format(max(requests$time), "%Y-%m-%d %H:%M"),
            format(nrow(requests), big.mark = ","),
            format(nrow(connections), big.mark = ","),
            format(sum(conn_logs$n_logs > 1), big.mark = ","),
            uniqueN(connections$country),
            paste(geo_dbs, collapse = ", ")))

# Each log's time range: the gap between logs has no data
info$logs <- requests[, .(`First request (UTC)` = format(min(time), "%Y-%m-%d %H:%M"),
                          `Last request (UTC)`  = format(max(time), "%Y-%m-%d %H:%M"),
                          Requests              = .N,
                          `Shared connections`  = uniqueN(ip_id)), keyby = .(Log = log)]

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

# Flags per user agent and per shared connection (computed on unique values).
# Old browsers and cloud networks are NOT removed on their own: some people
# run the apps from Docker images or cloud machines. cloud_re is still used to
# report how much traffic comes from cloud networks.
# A real browser's user agent starts with "Mozilla/5.0 (" (old IE: 4.0) and
# names the browser with a version (Chrome/158, Firefox/160, Safari/604, ...)
# or an app's built-in browser (WeChat, LINE, Instagram, ...). Anything else
# is software: link previewers, crawlers, Apple's background fetchers, and a
# fake iPhone signature (".. AppleWebKit/605.1.15 (KHTML, like Gecko)
# Mobile/15E148" with no browser name) that crawls from thousands of
# connections. A "+https://..." link in the user agent marks a crawler.
browser_re <- paste0(
  r'((Chrome|Chromium|CriOS|Firefox|FxiOS|Safari|Edg|EdgiOS|EdgA|OPR|Opera|SamsungBrowser)/\d)',
  r'(|(YaBrowser|Vivaldi|UCBrowser|Trident)/\d|MSIE \d)',
  r'(|MicroMessenger|Line/|FBAN|FBAV|Instagram|GSA/|DingTalk|Weibo|QQ/|baiduboxapp|Snapchat|LinkedInApp)')

ua_flags <- unique(requests[, .(user_agent)])
ua_flags[, real_browser := grepl(r'(^Mozilla/[45]\.0 \()', user_agent) &
                           grepl(browser_re, user_agent, perl = TRUE) &
                           !grepl(r'(https?://)', user_agent)]
ua_flags[, ua_bot := is.na(user_agent) | grepl(bot_ua_re, user_agent, perl = TRUE) | !real_browser]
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
# Page loads per minute: a person reloads a few times a minute at most (the
# busiest live client in the logs: 31), a scripted browser hundreds of times
page_peak <- requests[kind == "Page", .N, by = .(client, minute = as.integer(as.numeric(time) %/% 60))
                      ][, .(page_peak = max(N)), by = client]
clients[page_peak, on = "client", page_peak := i.page_peak]
clients[is.na(page_peak), page_peak := 0L]
# Clients whose app sessions are all empty and short (3 or more sessions,
# each under 2 minutes, with no data loaded, no upload and no download):
# the app was opened again and again but never used
live_sess <- requests[container %chin% live_containers, .(
  client = client[1],
  empty_short = !any(kind %chin% c("Upload", "Download") | grepl("/dataobj/", path, fixed = TRUE)) &
                as.numeric(difftime(max(time), min(time), units = "mins")) < 2), by = container]
auto <- live_sess[, .(auto_sessions = .N >= 3 & all(empty_short)), by = client]
clients[auto, on = "client", auto_sessions := i.auto_sessions]
clients[is.na(auto_sessions), auto_sessions := FALSE]
rm(page_peak, live_sess, auto)
clients[ua_flags, on = "user_agent", ua_bot := i.ua_bot]
clients[conn_flags, on = "ip_id", `:=`(is_private = i.is_private, is_sdsu = i.is_sdsu, is_cloud = i.is_cloud)]

# The first two reasons apply even to clients with a live app session
clients[, behaviour := fcase(
  page_peak > 100,        "More than 100 page loads in a minute",
  auto_sessions,          "Every app session empty and under 2 minutes",
  live,                   NA_character_,
  robots,                 "Fetched robots.txt",
  !assets,               "Never loaded the page's own files",
  peak_per_min > 120,     "More than 120 requests in a minute",
  default = NA_character_)]

clients[, layer := fcase(
  ua_bot,                      "1. Bots and non-browser software",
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
layers <- c("1. Bots and non-browser software", "2. Scanners", "3. Infrastructure",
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

info$top_bots <- requests[removed_by == "1. Bots and non-browser software",
                          .(Requests = .N, `Shared connections` = uniqueN(ip_id)),
                          by = .(`User agent` = fifelse(is.na(user_agent), "(empty)",
                                                        substr(user_agent, 1, 90)))
                          ][order(-Requests)][1:15]

info$kept_cloud <- clients[is_cloud == TRUE, .(
  `Cloud clients` = .N, Kept = sum(is.na(layer)),
  `Kept with a live app session` = sum(is.na(layer) & live))]

info$human_apps <- human[, .(`App sessions` = uniqueN(container, na.rm = TRUE),
                             `Shared connections` = uniqueN(ip_id),
                             Requests = .N), keyby = .(App = app_group)]

requests[, client := NULL]
human[, client := NULL]

# ---- sessions ----

uni_re <- paste0(
  r'((?i)univ|college|institut|research|education|academ|school|polytechn|hochschul)',
  r'(|ecole|science|ciencia|jisc|knowledge network|forschung|renater|garr|surf b\.v)',
  r'(|sunet|cernet|rnp|aarnet|canarie|internet2|rediris|red\.es|nordunet|funet|switch)',
  # Andalusia's regional government network: carries public universities,
  # hospitals and schools (treated as a shared regional network in the report)
  r'(|junta de andalucia)')

connections[, network_type := fcase(
  grepl(cloud_re, asn_org, perl = TRUE), "Cloud / hosting",
  grepl(uni_re, asn_org, perl = TRUE),   "University / research",
  default =                              "Internet provider / other")]

sessions <- human[!is.na(container), .(
  ip_id     = ip_id[1],
  log       = log[1],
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

# Stronger sign of coming back: app sessions in more than one log (weeks apart)
sess_logs <- sessions[, .(logs = uniqueN(log)), by = ip_id]
sessions[sess_logs, on = "ip_id", in_several_logs := i.logs >= 2]
rm(conn_days, sess_logs)

# ---- traffic-sources ----

# Where each app session came from. Opening an app starts at its landing page
# (/idep/, /go/, ...). The landing page's referrer is the site the person came
# from (browsers usually send only the site, not the page). Each session is
# matched to the last landing page load by the same client (shared connection
# + browser) in the 10 minutes before it started.

host_of <- function(u) tolower(sub(r'(^[a-z-]+://([^/:?#]*).*$)', r'(\1)', u, perl = TRUE))

ai_re     <- paste0(r'(chatgpt\.com|openai\.com|gemini\.google|bard\.google|doubao\.com|perplexity\.ai)',
                    r'(|(^|\.)meta\.ai|claude\.ai|elicit\.com|copilot\.microsoft|deepseek|kimi\.|moonshot)',
                    r'(|poe\.com|phind|consensus\.app|yuanbao|tongyi|qianwen|sydchat)')
course_re <- paste0(r'(moodle|canvas|blackboard|brightspace|d2l|instructure|view\.usg\.edu)',
                    r'(|compute\.vu\.nl|classroom\.google|sakai|coursera|edx\.org|jupyter)')
paper_re  <- paste0(r'(wiley|nature\.com|frontiersin|sciencedirect|elsevier|ncbi\.nlm|pubmed|biorxiv)',
                    r'(|medrxiv|springer|oup\.com|cell\.com|plos|mdpi|biomedcentral|researchgate)',
                    r'(|scholar\.google|semanticscholar|tandfonline|science\.org|pnas|europepmc|bio\.tools)')
search_re <- paste0(r'((^|\.)google\.[a-z.]+$|googlequicksearchbox|bing\.com|baidu\.|yahoo\.|duckduckgo)',
                    r'(|search\.brave|ecosia|qwant|naver|yandex|sogou|(^|\.)so\.com|seznam|startpage|daum\.net)')
own_re    <- r'(^(www\.)?bioinformatics\.sdstate\.edu$|^bioinformatics-sdstate-edu\.translate\.goog$)'

source_levels <- c("Search engine", "AI assistant", "Course site", "Paper / journal",
                   "Other website", "Our own site", "Reload of an open tab", "Direct / unknown")

# Landing page loads: the page of an app, opened outside a container
landing <- human[kind == "Page" & is.na(container) & !is.na(app),
                 .(ip_id, user_agent, time, lp_time = time, landing_app = app, path, referrer)]
landing[, host := host_of(referrer)]
# A site reached by a bare IP address gets no name (no IPs in the report)
# ("<ip>" is where 01_anonymize_nginx.R scrubbed a client's own address)
landing[grepl(r'(^\d{1,3}(\.\d{1,3}){3}$|^\[?[0-9a-f:]+\]?$|^<ip>$)', host, perl = TRUE),
        host := "(site with an IP address)"]
# Links from ChatGPT carry ?utm_source=chatgpt.com even when the referrer is hidden
landing[, utm := fifelse(grepl("utm_source=", path, fixed = TRUE),
                         tolower(sub(r'(^.*utm_source=([^&#]+).*$)', r'(\1)', path)), NA_character_)]

landing[, source := factor(fcase(
  grepl(ai_re, utm, perl = TRUE),           "AI assistant",
  is.na(host) | host == "",                 "Direct / unknown",
  grepl(own_re, host, perl = TRUE),         "Our own site",
  grepl(ai_re, host, perl = TRUE),          "AI assistant",
  grepl(course_re, host, perl = TRUE),      "Course site",
  grepl(paper_re, host, perl = TRUE),       "Paper / journal",
  grepl(search_re, host, perl = TRUE),      "Search engine",
  default =                                 "Other website"), levels = source_levels)]

# Detail: the website, or for our own site, which page they came from
ref_seg <- sub(r'(^[a-z-]+://[^/]+/?([^/?#]*).*$)', r'(\1)', landing$referrer, perl = TRUE)
ref_app <- fcase(ref_seg %chin% "idep", "idep250", ref_seg %chin% "go", "go86",
                 is_app(ref_seg), ref_seg, default = NA_character_)
landing[, source_detail := fcase(
  grepl(ai_re, utm, perl = TRUE),           sub("^www\\.", "", utm),
  source == "Direct / unknown",             "(no referrer)",
  grepl("translate\\.goog$", host),         "Google Translate of our site",
  source == "Our own site" & fcoalesce(ref_app == landing_app, FALSE), "Same app page (reload / back)",
  source == "Our own site" & ref_app %chin% "idep250",   "From iDEP 2.5.0",
  source == "Our own site" & grepl(r'(^idep\d+$)', ref_app), "From an old iDEP",
  source == "Our own site" & grepl(r'(^go\d+$)', ref_app),   "From ShinyGO",
  source == "Our own site" & !is.na(ref_app),            "From another app",
  source == "Our own site" & ref_seg %chin% c("", "index.html", "index.htm"), "Lab homepage",
  source == "Our own site",                 paste0("Other page: /", ref_seg, "/"),
  default =                                 sub("^www\\.", "", host))]
rm(ref_seg, ref_app)

# Reloads and "back" steps (referrer = the same app's page, or the inside of
# an app) don't say where the person came from. Credit them to the same
# client's last other landing page visit in the 2 hours before, if any.
reload_details <- c("Same app page (reload / back)", "Other page: /app_proxy/")
landing[, reload := source == "Our own site" & source_detail %chin% reload_details]
orig <- landing[reload == FALSE, .(ip_id, user_agent, time, o_source = source, o_detail = source_detail)]
setkey(orig, ip_id, user_agent, time)
# (mult = "last": two loads in the same second would otherwise both match)
hit <- orig[landing[reload == TRUE], on = .(ip_id, user_agent, time), roll = 7200,
            mult = "last", .(o_source, o_detail)]
landing[reload == TRUE, `:=`(o_source = hit$o_source, o_detail = hit$o_detail)]
landing[!is.na(o_source), `:=`(source = o_source, source_detail = o_detail)]
# The rest are tabs opened earlier (hours later, or before the log started):
# their own category, since they aren't links from our site
landing[reload == TRUE & is.na(o_source), source := "Reload of an open tab"]
reload_credited <- landing[reload == TRUE, mean(!is.na(o_source))]
landing[, c("o_source", "o_detail") := NULL]
rm(orig, hit)

# Each session's first request (same client as the landing page load)
first_req <- human[container %chin% sessions$container,
                   .(ip_id = ip_id[1], user_agent = user_agent[1], start = time[1]), by = container]

# Last landing page load at most 10 minutes before the session started
setkey(landing, ip_id, user_agent, time)
src <- landing[first_req, on = .(ip_id, user_agent, time = start), roll = 600,
               mult = "last", .(container, source, source_detail)]
sessions[src, on = "container", `:=`(source = i.source, source_detail = i.source_detail)]
sessions[is.na(source), `:=`(source = factor("Direct / unknown", levels = source_levels),
                             source_detail = "(no landing page found)")]

# Drop-off: did a landing page visit lead to an app session within 10 minutes?
setkey(first_req, ip_id, user_agent, start)
landing[, opened_app := !is.na(first_req[landing, on = .(ip_id, user_agent, start = time),
                                         roll = -600, mult = "first", x.container])]
landing_visits <- landing[, .(ip_id, time = lp_time, app = landing_app, source, source_detail, opened_app)]
landing_visits[connections, on = "ip_id", `:=`(country = i.country, network_type = i.network_type)]

info$source_linking <- data.table(
  Check = c("App sessions matched to a landing page visit",
            "Reloads / back steps credited to an earlier source",
            "Landing page visits that led to an app session"),
  Share = percent(c(mean(sessions$source_detail != "(no landing page found)"),
                    reload_credited,
                    mean(landing_visits$opened_app)), accuracy = 0.1))
info$source_sites <- sessions[!source %chin% c("Our own site", "Reload of an open tab", "Direct / unknown"),
                              .(`App sessions` = .N), by = .(Source = source, Site = source_detail)
                              ][order(Source, -`App sessions`)]
rm(landing, first_req, src)

# ---- features ----

# What people do inside the apps. Downloads are named after the part of the
# app they come from (iDEP 2.x: "deg-download_lfc" = DEG tab; ShinyGO:
# "downloadEnrichment", ...). Uploads show someone loaded their own file.
# One row per upload or download in a live app session.
app_actions <- human[container %chin% sessions$container &
                     grepl("/session/[^/]+/(upload|download)/", path),
                     .(container, time,
                       action = fifelse(grepl("/upload/", path, fixed = TRUE), "Upload", "Download"),
                       name   = sub(r'(^.*/session/[^/]+/download/([^?#/]*).*$)', r'(\1)', path))]
app_actions[action == "Upload", name := "(file upload)"]
app_actions[sessions, on = "container", `:=`(app = i.app, app_group = i.app_group)]

idep_tabs <- c(load_data = "Load data", pre_process = "Pre-process", clustering = "Clustering",
               pca = "PCA", deg = "DEG", pathway = "Pathway", bicluster = "Bicluster",
               network = "Network", genome = "Genome")
prefix <- sub("-.*$", "", app_actions$name)

app_actions[, tab := fcase(
  action == "Upload",                                        "Load data",
  # iDEP 2.x (and idep20): the name starts with the tab, e.g. "deg-..."
  grepl("-", name, fixed = TRUE) & prefix %chin% names(idep_tabs),
                                                             unname(idep_tabs[prefix]),
  # ShinyGO
  grepl(r'(^go\d+$)', app) & grepl("(?i)string", name, perl = TRUE),           "STRING",
  grepl(r'(^go\d+$)', app) & grepl("(?i)network|nodes|edges", name, perl = TRUE), "Network",
  grepl(r'(^go\d+$)', app) & grepl("(?i)tree", name, perl = TRUE),             "Tree",
  grepl(r'(^go\d+$)', app) & grepl("(?i)enrich|barplot", name, perl = TRUE),   "Enrichment",
  grepl(r'(^go\d+$)', app) & grepl("(?i)gene|grouping", name, perl = TRUE),    "Genes",
  grepl(r'(^go\d+$)', app) & grepl("(?i)promoter", name, perl = TRUE),         "Promoter",
  # Old iDEP (idep96 and earlier) use names without a tab prefix
  grepl(r'(^idep\d+$)', app) & grepl("(?i)deg|siggene|genelists|volcano|venn", name, perl = TRUE), "DEG",
  grepl(r'(^idep\d+$)', app) & grepl("(?i)heatmap|kmeans", name, perl = TRUE), "Clustering",
  grepl(r'(^idep\d+$)', app) & grepl("(?i)pca", name, perl = TRUE),            "PCA",
  grepl(r'(^idep\d+$)', app) & grepl("(?i)pathway|goterms|pgsea", name, perl = TRUE), "Pathway",
  grepl(r'(^idep\d+$)', app) & grepl("(?i)processed|^downloaddata$|convertedcounts|edaplot|geneplot",
                                     name, perl = TRUE),                       "Pre-process",
  default = "Other")]
rm(prefix)

app_actions[, type := fcase(
  action == "Upload",                                                  "Upload",
  grepl("(?i)report", name, perl = TRUE),                              "Report",
  grepl("(?i)code", name, perl = TRUE),                                "R code",
  grepl(r'((?i)(^|[-_])rds$)', name, perl = TRUE),                     "R data file",
  grepl("(?i)png|pdf|svg", name, perl = TRUE),                         "Plot",
  grepl("(?i)plot|chart|tree|heatmap1$|selectedheatmap$|downloadpca$", name, perl = TRUE), "Plot",
  default =                                                            "Data table")]
app_actions[, plot_format := fcase(
  grepl("(?i)png", name, perl = TRUE), "PNG",
  grepl("(?i)pdf", name, perl = TRUE), "PDF",
  grepl("(?i)svg", name, perl = TRUE), "SVG",
  default = NA_character_)]

# How far each session got (iDEP 2.x: the Pre-process and DEG tabs send
# their gene tables to the browser, so "reached" also counts people who only
# looked). Pathway and later tabs only show up through downloads.
steps <- human[container %chin% sessions$container, .(
  uploaded           = any(kind == "Upload"),
  reached_preprocess = any(grepl("/(dataobj|download)/pre_process-", path)),
  reached_deg        = any(grepl("/(dataobj|download)/deg-", path)),
  reached_pathway    = any(grepl("/(dataobj|download)/pathway-", path)),
  downloaded         = any(kind == "Download" & grepl("/session/[^/]+/download/", path))),
  by = container]
sessions[steps, on = "container", `:=`(
  uploaded = i.uploaded, reached_preprocess = i.reached_preprocess, reached_deg = i.reached_deg,
  reached_pathway = i.reached_pathway, downloaded = i.downloaded)]
rm(steps)

info$features_check <- data.table(
  Check = c("In-app downloads", "Downloads assigned to a part of the app"),
  Value = c(format(app_actions[action == "Download", .N], big.mark = ","),
            percent(app_actions[action == "Download", mean(tab != "Other")], accuracy = 0.1)))
info$feature_names <- app_actions[action == "Download", .(Sessions = uniqueN(container)),
                                  by = .(App = app_group, `Part of the app` = tab, Type = type,
                                         `Download name` = name)][order(App, `Part of the app`, -Sessions)]

# ---- local-installs ----

# People who run iDEP on their own machine (Docker image or local R install)
# download its database with a tool (curl, wget, an R or Python script)
# instead of a browser. The bot filter removes these tools (layer 1), so they
# are counted here on their own. Only successful downloads of database files
# under /data/ count. After the download the app runs on their machine, so
# the log shows nothing of what they do with it.
tool_ua_re <- r'((?i)^(curl|wget|libcurl|python-urllib|python-requests|r \(|httr|aria2|axel))'

# (folder listings ending in "/" and SDSU's own traffic are left out)
sdsu_ids <- connections[is_sdsu == TRUE, ip_id]
local_installs <- requests[startsWith(path, "/data/") & status %in% c(200L, 206L) &
                           grepl(tool_ua_re, user_agent, perl = TRUE) &
                           !grepl("/([?#].*)?$", path) & !ip_id %chin% sdsu_ids,
                           .(ip_id, time, path, status, bytes,
                             tool = sub(r'([/ ].*$)', "", user_agent))]
local_installs[, file := sub(r'(^.*/)', "", sub("[?#].*$", "", path))]
local_installs[, db_version := fifelse(grepl(r'(^/data/data\d+/)', path),
                                       sub(r'(^/data/(data\d+)/.*$)', r'(\1)', path), "other")]
local_installs[, what := fcase(
  grepl(r'(^data\d+\.tar\.gz$)', file),  "Full database",
  grepl("^convertIDs", file),            "ID conversion database",
  grepl("^orgInfo", file),               "Species list",
  grepl(r'(__.*\.db\.gz$)', file),       gsub("_", " ", sub(r'(^.*__(.*)\.db\.gz$)', r'(\1)', file)),
  default =                              "Other file")]
local_installs[connections, on = "ip_id", `:=`(
  country = i.country, city = i.city, asn_org = i.asn_org, network_type = i.network_type)]

info$local_installs <- local_installs[, .(
  Downloads             = .N,
  `Shared connections`  = uniqueN(ip_id),
  `Full database`       = uniqueN(ip_id[what == "Full database"]),
  `Species files`       = sum(!what %chin% c("Full database", "ID conversion database",
                                              "Species list", "Other file")),
  Countries             = uniqueN(country),
  GB                    = round(sum(bytes, na.rm = TRUE) / 1e9, 2))]
info$local_install_tools <- local_installs[, .(Downloads = .N, `Shared connections` = uniqueN(ip_id)),
                                           by = .(Tool = tool)][order(-Downloads)]
info$local_install_files <- local_installs[, .(Downloads = .N, `Shared connections` = uniqueN(ip_id)),
                                           by = .(`Database version` = db_version, File = what)
                                           ][order(-`Shared connections`, -Downloads)]

# ---- save-clean ----

saveRDS(list(requests       = requests,
             connections    = connections,
             sessions       = sessions,
             landing_visits = landing_visits,
             app_actions    = app_actions,
             local_installs = local_installs,
             info        = info,
             source      = list(anon_files  = basename(anon_paths),
                                source_logs = source_logs,
                                attribution = attribution,
                                created     = Sys.time())),
        out_path)

message(sprintf("Saved %s: %s requests (%s kept as people), %s app sessions",
                basename(out_path), format(nrow(requests), big.mark = ","),
                format(nrow(human), big.mark = ","), format(nrow(sessions), big.mark = ",")))
