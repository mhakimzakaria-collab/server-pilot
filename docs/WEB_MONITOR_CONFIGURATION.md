# Web Monitor — configuration guide

Open **Web Traffic** in the sidebar (or the ≋ button next to a server) → **New monitor**. Each monitor belongs to one server profile; a profile can have several (for example one per site). Nothing is ever written to the server.

## Wizard

1. **Source** — *Discover configuration* (recommended, read-only) or start from a template:
   * Apache — RHEL/CentOS: `httpd`, `/var/log/httpd/{access_log, ssl_access_log, error_log, ssl_error_log}`; `ssl_request_log` suggested **Disabled** (it repeats every TLS request already in `ssl_access_log`).
   * Apache — Ubuntu/Debian: `apache2`, `/var/log/apache2/{access.log, error.log}`; `other_vhosts_access.log` (vhost_combined) suggested Disabled.
   * Nginx — Standard: `/var/log/nginx/{access.log, error.log}`, combined format.
   * Custom: empty.
   Discovery can use `sudo -n` (or the stored sudo/SSH password) **only if you tick it**.
2. **Discover & review** — shows OS, server/version/MPM, service state, active config files (and files present but *not* loaded), vhosts, log directives with resolved formats, file permissions (permission denied is shown as such, never as an empty log), mod_status module/handler/access rules, MaxRequestWorkers (only if explicitly configured), listening ports and logrotate behaviour.
3. **Configure** — every value is editable: virtual hosts, log sources (label, path, role, vhost, format type and string), trusted proxies, probe, external probe URL, mod_status URL, MaxRequestWorkers, TCP ports, limits, retention, thresholds, sudo.
4. **Validate & save** — *Test configuration* checks each enabled source (exists, readable, sample of the last ≤200 lines parsed with the configured format, rejected examples, time range, whether duration is available), and runs one health sample (service, probe, mod_status, TCP). Then **Save** or **Save and start monitoring**.

## Source roles

| Role | Effect |
|---|---|
| Primary | Counted in totals |
| Supplementary | Parsed, shown per source, excluded from totals |
| Error | Error-log lines → error bursts, categories, diagnosis evidence |
| Disabled | Not read |

## Formats

* Apache: any `LogFormat` string (`%h %a %l %u %t %r %>s %s %b %B %O %D %T %{ms}T %{us}T %v %V %m %U %q %H %{Header}i`); other directives (SSL variables `%{..}x`, ports, PIDs, cookies) are consumed but not stored. `%{format}t` (strftime) timestamps are not parsed — use `%t`.
* Nginx: `$remote_addr $remote_user $time_local $time_iso8601 $msec $request $status $body_bytes_sent $bytes_sent $request_time $host $server_name $request_method $request_uri $uri $args $server_protocol $http_*`.
* No duration field (`%D`/`%T`/`$request_time`) → response time is shown as **Not available**.
* Example custom format with a proxy-supplied client header: `%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i" %{X-Client-IP}i`. The header is used only when the peer is a configured trusted proxy. Always confirm the real format with discovery or Test configuration before relying on it.

## Health settings

* Local probe: scheme, Host header/SNI name, port, path, timeout; "skip TLS verification" applies to this local probe only.
* External probe (optional): a URL requested from this PC.
* mod_status URL must be loopback (`127.0.0.1`, `localhost`, `::1`). `status_module` loaded ≠ endpoint reachable; Test configuration shows the actual result (e.g. 403 when `Require local` does not match).
* TCP ports: local ports whose sockets are counted from `/proc/net/tcp{,6}` (LISTEN excluded).

## Defaults and limits

| Setting | Default | Range |
|---|---|---|
| Log poll interval | 10 s | 2–3600 s |
| Health interval | 30 s | 5–3600 s |
| Initial tail | 1 MiB | ≤ 64 MiB |
| Max bytes / cycle | 4 MiB | 64 KiB–32 MiB |
| Max records / cycle | 50 000 | 100–500 000 |
| Skip-ahead backlog | 64 MiB | ≥ bytes/cycle |
| Records for investigation | 20 000 | 1 000–200 000 |
| Retention | 7 days, 200 MB | 1–365 days, 10–10 240 MB |

## Alert thresholds (defaults)

5xx rate 5 % warn / 20 % critical (≥ 30 requests in 5 min); request spike 3× the previous-hour baseline and ≥ 300 req/min (needs ≥ 30 min of baseline); worker utilization 80 % / 95 %; TCP 500 / 1500; single IP ≥ 30 % of requests; ≥ 100 × 404 per IP in 5 min; ≥ 50 error-log lines/min (critical at 4×); probe timeout 2 consecutive samples; 2 consecutive samples for other rules; cooldown 600 s.

## Permissions

Typical CentOS 7 log files are `root:root 0600` or `0644`. Options: add the SSH user to a group that can read the logs, adjust permissions yourself, or enable sudo for this monitor (`sudo -n` needs a NOPASSWD rule for `sh -c` with read-only commands; or allow the stored password). ServerPilot never changes permissions.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| Source "Permission denied" | Not an empty log. Grant read access or enable sudo. |
| Source "Missing" | Wrong path, or the server writes elsewhere (check discovery / CustomLog). |
| Many rejected records | Format does not match the file. Check the LogFormat used by that CustomLog; SSL logs often differ. |
| mod_status "forbidden" | `Require local`/`Allow from` does not include the address curl uses; try `http://localhost/...` or adjust server-status.conf yourself. |
| Worker % missing | MaxRequestWorkers unknown — enter it. |
| "Catching up" | Backlog larger than one cycle; it drains at max bytes/cycle. Beyond the skip limit a gap is recorded. |
| Paused — SSH disconnected | Reconnect the server; collection resumes from the stored offsets. |
| Times look shifted | Check the server UTC offset on the Sources tab; set an override if `date +%z` is wrong. |
