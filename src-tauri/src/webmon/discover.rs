//! Read-only discovery of the web server configuration and the "Test configuration" check.
//!
//! Apache: the *active* configuration is taken from `httpd -t -D DUMP_INCLUDES` (or `apache2ctl`), which
//! lists exactly the files Apache loads, in processing order. Files in conf.d that are not in that list
//! (e.g. `*.conf.bak`, `*.disabled`) are reported as inactive and never used. When the dump is unavailable,
//! the main config is parsed and `Include`/`IncludeOptional` globs are expanded on the server (fallback,
//! clearly flagged). Nothing is written to the server; no service is touched.
use super::config::{LogSourceConfig, MonitorConfig, ServerKind, SourceRole, VirtualHostConfig, from_template, valid_remote_path};
use super::parse::{APACHE_COMBINED, APACHE_COMMON, CompiledFormat, FormatKind, NGINX_COMBINED, parse_access, parse_error};
use super::remote::Remote;
use crate::error::AppResult;
use crate::ssh::sh_quote;
use crate::storage::new_id;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

const T: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredLog {
    pub path: String,
    pub kind: String, // access | error
    pub format_name: Option<String>,
    pub format: Option<String>,
    pub format_kind: Option<FormatKind>,
    pub vhost: String,
    pub piped: bool,
    pub conditional: bool,
    pub defined_in: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredVhost {
    pub id: String,
    pub name: String,
    pub port: Option<u16>,
    pub aliases: Vec<String>,
    pub defined_in: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct FileCheck {
    pub path: String,
    pub state: String, // readable | noread | missing | unknown
    pub size: Option<u64>,
    pub mtime: Option<i64>,
    pub owner: String,
    pub mode: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Discovery {
    pub os: String,
    pub ssh_user: String,
    pub ssh_groups: String,
    pub tz_offset_min: Option<i32>,
    pub server_kind: Option<ServerKind>,
    pub version: String,
    pub binary: String,
    pub mpm: String,
    pub service_manager: String,
    pub service_name: String,
    pub service_state: String,
    pub config_root: String,
    pub main_config: String,
    pub active_files: Vec<String>,
    pub inactive_files: Vec<String>,
    pub active_list_method: String, // dump_includes | fallback_parse | nginx_T | none
    pub vhosts: Vec<DiscoveredVhost>,
    pub logs: Vec<DiscoveredLog>,
    pub log_formats: BTreeMap<String, String>,
    pub status_module_loaded: Option<bool>,
    pub status_location: Option<String>,
    pub status_location_file: String,
    pub status_access_rules: Vec<String>,
    pub extended_status: Option<String>,
    pub max_request_workers: Option<u32>,
    pub max_workers_source: String,
    pub listening_ports: Vec<u16>,
    pub file_checks: Vec<FileCheck>,
    pub rotation: Vec<String>,
    pub vhost_dump: Vec<String>,
    pub notes: Vec<String>,
    pub errors: Vec<String>,
    pub suggested: Option<MonitorConfig>,
}

fn sections(text: &str) -> HashMap<String, String> {
    let mut map: HashMap<String, String> = HashMap::new();
    let mut cur: Option<String> = None;
    for line in text.lines() {
        if let Some(n) = line.strip_prefix("@@sec ") {
            cur = Some(n.trim().to_string());
            map.entry(n.trim().to_string()).or_default();
            continue;
        }
        if let Some(c) = &cur {
            let e = map.entry(c.clone()).or_default();
            e.push_str(line);
            e.push('\n');
        }
    }
    map
}

const PROBE: &str = "PATH=\"$PATH:/usr/sbin:/sbin:/usr/local/sbin\"; LC_ALL=C; export LC_ALL; \
echo '@@sec os'; (cat /etc/redhat-release 2>/dev/null || grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null) | head -n 2; \
echo '@@sec user'; id -un; id -Gn; \
echo '@@sec tz'; date +%z; \
echo '@@sec bins'; for b in httpd apache2 apachectl apache2ctl nginx systemctl service; do p=$(command -v $b 2>/dev/null) && echo \"$b $p\"; done; \
echo '@@sec systemd'; [ -d /run/systemd/system ] && echo yes || echo no; \
echo '@@sec svc'; for s in httpd apache2 nginx; do if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then echo \"$s $(systemctl is-active $s 2>/dev/null)\"; fi; done; \
echo '@@sec listen'; cat /proc/net/tcp /proc/net/tcp6 2>/dev/null | awk '$4==\"0A\" {print $2}' | head -n 200; \
echo '@@sec apache'; A=''; if command -v httpd >/dev/null 2>&1; then A=httpd; elif command -v apache2ctl >/dev/null 2>&1; then A=apache2ctl; elif command -v apachectl >/dev/null 2>&1; then A=apachectl; fi; echo \"bin $A\"; \
if [ -n \"$A\" ]; then echo '@@sec version'; $A -v 2>&1 | head -n 4; echo '@@sec V'; $A -V 2>&1 | head -n 40; \
echo '@@sec includes'; $A -t -D DUMP_INCLUDES 2>&1 | head -n 600; echo '@@sec vhosts'; $A -S 2>&1 | head -n 400; echo '@@sec modules'; $A -M 2>&1 | head -n 400; fi; \
echo '@@sec nginx'; if command -v nginx >/dev/null 2>&1; then nginx -v 2>&1 | head -n 2; echo '@@sec nginxT'; nginx -T 2>&1 | head -c 4000000; fi; \
echo '@@sec rotate'; for f in /etc/logrotate.d/httpd /etc/logrotate.d/apache2 /etc/logrotate.d/nginx; do [ -r \"$f\" ] && { echo \"## $f\"; head -c 20000 \"$f\"; }; done; \
echo '@@sec end'";

fn parse_listen(text: &str) -> Vec<u16> {
    let mut v: Vec<u16> = text.lines().filter_map(|l| l.trim().rsplit_once(':')).filter_map(|(_, p)| u16::from_str_radix(p, 16).ok()).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Joins continuation lines and removes comments.
fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    for raw in text.lines() {
        let l = raw.trim();
        if cur.is_empty() && (l.starts_with('#') || l.is_empty()) {
            continue;
        }
        if let Some(stripped) = l.strip_suffix('\\') {
            cur.push_str(stripped);
            cur.push(' ');
            continue;
        }
        cur.push_str(l);
        out.push(std::mem::take(&mut cur));
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Splits Apache directive arguments honouring double quotes (with \" escapes).
fn apache_args(s: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut inq = false;
    let mut any = false;
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\\' if inq => {
                if let Some(n) = it.next() {
                    if n == '"' {
                        cur.push('\\');
                        cur.push('"');
                    } else {
                        cur.push('\\');
                        cur.push(n);
                    }
                }
            }
            '"' => {
                inq = !inq;
                any = true;
            }
            c if c.is_whitespace() && !inq => {
                if any || !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            c => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        args.push(cur);
    }
    args
}

fn resolve(root: &str, p: &str) -> String {
    if p.starts_with('/') || root.is_empty() { p.to_string() } else { format!("{}/{}", root.trim_end_matches('/'), p) }
}

#[derive(Default)]
struct ApacheParse {
    server_root: String,
    formats: BTreeMap<String, String>,
    default_format: Option<String>,
    vhosts: Vec<DiscoveredVhost>,
    logs: Vec<DiscoveredLog>,
    status_loaded: bool,
    status_location: Option<String>,
    status_file: String,
    status_rules: Vec<String>,
    extended: Option<String>,
    max_workers: Option<(u32, String)>,
    notes: Vec<String>,
}

/// Parses concatenated config files (`@@file <path>` markers) in Apache processing order.
fn parse_apache_config(files: &[(String, String)], server_root: &str, mpm: &str) -> ApacheParse {
    let mut p = ApacheParse { server_root: server_root.to_string(), ..Default::default() };
    let mut pending: Vec<(String, Option<String>, String, String, bool)> = vec![]; // path, fmt arg, vhost, file, conditional
    let mut pending_err: Vec<(String, String, String, bool)> = vec![];
    let mpm_l = mpm.to_ascii_lowercase();
    for (file, text) in files {
        let mut vhost: Option<usize> = None;
        let mut ifmods: Vec<(String, bool)> = vec![];
        let mut in_status_loc: Option<String> = None;
        for line in logical_lines(text) {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("</virtualhost") {
                vhost = None;
                continue;
            }
            if lower.starts_with("</ifmodule") || lower.starts_with("</ifdefine") || lower.starts_with("</ifversion") {
                ifmods.pop();
                continue;
            }
            if lower.starts_with("</location") {
                in_status_loc = None;
                continue;
            }
            if lower.starts_with("<ifmodule") || lower.starts_with("<ifdefine") || lower.starts_with("<ifversion") {
                let arg = line.trim_start_matches(|c| c != ' ').trim().trim_end_matches('>').trim().to_ascii_lowercase();
                // An IfModule for a different MPM is inactive.
                let other_mpm = ["prefork", "worker", "event"].iter().any(|m| arg.contains(m) && !mpm_l.contains(m) && !mpm_l.is_empty());
                ifmods.push((arg, !other_mpm));
                continue;
            }
            let active = ifmods.iter().all(|(_, a)| *a);
            let conditional = !ifmods.is_empty();
            if lower.starts_with("<virtualhost") {
                let addr = line[12..].trim().trim_end_matches('>').trim().to_string();
                let port = addr.split_whitespace().next().and_then(|a| a.rsplit(':').next()).and_then(|p| p.parse().ok());
                p.vhosts.push(DiscoveredVhost { id: format!("vh-{}", p.vhosts.len() + 1), name: addr.clone(), port, aliases: vec![], defined_in: file.clone() });
                vhost = Some(p.vhosts.len() - 1);
                continue;
            }
            if lower.starts_with("<location") {
                let loc = line[9..].trim().trim_end_matches('>').trim().trim_matches('"').to_string();
                in_status_loc = Some(loc);
                continue;
            }
            let (name, rest) = match line.split_once(char::is_whitespace) {
                Some((n, r)) => (n.to_ascii_lowercase(), r.trim().to_string()),
                None => (lower.clone(), String::new()),
            };
            let args = apache_args(&rest);
            let vh_id = vhost.map(|i| p.vhosts[i].id.clone()).unwrap_or_else(|| "global".into());
            match name.as_str() {
                "serverroot" if !args.is_empty() => p.server_root = args[0].clone(),
                "servername" if !args.is_empty() => {
                    if let Some(i) = vhost {
                        let host = args[0].split(':').next().unwrap_or("").to_string();
                        p.vhosts[i].name = format!("{}{}", host, p.vhosts[i].port.map(|x| format!(":{x}")).unwrap_or_default());
                    }
                }
                "serveralias" => {
                    if let Some(i) = vhost {
                        p.vhosts[i].aliases.extend(args.iter().take(20).cloned());
                    }
                }
                "logformat" if !args.is_empty() => {
                    if args.len() >= 2 {
                        p.formats.insert(args[1].clone(), args[0].clone());
                    } else {
                        p.default_format = Some(args[0].clone());
                    }
                }
                "customlog" if args.len() >= 2 && active => pending.push((args[0].clone(), Some(args[1].clone()), vh_id, file.clone(), conditional)),
                "transferlog" if !args.is_empty() && active => pending.push((args[0].clone(), None, vh_id, file.clone(), conditional)),
                "errorlog" if !args.is_empty() && active => pending_err.push((args[0].clone(), vh_id, file.clone(), conditional)),
                "loadmodule" if args.first().is_some_and(|m| m == "status_module") => p.status_loaded = true,
                "sethandler" if args.first().is_some_and(|h| h.eq_ignore_ascii_case("server-status")) => {
                    p.status_location = in_status_loc.clone().or(Some("/server-status".into()));
                    p.status_file = file.clone();
                }
                "require" | "allow" | "deny" | "order" if in_status_loc.is_some() => p.status_rules.push(line.chars().take(120).collect()),
                "extendedstatus" if !args.is_empty() => p.extended = Some(args[0].clone()),
                "maxrequestworkers" | "maxclients" if !args.is_empty() && active => {
                    if let Ok(v) = args[0].parse::<u32>() {
                        p.max_workers = Some((v, format!("{} {} in {file}", line.split_whitespace().next().unwrap_or(""), v)));
                    }
                }
                _ => {}
            }
        }
    }
    let root = p.server_root.clone();
    for (path, fmt, vh, file, conditional) in pending {
        let piped = path.starts_with('|') || path.starts_with("syslog:");
        let (format_name, format) = match fmt {
            Some(f) if f.contains('%') => (None, Some(f)),
            Some(f) => {
                let f = f.split_whitespace().next().unwrap_or("").to_string();
                let resolved = p.formats.get(&f).cloned();
                if resolved.is_none() {
                    p.notes.push(format!("CustomLog {path} uses format '{f}', which is not defined in the active configuration."));
                }
                (Some(f), resolved)
            }
            None => (None, Some(p.default_format.clone().unwrap_or_else(|| APACHE_COMMON.to_string()))),
        };
        if piped {
            p.notes.push(format!("Access log '{path}' is piped to a program; ServerPilot cannot read it directly. Configure the target file manually."));
        }
        p.logs.push(DiscoveredLog { path: if piped { path } else { resolve(&root, &path) }, kind: "access".into(), format_name, format, format_kind: Some(FormatKind::Apache), vhost: vh, piped, conditional, defined_in: file });
    }
    for (path, vh, file, conditional) in pending_err {
        let piped = path.starts_with('|') || path.starts_with("syslog");
        p.logs.push(DiscoveredLog { path: if piped { path } else { resolve(&root, &path) }, kind: "error".into(), format_name: None, format: None, format_kind: Some(FormatKind::Apache), vhost: vh, piped, conditional, defined_in: file });
    }
    p
}

/// Nginx `nginx -T` output (`# configuration file <path>:` markers).
fn parse_nginx_dump(text: &str) -> ApacheParse {
    let mut p = ApacheParse::default();
    let mut file = String::new();
    let mut depth_server: Option<usize> = None;
    let mut depth = 0usize;
    let mut stmt = String::new();
    p.formats.insert("combined".into(), NGINX_COMBINED.into());
    let mut pending: Vec<(String, Option<String>, String, String)> = vec![];
    for raw in text.lines() {
        if let Some(f) = raw.strip_prefix("# configuration file ") {
            file = f.trim_end_matches(':').to_string();
            continue;
        }
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut quote: Option<char> = None;
        let mut prev_bs = false;
        for ch in line.chars() {
            if let Some(q) = quote {
                stmt.push(ch);
                if ch == q && !prev_bs {
                    quote = None;
                }
                prev_bs = ch == '\\' && !prev_bs;
                continue;
            }
            if ch == '#' {
                break; // comment outside quotes
            }
            match ch {
                '\'' | '"' => {
                    quote = Some(ch);
                    stmt.push(ch);
                }
                '{' => {
                    let head = stmt.trim().to_string();
                    if head == "server" {
                        p.vhosts.push(DiscoveredVhost { id: format!("vh-{}", p.vhosts.len() + 1), name: format!("server #{}", p.vhosts.len() + 1), port: None, aliases: vec![], defined_in: file.clone() });
                        depth_server = Some(depth);
                    }
                    if head.starts_with("location") && head.contains("status") {
                        p.status_location = head.split_whitespace().last().map(|s| s.to_string());
                    }
                    depth += 1;
                    stmt.clear();
                }
                '}' => {
                    depth = depth.saturating_sub(1);
                    if depth_server == Some(depth) {
                        depth_server = None;
                    }
                    stmt.clear();
                }
                ';' => {
                    let s = stmt.trim().to_string();
                    stmt.clear();
                    let words = nginx_words(&s);
                    let vh = depth_server.map(|_| p.vhosts.last().map(|v| v.id.clone()).unwrap_or_default()).unwrap_or_else(|| "global".into());
                    match words.first().map(|w| w.as_str()) {
                        Some("log_format") if words.len() >= 3 => {
                            let start = if words[2] == "escape=json" || words[2].starts_with("escape=") { 3 } else { 2 };
                            p.formats.insert(words[1].clone(), words[start..].concat());
                        }
                        Some("access_log") if words.len() >= 2 && words[1] != "off" => pending.push((words[1].clone(), words.get(2).filter(|w| !w.contains('=')).cloned(), vh, file.clone())),
                        Some("error_log") if words.len() >= 2 => p.logs.push(DiscoveredLog { path: words[1].clone(), kind: "error".into(), format_kind: Some(FormatKind::Nginx), vhost: vh, defined_in: file.clone(), piped: words[1].starts_with("syslog:") || words[1] == "stderr", ..Default::default() }),
                        Some("server_name") if words.len() >= 2 => {
                            if let Some(v) = p.vhosts.last_mut().filter(|_| depth_server.is_some()) {
                                v.name = words[1].clone();
                                v.aliases = words[2..].iter().take(20).cloned().collect();
                            }
                        }
                        Some("listen") if words.len() >= 2 => {
                            if let Some(v) = p.vhosts.last_mut().filter(|_| depth_server.is_some()) {
                                if v.port.is_none() {
                                    v.port = words[1].rsplit(':').next().and_then(|x| x.parse().ok());
                                }
                            }
                        }
                        Some("stub_status") => p.status_loaded = true,
                        _ => {}
                    }
                }
                c => stmt.push(c),
            }
        }
        stmt.push(' ');
    }
    for (path, fmt, vh, file) in pending {
        let name = fmt.unwrap_or_else(|| "combined".into());
        let format = p.formats.get(&name).cloned();
        if format.is_none() {
            p.notes.push(format!("access_log {path} uses log_format '{name}', which was not found."));
        }
        let piped = path.starts_with("syslog:");
        p.logs.push(DiscoveredLog { path, kind: "access".into(), format_name: Some(name), format, format_kind: Some(FormatKind::Nginx), vhost: vh, piped, conditional: false, defined_in: file });
    }
    p
}

/// Nginx directive words: whitespace separated, '...' or "..." quoted, backslash escapes.
fn nginx_words(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut started = false;
    let mut it = s.chars();
    while let Some(c) = it.next() {
        match quote {
            Some(q) => {
                if c == '\\' {
                    if let Some(n) = it.next() {
                        if !matches!(n, '"' | '\'' | '\\') {
                            cur.push('\\');
                        }
                        cur.push(n);
                    }
                } else if c == q {
                    quote = None;
                } else {
                    cur.push(c);
                }
            }
            None => {
                if c == '\'' || c == '"' {
                    quote = Some(c);
                    started = true;
                } else if c.is_whitespace() {
                    if started || !cur.is_empty() {
                        out.push(std::mem::take(&mut cur));
                        started = false;
                    }
                } else {
                    cur.push(c);
                }
            }
        }
    }
    if started || !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn glob_safe(p: &str) -> bool {
    p.starts_with('/') && p.len() < 512 && p.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '*' | '?' | '[' | ']'))
}

async fn read_files(remote: &dyn Remote, files: &[String]) -> AppResult<Vec<(String, String)>> {
    let mut out = Vec::new();
    for chunk in files.chunks(40) {
        let mut cmd = String::from("for f in");
        for f in chunk {
            cmd.push(' ');
            cmd.push_str(&sh_quote(f)?);
        }
        cmd.push_str("; do echo \"@@file $f\"; head -c 262144 \"$f\" 2>&1; echo; done");
        let r = remote.run(&cmd, T, 6 * 1024 * 1024).await?;
        let text = String::from_utf8_lossy(&r.stdout).into_owned();
        let mut cur: Option<(String, String)> = None;
        for line in text.lines() {
            if let Some(f) = line.strip_prefix("@@file ") {
                if let Some(c) = cur.take() {
                    out.push(c);
                }
                cur = Some((f.to_string(), String::new()));
            } else if let Some((_, body)) = cur.as_mut() {
                body.push_str(line);
                body.push('\n');
            }
        }
        if let Some(c) = cur.take() {
            out.push(c);
        }
    }
    Ok(out)
}

/// Fallback when DUMP_INCLUDES is unavailable: expand Include globs from the main file (two levels).
async fn fallback_includes(remote: &dyn Remote, main: &str, root: &str) -> AppResult<Vec<String>> {
    let mut list = vec![main.to_string()];
    let mut frontier = vec![main.to_string()];
    for _ in 0..2 {
        let files = read_files(remote, &frontier).await?;
        frontier.clear();
        for (_, text) in files {
            for line in logical_lines(&text) {
                let lower = line.to_ascii_lowercase();
                if lower.starts_with("include ") || lower.starts_with("includeoptional ") {
                    let pat = resolve(root, apache_args(line.split_once(' ').map(|x| x.1).unwrap_or("")).first().map(|s| s.as_str()).unwrap_or(""));
                    if !glob_safe(&pat) {
                        continue;
                    }
                    let r = remote.run(&format!("ls -1d -- {pat} 2>/dev/null | head -n 200"), T, 65536).await?;
                    for f in String::from_utf8_lossy(&r.stdout).lines().map(str::trim).filter(|f| valid_remote_path(f)) {
                        if !list.iter().any(|x| x == f) {
                            list.push(f.to_string());
                            frontier.push(f.to_string());
                        }
                    }
                }
            }
        }
    }
    Ok(list)
}

async fn check_files(remote: &dyn Remote, paths: &[String]) -> AppResult<Vec<FileCheck>> {
    let mut out = Vec::new();
    for chunk in paths.chunks(40) {
        let mut cmd = String::from("for f in");
        for p in chunk {
            cmd.push(' ');
            cmd.push_str(&sh_quote(p)?);
        }
        cmd.push_str("; do if [ -e \"$f\" ]; then if [ -r \"$f\" ]; then r=readable; else r=noread; fi; echo \"$f|$r|$(LC_ALL=C stat -L -c '%s %Y %U:%G %a' \"$f\" 2>/dev/null)\"; else d=$(dirname \"$f\"); if [ -x \"$d\" ]; then echo \"$f|missing|\"; else echo \"$f|unknown|\"; fi; fi; done");
        let r = remote.run(&cmd, T, 262144).await?;
        for line in String::from_utf8_lossy(&r.stdout).lines() {
            let mut it = line.splitn(3, '|');
            let (Some(path), Some(state), rest) = (it.next(), it.next(), it.next().unwrap_or("")) else { continue };
            let f: Vec<&str> = rest.split_whitespace().collect();
            out.push(FileCheck { path: path.into(), state: state.into(), size: f.first().and_then(|v| v.parse().ok()), mtime: f.get(1).and_then(|v| v.parse().ok()), owner: f.get(2).unwrap_or(&"").to_string(), mode: f.get(3).unwrap_or(&"").to_string() });
        }
    }
    Ok(out)
}

pub async fn discover(remote: &dyn Remote, profile_id: &str, host: &str) -> AppResult<Discovery> {
    let r = remote.run(PROBE, Duration::from_secs(60), 8 * 1024 * 1024).await?;
    let text = String::from_utf8_lossy(&r.stdout).into_owned();
    let s = sections(&text);
    let get = |k: &str| s.get(k).map(|v| v.trim().to_string()).unwrap_or_default();
    let mut d = Discovery { os: get("os").lines().next().unwrap_or("").replace("PRETTY_NAME=", "").trim_matches('"').to_string(), ..Default::default() };
    let user = get("user");
    let mut ul = user.lines();
    d.ssh_user = ul.next().unwrap_or("").to_string();
    d.ssh_groups = ul.next().unwrap_or("").to_string();
    d.tz_offset_min = {
        let z = get("tz");
        (z.len() == 5).then(|| {
            let sign = if z.starts_with('-') { -1 } else { 1 };
            sign * (z[1..3].parse::<i32>().unwrap_or(0) * 60 + z[3..5].parse::<i32>().unwrap_or(0))
        })
    };
    d.listening_ports = parse_listen(&get("listen"));
    d.service_manager = if get("systemd") == "yes" { "systemd".into() } else { "sysv".into() };
    let bins = get("bins");
    let has = |b: &str| bins.lines().any(|l| l.split_whitespace().next() == Some(b));
    let svc = get("svc");
    let active_svc = svc.lines().find(|l| l.ends_with(" active")).map(|l| l.split_whitespace().next().unwrap_or("").to_string());
    let apache_bin = get("apache").strip_prefix("bin").map(|b| b.trim().to_string()).unwrap_or_default();
    let nginx_active = active_svc.as_deref() == Some("nginx");
    let apache_present = !apache_bin.is_empty();
    let use_nginx = has("nginx") && (nginx_active || !apache_present);
    let mut parsed: Option<ApacheParse> = None;
    let mut template = "custom";
    if apache_present && !use_nginx {
        d.server_kind = Some(ServerKind::Apache);
        d.binary = apache_bin.clone();
        d.version = get("version").lines().find(|l| l.contains("Server version")).unwrap_or("").replace("Server version:", "").trim().to_string();
        let vinfo = get("V");
        let vget = |k: &str| vinfo.lines().find_map(|l| l.trim().strip_prefix(&format!("-D {k}=")).map(|v| v.trim_matches('"').to_string()));
        d.mpm = vinfo.lines().find_map(|l| l.strip_prefix("Server MPM:")).unwrap_or("").trim().to_string();
        d.config_root = vget("HTTPD_ROOT").unwrap_or_default();
        d.main_config = vget("SERVER_CONFIG_FILE").map(|f| resolve(&d.config_root, &f)).unwrap_or_default();
        let debian = apache_bin.contains("apache2") || d.config_root.contains("apache2");
        template = if debian { "apache-debian" } else { "apache-rhel" };
        d.service_name = if debian { "apache2".into() } else { "httpd".into() };
        let inc = get("includes");
        let listed: Vec<String> = inc.lines().map(|l| l.trim()).filter_map(|l| l.split_once(") ").map(|(_, p)| p.trim().to_string()).or_else(|| l.starts_with('/').then(|| l.to_string()))).filter(|p| valid_remote_path(p)).collect();
        if !listed.is_empty() {
            d.active_list_method = "dump_includes".into();
            d.active_files = listed;
        } else {
            if !inc.is_empty() {
                d.errors.push(format!("'{apache_bin} -t -D DUMP_INCLUDES' did not list files: {}", inc.lines().take(3).collect::<Vec<_>>().join(" | ")));
            }
            let main = if !d.main_config.is_empty() { d.main_config.clone() } else if debian { "/etc/apache2/apache2.conf".into() } else { "/etc/httpd/conf/httpd.conf".into() };
            let root = if !d.config_root.is_empty() { d.config_root.clone() } else if debian { "/etc/apache2".into() } else { "/etc/httpd".into() };
            if valid_remote_path(&main) {
                d.active_files = fallback_includes(remote, &main, &root).await.unwrap_or_default();
                d.active_list_method = "fallback_parse".into();
                d.notes.push("Active configuration reconstructed by parsing Include directives (DUMP_INCLUDES unavailable). Review the file list.".into());
            }
        }
        // Inactive candidates: files in the usual include dirs that Apache does not load.
        let dirs = if debian { "/etc/apache2/sites-available/* /etc/apache2/conf-available/* /etc/apache2/sites-enabled/* /etc/apache2/conf-enabled/*" } else { "/etc/httpd/conf.d/* /etc/httpd/conf.modules.d/*" };
        if let Ok(ls) = remote.run(&format!("ls -1d {dirs} 2>/dev/null | head -n 500"), T, 262144).await {
            for f in String::from_utf8_lossy(&ls.stdout).lines().map(str::trim) {
                if valid_remote_path(f) && !d.active_files.iter().any(|a| a == f) {
                    d.inactive_files.push(f.to_string());
                }
            }
        }
        let files = read_files(remote, &d.active_files).await.unwrap_or_default();
        let root = if d.config_root.is_empty() { "/etc/httpd".to_string() } else { d.config_root.clone() };
        let p = parse_apache_config(&files, &root, &d.mpm);
        let modules = get("modules");
        d.status_module_loaded = if modules.contains("Loaded Modules") { Some(modules.contains("status_module")) } else { Some(p.status_loaded) };
        d.vhost_dump = get("vhosts").lines().map(|l| l.trim().chars().take(200).collect()).filter(|l: &String| !l.is_empty()).take(100).collect();
        parsed = Some(p);
    } else if use_nginx {
        d.server_kind = Some(ServerKind::Nginx);
        template = "nginx";
        d.binary = "nginx".into();
        d.service_name = "nginx".into();
        d.version = get("nginx").lines().next().unwrap_or("").replace("nginx version:", "").trim().to_string();
        let dump = get("nginxT");
        if dump.contains("# configuration file") {
            d.active_list_method = "nginx_T".into();
            d.active_files = dump.lines().filter_map(|l| l.strip_prefix("# configuration file ")).map(|f| f.trim_end_matches(':').to_string()).collect();
            parsed = Some(parse_nginx_dump(&dump));
        } else {
            d.active_list_method = "none".into();
            d.errors.push(format!("'nginx -T' failed (often needs root): {}", dump.lines().take(2).collect::<Vec<_>>().join(" | ")));
        }
        d.notes.push("Nginx support covers access/error log parsing and basic health; stub_status worker metrics are not parsed in this release.".into());
    } else {
        d.errors.push("No Apache (httpd/apache2) or Nginx binary was found in PATH. Use manual configuration.".into());
    }
    if let Some(svc) = &active_svc {
        if *svc == d.service_name || d.service_name.is_empty() {
            d.service_state = "active".into();
        }
    }
    if d.service_state.is_empty() && !d.service_name.is_empty() {
        d.service_state = svc.lines().find(|l| l.starts_with(&format!("{} ", d.service_name))).and_then(|l| l.split_whitespace().nth(1)).unwrap_or("unknown").to_string();
    }
    let rot = get("rotate");
    for key in ["copytruncate", "dateext", "compress", "delaycompress", "daily", "weekly", "monthly", "postrotate"] {
        if rot.lines().any(|l| l.trim().starts_with(key)) {
            d.rotation.push(match key {
                "copytruncate" => "copytruncate (file truncated in place; lines between the last read and truncation may be missed)".to_string(),
                "postrotate" => "postrotate script (typically reloads the server: rename-based rotation)".to_string(),
                k => k.to_string(),
            });
        }
    }
    if let Some(p) = parsed {
        d.log_formats = p.formats.clone();
        d.status_location = p.status_location.clone();
        d.status_location_file = p.status_file.clone();
        d.status_access_rules = p.status_rules.clone();
        d.extended_status = p.extended.clone();
        if let Some((n, src)) = &p.max_workers {
            d.max_request_workers = Some(*n);
            d.max_workers_source = src.clone();
        }
        d.vhosts = p.vhosts.clone();
        d.logs = p.logs.clone();
        d.notes.extend(p.notes.clone());
        if d.status_module_loaded == Some(true) && d.status_location.is_none() && d.server_kind == Some(ServerKind::Apache) {
            d.notes.push("status_module is loaded but no active <Location> with 'SetHandler server-status' was found; worker metrics are probably not reachable.".into());
        }
        if d.status_location.is_some() {
            d.notes.push("A server-status handler is configured; accessibility from localhost is confirmed only by 'Test configuration'.".into());
        }
    }
    let mut paths: Vec<String> = d.logs.iter().filter(|l| !l.piped && valid_remote_path(&l.path)).map(|l| l.path.clone()).collect();
    paths.sort();
    paths.dedup();
    if !paths.is_empty() {
        d.file_checks = check_files(remote, &paths).await.unwrap_or_default();
    }
    d.suggested = Some(suggest(&d, template, profile_id, host)?);
    Ok(d)
}

/// Builds a reviewable configuration from discovery. Same file used by several vhosts becomes one source.
pub fn suggest(d: &Discovery, template: &str, profile_id: &str, host: &str) -> AppResult<MonitorConfig> {
    let mut c = from_template(template, profile_id, host)?;
    if d.logs.is_empty() {
        c.tz_offset_min = d.tz_offset_min;
        return Ok(c);
    }
    let mut vhosts: Vec<VirtualHostConfig> = vec![VirtualHostConfig { id: "global".into(), name: "Main server (outside VirtualHost)".into(), server_names: vec![], port: None, dedup_primary: false }];
    for v in &d.vhosts {
        let names: Vec<String> = std::iter::once(v.name.split(':').next().unwrap_or("").to_string()).chain(v.aliases.iter().cloned()).filter(|n| super::config::valid_host_name(n) && !n.contains('*')).take(20).collect();
        vhosts.push(VirtualHostConfig { id: v.id.clone(), name: v.name.chars().take(120).collect(), server_names: names, port: v.port, dedup_primary: false });
    }
    let mut sources: Vec<LogSourceConfig> = vec![];
    let mut primary_for: HashMap<String, bool> = HashMap::new();
    for l in d.logs.iter().filter(|l| !l.piped && valid_remote_path(&l.path)) {
        if sources.iter().any(|s| s.path == l.path) {
            continue; // shared file: read once
        }
        let label = l.path.rsplit('/').next().unwrap_or(&l.path).to_string();
        let (role, format) = if l.kind == "error" {
            (SourceRole::Error, String::new())
        } else {
            let fmt = l.format.clone().unwrap_or_else(|| if l.format_kind == Some(FormatKind::Nginx) { NGINX_COMBINED.into() } else { APACHE_COMBINED.into() });
            let ssl_request = fmt.contains("SSL_PROTOCOL") && !fmt.contains("%>s") && !fmt.contains("%s");
            let compiles = CompiledFormat::compile(l.format_kind.unwrap_or(FormatKind::Apache), &fmt).is_ok();
            let role = if ssl_request || !compiles {
                SourceRole::Disabled
            } else if primary_for.contains_key(&l.vhost) {
                SourceRole::Supplementary
            } else {
                primary_for.insert(l.vhost.clone(), true);
                SourceRole::Primary
            };
            (role, fmt)
        };
        sources.push(LogSourceConfig { id: new_id("src"), label, path: l.path.clone(), role, format_kind: l.format_kind.unwrap_or(FormatKind::Apache), format, vhost_id: l.vhost.clone() });
    }
    vhosts.retain(|v| sources.iter().any(|s| s.vhost_id == v.id));
    if vhosts.is_empty() {
        return Ok(c);
    }
    c.vhosts = vhosts;
    c.sources = sources;
    c.service_name = d.service_name.clone();
    c.service_manager = d.service_manager.clone();
    c.tz_offset_min = d.tz_offset_min;
    if d.server_kind == Some(ServerKind::Apache) {
        let loc = d.status_location.clone().filter(|l| super::config::valid_probe_path(l));
        c.status.enabled = d.status_module_loaded == Some(true) && loc.is_some();
        c.status.url = format!("http://127.0.0.1{}?auto", loc.unwrap_or_else(|| "/server-status".into()));
        c.status.max_workers = d.max_request_workers;
    }
    if !d.listening_ports.is_empty() {
        let web: Vec<u16> = d.listening_ports.iter().copied().filter(|p| [80, 443, 8080, 8443].contains(p)).collect();
        if !web.is_empty() {
            c.limits.tcp_ports = web.clone();
            if !web.contains(&80) {
                c.probe.port = web[0];
                if web[0] == 443 || web[0] == 8443 {
                    c.probe.scheme = "https".into();
                }
            }
        }
    }
    Ok(c)
}

// ------------------------------------------------------------------------------------------------
// Test configuration

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct SourceTest {
    pub source_id: String,
    pub label: String,
    pub path: String,
    pub role: String,
    pub state: String,
    pub size: Option<u64>,
    pub mtime: Option<i64>,
    pub sample_lines: u64,
    pub parsed: u64,
    pub rejected: u64,
    pub reject_examples: Vec<String>,
    pub first_ts: Option<i64>,
    pub last_ts: Option<i64>,
    pub has_duration: bool,
    pub has_vhost: bool,
    pub forwarded_header: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct ConfigTest {
    pub ok: bool,
    pub tz_offset_min: Option<i32>,
    pub sources: Vec<SourceTest>,
    pub health: Option<super::health::HealthSample>,
    pub messages: Vec<String>,
}

pub async fn test_config(remote: &dyn Remote, c: &MonitorConfig, now: i64) -> AppResult<ConfigTest> {
    let mut t = ConfigTest::default();
    let tz = remote.run("date +%z", T, 64).await.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default();
    t.tz_offset_min = c.tz_offset_min.or_else(|| (tz.len() == 5).then(|| (if tz.starts_with('-') { -1 } else { 1 }) * (tz[1..3].parse::<i32>().unwrap_or(0) * 60 + tz[3..5].parse::<i32>().unwrap_or(0))));
    let trusted: Vec<_> = c.trusted_proxies.iter().filter_map(|x| super::net::Cidr::parse(x)).collect();
    let mut all_ok = true;
    for s in c.sources.iter().filter(|s| s.role != SourceRole::Disabled) {
        let mut st = SourceTest { source_id: s.id.clone(), label: s.label.clone(), path: s.path.clone(), role: format!("{:?}", s.role).to_lowercase(), ..Default::default() };
        let checks = check_files(remote, std::slice::from_ref(&s.path)).await?;
        let fc = checks.into_iter().next().unwrap_or_default();
        st.state = fc.state.clone();
        st.size = fc.size;
        st.mtime = fc.mtime;
        if fc.state != "readable" {
            all_ok = false;
            st.message = match fc.state.as_str() {
                "noread" => format!("Exists but is not readable by the SSH user ({} mode {}). This is a permission problem, not an empty log.", fc.owner, fc.mode),
                "missing" => "File does not exist.".into(),
                _ => "Cannot check: the parent directory is not accessible (permission denied).".into(),
            };
            t.sources.push(st);
            continue;
        }
        let out = remote.run(&format!("tail -c 65536 {} | tail -n 200", sh_quote(&s.path)?), T, 128 * 1024).await?;
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let lines: Vec<&str> = text.lines().collect();
        let lines = if lines.len() > 1 && fc.size.unwrap_or(0) > 65536 { &lines[1..] } else { &lines[..] };
        st.sample_lines = lines.len() as u64;
        match s.role {
            SourceRole::Error => {
                for l in lines {
                    match parse_error(s.format_kind, l, t.tz_offset_min.unwrap_or(0)) {
                        Some(e) => {
                            st.parsed += 1;
                            st.first_ts = Some(st.first_ts.map_or(e.ts, |x| x.min(e.ts)));
                            st.last_ts = Some(st.last_ts.map_or(e.ts, |x| x.max(e.ts)));
                        }
                        None => {
                            st.rejected += 1;
                            if st.reject_examples.len() < 3 && !l.trim().is_empty() {
                                st.reject_examples.push(crate::redact::redact(&l.chars().take(200).collect::<String>()));
                            }
                        }
                    }
                }
            }
            _ => match CompiledFormat::compile(s.format_kind, &s.format) {
                Err(e) => {
                    all_ok = false;
                    st.message = e;
                }
                Ok(f) => {
                    st.has_duration = f.has_duration;
                    st.has_vhost = f.has_vhost;
                    st.forwarded_header = f.forwarded_header.clone();
                    for l in lines {
                        match parse_access(&f, l, &trusted) {
                            Ok(r) => {
                                st.parsed += 1;
                                st.first_ts = Some(st.first_ts.map_or(r.ts, |x| x.min(r.ts)));
                                st.last_ts = Some(st.last_ts.map_or(r.ts, |x| x.max(r.ts)));
                            }
                            Err(_) => {
                                st.rejected += 1;
                                if st.reject_examples.len() < 3 {
                                    st.reject_examples.push(crate::redact::redact(&l.chars().take(200).collect::<String>()));
                                }
                            }
                        }
                    }
                }
            },
        }
        if st.message.is_empty() {
            st.message = if st.sample_lines == 0 {
                "Readable but currently empty (no recent lines to validate the format).".into()
            } else if st.parsed == 0 {
                all_ok = false;
                "No sample line matches the configured format — check the LogFormat for this file.".into()
            } else if st.rejected * 10 > st.sample_lines {
                format!("{} of {} sample lines do not match the format.", st.rejected, st.sample_lines)
            } else {
                format!("{} of {} sample lines parsed.", st.parsed, st.sample_lines)
            };
        }
        if st.forwarded_header.is_some() && c.trusted_proxies.is_empty() {
            t.messages.push(format!("{}: the format logs '{}' but no trusted proxies are configured, so the TCP peer address is used as the client IP (the header is not trusted).", s.label, st.forwarded_header.clone().unwrap_or_default()));
        }
        t.sources.push(st);
    }
    if c.probe.enabled || c.status.enabled || !c.service_name.is_empty() {
        match super::health::sample(remote, c, None, now).await {
            Ok(h) => {
                if c.status.enabled && h.status.is_none() {
                    t.messages.push(format!("Status endpoint: {}", h.status_error.clone().unwrap_or_else(|| "no data".into())));
                }
                t.health = Some(h);
            }
            Err(e) => t.messages.push(format!("Health check failed: {}", e.message)),
        }
    }
    t.ok = all_ok;
    Ok(t)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apache_active_config_parse_with_includes_vhosts_formats_and_mpm() {
        let files = vec![
            (
                "/etc/httpd/conf/httpd.conf".to_string(),
                r#"ServerRoot "/etc/httpd"
Listen 80
LoadModule status_module modules/mod_status.so
<IfModule log_config_module>
    LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined
    LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\" %{X-Client-IP}i" combined_proxy
    CustomLog "logs/access_log" combined_proxy
</IfModule>
ErrorLog "logs/error_log"
<IfModule prefork.c>
    MaxClients 150
</IfModule>
<IfModule worker.c>
    MaxRequestWorkers 999
</IfModule>
"#
                .to_string(),
            ),
            (
                "/etc/httpd/conf.d/ssl.conf".to_string(),
                "Listen 443 https\n<VirtualHost _default_:443>\nServerName shop.example.com:443\nErrorLog logs/ssl_error_log\nTransferLog logs/ssl_access_log\nCustomLog logs/ssl_request_log \\\n  \"%t %h %{SSL_PROTOCOL}x %{SSL_CIPHER}x \\\"%r\\\" %b\"\n</VirtualHost>\n".to_string(),
            ),
            ("/etc/httpd/conf.d/server-status.conf".to_string(), "<Location /server-status>\n  SetHandler server-status\n  Require local\n</Location>\n".to_string()),
        ];
        let p = parse_apache_config(&files, "/etc/httpd", "prefork");
        assert!(p.status_loaded);
        assert_eq!(p.status_location.as_deref(), Some("/server-status"));
        assert_eq!(p.status_rules, vec!["Require local"]);
        assert_eq!(p.max_workers.as_ref().unwrap().0, 150, "only the active MPM's limit is used");
        let access = p.logs.iter().find(|l| l.path == "/etc/httpd/logs/access_log").unwrap();
        assert_eq!(access.format_name.as_deref(), Some("combined_proxy"));
        assert!(access.format.as_ref().unwrap().contains("%{X-Client-IP}i"));
        assert_eq!(p.vhosts.len(), 1);
        assert_eq!(p.vhosts[0].name, "shop.example.com:443");
        let ssl_access = p.logs.iter().find(|l| l.path.ends_with("ssl_access_log")).unwrap();
        assert_eq!(ssl_access.format.as_deref(), Some(APACHE_COMMON), "TransferLog without default LogFormat uses common");
        assert_eq!(ssl_access.vhost, "vh-1");
        let req = p.logs.iter().find(|l| l.path.ends_with("ssl_request_log")).unwrap();
        assert!(req.format.as_ref().unwrap().contains("SSL_PROTOCOL"));

        let d = Discovery { logs: p.logs.clone(), vhosts: p.vhosts.clone(), service_name: "httpd".into(), service_manager: "systemd".into(), server_kind: Some(ServerKind::Apache), status_module_loaded: Some(true), status_location: p.status_location.clone(), max_request_workers: Some(150), listening_ports: vec![22, 80, 443], ..Default::default() };
        let c = suggest(&d, "apache-rhel", "srv-1", "h").unwrap();
        let role = |suffix: &str| c.sources.iter().find(|s| s.path.ends_with(suffix)).unwrap().role;
        assert_eq!(role("/access_log"), SourceRole::Primary);
        assert_eq!(role("/ssl_access_log"), SourceRole::Primary);
        assert_eq!(role("/ssl_request_log"), SourceRole::Disabled, "per-request mod_ssl log would double count");
        assert_eq!(role("/error_log"), SourceRole::Error);
        assert!(c.status.enabled);
        assert_eq!(c.status.max_workers, Some(150));
        assert_eq!(c.limits.tcp_ports, vec![80, 443]);
        super::super::config::validate(c).expect("suggested config validates");
    }

    #[test]
    fn nginx_dump_parse() {
        let dump = "# configuration file /etc/nginx/nginx.conf:\nhttp {\n  log_format main '$remote_addr - $remote_user [$time_local] \"$request\" '\n                  '$status $body_bytes_sent \"$http_referer\" \"$http_user_agent\" $request_time';\n  access_log /var/log/nginx/access.log main;\n  error_log /var/log/nginx/error.log warn;\n  server {\n    listen 443 ssl;\n    server_name shop.example.com www.shop.example.com;\n    access_log /var/log/nginx/shop.log;\n    location /nginx_status { stub_status; }\n  }\n}\n";
        let p = parse_nginx_dump(dump);
        let main = p.logs.iter().find(|l| l.path == "/var/log/nginx/access.log").unwrap();
        assert!(main.format.as_ref().unwrap().ends_with("$request_time"));
        assert!(CompiledFormat::compile(FormatKind::Nginx, main.format.as_ref().unwrap()).unwrap().has_duration);
        let shop = p.logs.iter().find(|l| l.path == "/var/log/nginx/shop.log").unwrap();
        assert_eq!(shop.format_name.as_deref(), Some("combined"));
        assert_eq!(p.vhosts[0].name, "shop.example.com");
        assert_eq!(p.vhosts[0].port, Some(443));
        assert!(p.status_loaded);
    }

    #[test]
    fn helpers() {
        assert_eq!(apache_args(r#""%h \"%r\"" combined env=!dontlog"#), vec![r#"%h \"%r\""#, "combined", "env=!dontlog"]);
        assert_eq!(parse_listen("00000000:0050\n00000000000000000000000000000000:01BB\n"), vec![80, 443]);
        assert!(glob_safe("/etc/httpd/conf.d/*.conf"));
        assert!(!glob_safe("/etc/httpd/conf.d/*.conf;id"));
        assert_eq!(logical_lines("# c\nA \\\n  B\n\nC"), vec!["A  B", "C"]);
    }
}
