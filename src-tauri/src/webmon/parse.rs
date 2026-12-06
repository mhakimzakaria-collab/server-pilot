//! Access/error log parsing.
//!
//! Access logs are parsed with a *compiled format*: an Apache `LogFormat` string (or an Nginx `log_format`
//! string, translated to the same items) becomes a list of literals and fields. Only fields present in the
//! format are extracted; nothing is invented (a format without `%D`/`$request_time` yields no durations).
use super::net::{Cidr, attribute_client, parse_ip};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const APACHE_COMMON: &str = r#"%h %l %u %t "%r" %>s %b"#;
pub const APACHE_COMBINED: &str = r#"%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i""#;
/// mod_ssl default for ssl_request_log (RHEL/CentOS). One line per request on the TLS vhost.
pub const APACHE_SSL_REQUEST: &str = r#"%t %h %{SSL_PROTOCOL}x %{SSL_CIPHER}x "%r" %b"#;
pub const NGINX_COMBINED: &str = r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent""#;
pub const NGINX_MAIN: &str = r#"$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent "$http_referer" "$http_user_agent" "$http_x_forwarded_for""#;

pub const MAX_PATH_CHARS: usize = 512;
pub const MAX_UA_CHARS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatKind {
    Apache,
    Nginx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Field {
    Peer,          // %h %a $remote_addr
    User,          // %u $remote_user
    Ident,         // %l
    TimeClf,       // %t  ([..] bracketed) or $time_local (bare)
    TimeIso,       // $time_iso8601
    TimeMsec,      // $msec
    Request,       // %r $request
    Status,        // %>s %s $status
    Bytes,         // %b %B $body_bytes_sent $bytes_sent %O
    Header(String), // %{Name}i $http_name (lower-cased name)
    DurationUs,    // %D  (or %{us}T)
    DurationMs,    // %{ms}T
    DurationSecs,  // %T  / $request_time (float seconds)
    Vhost,         // %v %V $host $server_name
    Method,        // %m $request_method
    Path,          // %U $uri
    Query,         // %q ("?a=b")  $args ("a=b")
    RequestUri,    // $request_uri (path+query)
    Protocol,      // %H $server_protocol
    Ignore,        // anything else (SSL vars, ports, pids, cookies...) is consumed but never stored
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Item {
    Lit(String),
    Field(Field),
}

#[derive(Debug, Clone)]
pub struct CompiledFormat {
    items: Vec<Item>,
    pub has_duration: bool,
    pub has_vhost: bool,
    pub has_user_agent: bool,
    pub has_referer: bool,
    pub forwarded_header: Option<String>,
}

fn apache_field(code: char, arg: Option<&str>) -> Field {
    match (code, arg) {
        ('h', _) | ('a', _) => Field::Peer,
        ('l', _) => Field::Ident,
        ('u', _) => Field::User,
        ('t', None) => Field::TimeClf,
        ('t', Some(_)) => Field::Ignore, // strftime-formatted time: not parsed (documented limitation)
        ('r', _) => Field::Request,
        ('s', _) => Field::Status,
        ('b', _) | ('B', _) | ('O', _) => Field::Bytes,
        ('i', Some(name)) => Field::Header(name.to_ascii_lowercase()),
        ('D', _) => Field::DurationUs,
        ('T', Some("ms")) => Field::DurationMs,
        ('T', Some("us")) => Field::DurationUs,
        ('T', _) => Field::DurationSecs,
        ('v', _) | ('V', _) => Field::Vhost,
        ('m', _) => Field::Method,
        ('U', _) => Field::Path,
        ('q', _) => Field::Query,
        ('H', _) => Field::Protocol,
        _ => Field::Ignore,
    }
}

fn nginx_field(var: &str) -> Field {
    match var {
        "remote_addr" | "binary_remote_addr" | "realip_remote_addr" => Field::Peer,
        "remote_user" => Field::User,
        "time_local" => Field::TimeClf,
        "time_iso8601" => Field::TimeIso,
        "msec" => Field::TimeMsec,
        "request" => Field::Request,
        "status" => Field::Status,
        "body_bytes_sent" | "bytes_sent" => Field::Bytes,
        "request_time" => Field::DurationSecs,
        "host" | "server_name" | "http_host" => Field::Vhost,
        "request_method" => Field::Method,
        "uri" | "document_uri" => Field::Path,
        "args" | "query_string" => Field::Query,
        "request_uri" => Field::RequestUri,
        "server_protocol" => Field::Protocol,
        v if v.starts_with("http_") => Field::Header(v[5..].replace('_', "-")),
        _ => Field::Ignore,
    }
}

impl CompiledFormat {
    pub fn compile(kind: FormatKind, format: &str) -> Result<CompiledFormat, String> {
        let items = match kind {
            FormatKind::Apache => compile_apache(format)?,
            FormatKind::Nginx => compile_nginx(format)?,
        };
        let fields: Vec<&Field> = items.iter().filter_map(|i| if let Item::Field(f) = i { Some(f) } else { None }).collect();
        if !fields.iter().any(|f| matches!(f, Field::TimeClf | Field::TimeIso | Field::TimeMsec)) {
            return Err("The format has no parseable timestamp (%t, $time_local, $time_iso8601 or $msec).".into());
        }
        let header = |n: &str| fields.iter().any(|f| matches!(f, Field::Header(h) if h == n));
        let forwarded_header = fields.iter().find_map(|f| match f {
            Field::Header(h) if h != "referer" && h != "user-agent" && (h.contains("forwarded") || h.contains("client") || h.contains("real-ip")) => Some(h.clone()),
            _ => None,
        });
        Ok(CompiledFormat {
            has_duration: fields.iter().any(|f| matches!(f, Field::DurationUs | Field::DurationMs | Field::DurationSecs)),
            has_vhost: fields.iter().any(|f| matches!(f, Field::Vhost)),
            has_user_agent: header("user-agent"),
            has_referer: header("referer"),
            forwarded_header,
            items,
        })
    }
}

fn push_lit(items: &mut Vec<Item>, s: &str) {
    if s.is_empty() {
        return;
    }
    if let Some(Item::Lit(prev)) = items.last_mut() {
        prev.push_str(s);
    } else {
        items.push(Item::Lit(s.to_string()));
    }
}

fn compile_apache(format: &str) -> Result<Vec<Item>, String> {
    let chars: Vec<char> = format.chars().collect();
    let mut items = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            // LogFormat strings in config use \" and \t escapes.
            let lit = match chars[i + 1] {
                'n' => "\n".to_string(),
                't' => "\t".to_string(),
                other => other.to_string(),
            };
            push_lit(&mut items, &lit);
            i += 2;
            continue;
        }
        if c != '%' {
            push_lit(&mut items, &c.to_string());
            i += 1;
            continue;
        }
        i += 1;
        if i < chars.len() && chars[i] == '%' {
            push_lit(&mut items, "%");
            i += 1;
            continue;
        }
        // Modifiers: status-code conditions (!400,501), < > for original/final.
        while i < chars.len() && (chars[i] == '<' || chars[i] == '>' || chars[i] == '!' || chars[i] == ',' || chars[i].is_ascii_digit()) {
            i += 1;
        }
        let mut arg = None;
        if i < chars.len() && chars[i] == '{' {
            let end = chars[i..].iter().position(|&c| c == '}').ok_or("Unterminated %{...} in LogFormat")?;
            arg = Some(chars[i + 1..i + end].iter().collect::<String>());
            i += end + 1;
        }
        let code = *chars.get(i).ok_or("LogFormat ends with an incomplete % directive")?;
        i += 1;
        items.push(Item::Field(apache_field(code, arg.as_deref())));
    }
    Ok(items)
}

fn compile_nginx(format: &str) -> Result<Vec<Item>, String> {
    let mut items = Vec::new();
    let b = format.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let braced = i + 1 < b.len() && b[i + 1] == b'{';
            let start = if braced { i + 2 } else { i + 1 };
            let mut j = start;
            while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                j += 1;
            }
            if j == start {
                push_lit(&mut items, "$");
                i += 1;
                continue;
            }
            items.push(Item::Field(nginx_field(&format[start..j])));
            i = if braced && j < b.len() && b[j] == b'}' { j + 1 } else { j };
        } else {
            let next = format[i..].find('$').map(|p| i + p).unwrap_or(b.len());
            push_lit(&mut items, &format[i..next]);
            i = next;
        }
    }
    Ok(items)
}

// ------------------------------------------------------------------------------------------------
// Time

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn month_num(m: &str) -> Option<u32> {
    MONTHS.iter().position(|x| x.eq_ignore_ascii_case(m)).map(|p| p as u32 + 1)
}

fn hms(t: &str) -> Option<(i64, i64, i64)> {
    let mut p = t.split(':');
    let h = p.next()?.parse().ok()?;
    let m = p.next()?.parse().ok()?;
    let s: f64 = p.next()?.parse().ok()?;
    if h > 23 || m > 59 || s >= 61.0 {
        return None;
    }
    Some((h, m, s as i64))
}

fn tz_minutes(z: &str) -> Option<i32> {
    let z = z.trim();
    if z == "Z" {
        return Some(0);
    }
    let sign = match z.chars().next()? {
        '+' => 1,
        '-' => -1,
        _ => return None,
    };
    let digits: String = z[1..].chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 4 {
        return None;
    }
    let h: i32 = digits[..2].parse().ok()?;
    let m: i32 = digits[2..].parse().ok()?;
    Some(sign * (h * 60 + m))
}

/// `10/Oct/2000:13:55:36 -0700` (optionally wrapped in brackets) → (UTC epoch seconds, offset minutes).
pub fn parse_clf_time(text: &str) -> Option<(i64, i32)> {
    let t = text.trim().trim_start_matches('[').trim_end_matches(']');
    let (dt, zone) = t.split_once(' ')?;
    let mut parts = dt.splitn(3, '/');
    let d: u32 = parts.next()?.parse().ok()?;
    let mon = month_num(parts.next()?)?;
    let rest = parts.next()?;
    let (y, time) = rest.split_once(':')?;
    let y: i64 = y.parse().ok()?;
    let (h, mi, s) = hms(time)?;
    if !(1..=31).contains(&d) {
        return None;
    }
    let off = tz_minutes(zone)?;
    let local = days_from_civil(y, mon, d) * 86400 + h * 3600 + mi * 60 + s;
    Some((local - off as i64 * 60, off))
}

/// `2026-11-15T12:24:57+08:00`.
pub fn parse_iso_time(text: &str) -> Option<(i64, i32)> {
    let t = text.trim();
    if t.len() < 19 {
        return None;
    }
    let y: i64 = t.get(0..4)?.parse().ok()?;
    let mo: u32 = t.get(5..7)?.parse().ok()?;
    let d: u32 = t.get(8..10)?.parse().ok()?;
    let (h, mi, s) = hms(t.get(11..19)?)?;
    let mut rest = &t[19..];
    if let Some(r) = rest.strip_prefix('.') {
        rest = r.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    let off = if rest.is_empty() { 0 } else { tz_minutes(rest)? };
    Some((days_from_civil(y, mo, d) * 86400 + h * 3600 + mi * 60 + s - off as i64 * 60, off))
}

/// Error-log local time (no zone in the line) → UTC using the server offset.
/// Apache: `Sun Nov 15 12:24:57.123456 2026`; Nginx: `2026/11/15 12:24:57`.
pub fn parse_local_error_time(text: &str, offset_min: i32) -> Option<i64> {
    let t = text.trim();
    let local = if t.as_bytes().first()?.is_ascii_digit() {
        let (date, time) = t.split_once(' ')?;
        let mut p = date.split('/');
        let y: i64 = p.next()?.parse().ok()?;
        let m: u32 = p.next()?.parse().ok()?;
        let d: u32 = p.next()?.parse().ok()?;
        let (h, mi, s) = hms(time.trim())?;
        days_from_civil(y, m, d) * 86400 + h * 3600 + mi * 60 + s
    } else {
        let f: Vec<&str> = t.split_whitespace().collect();
        if f.len() < 5 {
            return None;
        }
        let m = month_num(f[1])?;
        let d: u32 = f[2].parse().ok()?;
        let (h, mi, s) = hms(f[3])?;
        let y: i64 = f[4].parse().ok()?;
        days_from_civil(y, m, d) * 86400 + h * 3600 + mi * 60 + s
    };
    Some(local - offset_min as i64 * 60)
}

// ------------------------------------------------------------------------------------------------
// Access records

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccessRecord {
    pub ts: i64,
    pub tz_offset_min: i32,
    pub client: Option<String>,
    pub peer: Option<String>,
    pub forwarded_used: bool,
    pub method: Option<String>,
    pub path: Option<String>,
    pub query: Option<String>,
    pub protocol: Option<String>,
    pub status: Option<u16>,
    pub bytes: Option<u64>,
    pub referer: Option<String>,
    pub user_agent: Option<String>,
    pub duration_us: Option<u64>,
    pub vhost: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ParseError {
    Malformed(&'static str),
}

/// Reads one field value starting at `pos`. `quoted` means the previous literal ended with `"` (Apache/Nginx
/// escape embedded quotes as `\"` or `\x22`). `until` is the next literal (empty = end of line).
fn take_value<'a>(line: &'a str, pos: usize, quoted: bool, until: &str, field: &Field) -> Option<(&'a str, usize)> {
    let rest = &line[pos..];
    if quoted {
        let b = rest.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\' {
                i += 2;
                continue;
            }
            if b[i] == b'"' {
                return Some((&rest[..i], pos + i));
            }
            i += 1;
        }
        return None;
    }
    if *field == Field::TimeClf && rest.starts_with('[') {
        let end = rest.find(']')?;
        return Some((&rest[..=end], pos + end + 1));
    }
    if until.is_empty() {
        return Some((rest, line.len()));
    }
    let end = rest.find(until)?;
    Some((&rest[..end], pos + end))
}

fn dash(v: &str) -> Option<&str> {
    let v = v.trim();
    if v.is_empty() || v == "-" { None } else { Some(v) }
}

fn unescape(v: &str) -> String {
    if !v.contains('\\') {
        return v.to_string();
    }
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('"') => out.push('"'),
                Some('\\') => out.push('\\'),
                Some('x') => {
                    let h: String = it.by_ref().take(2).collect();
                    match u8::from_str_radix(&h, 16) {
                        Ok(b) if b.is_ascii() && !b.is_ascii_control() => out.push(b as char),
                        _ => out.push('?'),
                    }
                }
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.chars().filter(|c| !c.is_control()).collect()
    } else {
        let mut o: String = s.chars().filter(|c| !c.is_control()).take(max).collect();
        o.push('…');
        o
    }
}

const SENSITIVE_PARAMS: [&str; 22] = [
    "password", "passwd", "pass", "pwd", "token", "access_token", "refresh_token", "id_token", "auth", "authorization", "apikey",
    "api_key", "key", "secret", "client_secret", "session", "sessionid", "sid", "phpsessid", "jsessionid", "signature", "code",
];

/// Redacts query-string values whose parameter name looks sensitive. Parameter names are kept.
pub fn redact_query(q: &str) -> String {
    q.trim_start_matches('?')
        .split('&')
        .filter(|p| !p.is_empty())
        .take(64)
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            let kl = k.to_ascii_lowercase();
            let sensitive = SENSITIVE_PARAMS.iter().any(|s| kl == *s || kl.ends_with(&format!("_{s}")) || kl.contains("token") || kl.contains("passw") || kl.contains("secret"));
            if sensitive && !v.is_empty() { format!("{k}=[redacted]") } else if v.len() > 64 { format!("{k}=[long]") } else { pair.to_string() }
        })
        .collect::<Vec<_>>()
        .join("&")
}

/// Replaces high-entropy path segments (opaque tokens, reset links, session ids) with `:token`.
pub fn redact_path(path: &str) -> String {
    let clipped = clip(path, MAX_PATH_CHARS);
    clipped
        .split('/')
        .map(|seg| {
            let alnum = seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
            let digits = seg.chars().filter(|c| c.is_ascii_digit()).count();
            let letters = seg.chars().filter(|c| c.is_ascii_alphabetic()).count();
            if alnum && seg.len() >= 24 && digits >= 4 && letters >= 4 { ":token".to_string() } else { seg.to_string() }
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn split_target(target: &str) -> (String, Option<String>) {
    match target.split_once('?') {
        Some((p, q)) => (redact_path(p), Some(redact_query(q)).filter(|q| !q.is_empty())),
        None => (redact_path(target), None),
    }
}

/// Parses one access-log line with a compiled format.
pub fn parse_access(fmt: &CompiledFormat, line: &str, trusted: &[Cidr]) -> Result<AccessRecord, ParseError> {
    let line = line.trim_end_matches(['\r', '\n']);
    if line.trim().is_empty() {
        return Err(ParseError::Malformed("empty line"));
    }
    let mut pos = 0;
    let mut rec = AccessRecord {
        ts: 0,
        tz_offset_min: 0,
        client: None,
        peer: None,
        forwarded_used: false,
        method: None,
        path: None,
        query: None,
        protocol: None,
        status: None,
        bytes: None,
        referer: None,
        user_agent: None,
        duration_us: None,
        vhost: None,
    };
    let mut have_time = false;
    let mut peer: Option<IpAddr> = None;
    let mut forwarded: Option<String> = None;
    let mut prev_quote = false;
    for (idx, item) in fmt.items.iter().enumerate() {
        match item {
            Item::Lit(l) => {
                if !line[pos..].starts_with(l.as_str()) {
                    return Err(ParseError::Malformed("line does not match the configured format"));
                }
                pos += l.len();
                prev_quote = l.ends_with('"');
            }
            Item::Field(f) => {
                let until = match fmt.items.get(idx + 1) {
                    Some(Item::Lit(l)) => l.as_str(),
                    _ => "",
                };
                let (raw, next) = take_value(line, pos, prev_quote, until, f).ok_or(ParseError::Malformed("field could not be delimited"))?;
                pos = next;
                prev_quote = false;
                match f {
                    Field::Peer => peer = dash(raw).and_then(parse_ip),
                    Field::TimeClf => {
                        let (ts, off) = parse_clf_time(raw).ok_or(ParseError::Malformed("invalid timestamp"))?;
                        rec.ts = ts;
                        rec.tz_offset_min = off;
                        have_time = true;
                    }
                    Field::TimeIso => {
                        let (ts, off) = parse_iso_time(raw).ok_or(ParseError::Malformed("invalid timestamp"))?;
                        rec.ts = ts;
                        rec.tz_offset_min = off;
                        have_time = true;
                    }
                    Field::TimeMsec => {
                        let v: f64 = raw.trim().parse().map_err(|_| ParseError::Malformed("invalid timestamp"))?;
                        rec.ts = v as i64;
                        have_time = true;
                    }
                    Field::Request => {
                        if let Some(r) = dash(raw) {
                            let r = unescape(r);
                            let mut parts = r.splitn(3, ' ');
                            let m = parts.next().unwrap_or("");
                            if m.len() <= 16 && m.chars().all(|c| c.is_ascii_uppercase()) && !m.is_empty() {
                                rec.method = Some(m.to_string());
                                if let Some(target) = parts.next() {
                                    let (p, q) = split_target(target);
                                    rec.path = Some(p);
                                    rec.query = q;
                                }
                                rec.protocol = parts.next().map(|p| clip(p, 16));
                            } else {
                                rec.method = Some("(invalid)".into());
                            }
                        }
                    }
                    Field::Status => rec.status = raw.trim().parse().ok().filter(|s| (100..1000).contains(s)),
                    Field::Bytes => rec.bytes = Some(raw.trim().parse().unwrap_or(0)),
                    Field::Header(h) => {
                        let v = dash(raw).map(unescape);
                        match h.as_str() {
                            "referer" => rec.referer = v.map(|r| clip(&r, MAX_PATH_CHARS)).map(|r| match r.split_once('?') { Some((p, q)) => format!("{p}?{}", redact_query(q)), None => r }),
                            "user-agent" => rec.user_agent = v.map(|u| clip(&u, MAX_UA_CHARS)),
                            "cookie" | "authorization" | "proxy-authorization" => {} // never stored
                            name if Some(name) == fmt.forwarded_header.as_deref() => forwarded = v,
                            _ => {}
                        }
                    }
                    Field::DurationUs => rec.duration_us = raw.trim().parse().ok(),
                    Field::DurationMs => rec.duration_us = raw.trim().parse::<u64>().ok().map(|v| v * 1000),
                    Field::DurationSecs => rec.duration_us = raw.trim().parse::<f64>().ok().filter(|v| *v >= 0.0).map(|v| (v * 1_000_000.0) as u64),
                    Field::Vhost => rec.vhost = dash(raw).map(|v| clip(v, 128)),
                    Field::Method => rec.method = dash(raw).map(|v| clip(v, 16)),
                    Field::Path => rec.path = dash(raw).map(redact_path),
                    Field::Query => rec.query = dash(raw).map(redact_query).filter(|q| !q.is_empty()),
                    Field::RequestUri => {
                        if let Some(t) = dash(raw) {
                            let (p, q) = split_target(t);
                            rec.path = Some(p);
                            rec.query = q;
                        }
                    }
                    Field::Protocol => rec.protocol = dash(raw).map(|v| clip(v, 16)),
                    Field::User | Field::Ident | Field::Ignore => {}
                }
            }
        }
    }
    if !have_time {
        return Err(ParseError::Malformed("missing timestamp"));
    }
    let (client, used) = attribute_client(peer, forwarded.as_deref(), trusted);
    rec.peer = peer.map(|p| p.to_string());
    rec.client = client.map(|c| c.to_string());
    rec.forwarded_used = used;
    Ok(rec)
}

// ------------------------------------------------------------------------------------------------
// Error logs

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorRecord {
    pub ts: i64,
    pub level: String,
    pub module: Option<String>,
    pub client: Option<String>,
    pub category: String,
    pub message: String,
}

/// Evidence categories used by the diagnosis engine. Matching is on fixed substrings only.
pub fn classify_error(msg: &str) -> &'static str {
    let m = msg.to_ascii_lowercase();
    if m.contains("maxrequestworkers") || m.contains("maxclients") || m.contains("server reached") || m.contains("scoreboard is full") {
        "worker_limit"
    } else if m.contains("allowed memory size") || m.contains("out of memory") || m.contains("cannot allocate memory") {
        "memory"
    } else if m.contains("php fatal") || m.contains("php parse error") {
        "php_fatal"
    } else if m.contains("too many connections") || m.contains("mysql server has gone away") || m.contains("sqlstate") || m.contains("mysql") || m.contains("mysqli") || m.contains("lost connection to") {
        "database"
    } else if m.contains("upstream") && (m.contains("timed out") || m.contains("connect() failed") || m.contains("prematurely closed")) {
        "upstream"
    } else if m.contains("timed out") || m.contains("timeout") {
        "timeout"
    } else if m.contains("segmentation fault") || m.contains("exit signal") || m.contains("child pid") {
        "process_crash"
    } else if m.contains("permission denied") || m.contains("client denied") || m.contains("ah01630") || m.contains("ah01797") {
        "access_denied"
    } else if m.contains("file does not exist") || m.contains("ah00128") || m.contains("no such file") {
        "not_found"
    } else if m.contains("ssl") || m.contains("tls") || m.contains("handshake") {
        "tls"
    } else if m.contains("php warning") || m.contains("php notice") || m.contains("php deprecated") {
        "php_warning"
    } else {
        "other"
    }
}

fn bracket_groups(line: &str) -> (Vec<&str>, &str) {
    let mut groups = Vec::new();
    let mut rest = line.trim_start();
    while rest.starts_with('[') {
        match rest.find(']') {
            Some(end) => {
                groups.push(&rest[1..end]);
                rest = rest[end + 1..].trim_start();
            }
            None => break,
        }
    }
    (groups, rest)
}

/// Apache 2.2/2.4 or Nginx error-log line. `offset_min` is the server's UTC offset (error logs carry local time).
pub fn parse_error(kind: FormatKind, line: &str, offset_min: i32) -> Option<ErrorRecord> {
    let line = line.trim_end_matches(['\r', '\n']);
    match kind {
        FormatKind::Apache => {
            let (groups, msg) = bracket_groups(line);
            let ts = parse_local_error_time(groups.first()?, offset_min)?;
            let lvl = groups.get(1).copied().unwrap_or("");
            let (module, level) = match lvl.split_once(':') {
                Some((m, l)) => (Some(m.to_string()).filter(|m| !m.is_empty()), l.to_string()),
                None => (None, lvl.to_string()),
            };
            let client = groups.iter().find_map(|g| g.strip_prefix("client ")).and_then(parse_ip).map(|i| i.to_string());
            let message = clip(&crate::redact::redact(msg), 400);
            Some(ErrorRecord { ts, level, module, client, category: classify_error(msg).into(), message })
        }
        FormatKind::Nginx => {
            if line.len() < 20 {
                return None;
            }
            let ts = parse_local_error_time(&line[..19], offset_min)?;
            let rest = line[19..].trim_start();
            let (groups, msg) = bracket_groups(rest);
            let level = groups.first().copied().unwrap_or("").to_string();
            let client = msg.split(", client: ").nth(1).and_then(|c| c.split(',').next()).and_then(parse_ip).map(|i| i.to_string());
            let message = clip(&crate::redact::redact(msg), 400);
            Some(ErrorRecord { ts, level, module: None, client, category: classify_error(msg).into(), message })
        }
    }
}

/// Coarse User-Agent family for breakdowns (fixed substring rules; the raw UA is kept separately).
pub fn ua_family(ua: Option<&str>) -> &'static str {
    let Some(ua) = ua else { return "(none)" };
    let l = ua.to_ascii_lowercase();
    if l.contains("googlebot") {
        "Googlebot"
    } else if l.contains("bingbot") {
        "Bingbot"
    } else if l.contains("bot") || l.contains("crawler") || l.contains("spider") || l.contains("slurp") {
        "Other bot/crawler"
    } else if l.starts_with("curl/") {
        "curl"
    } else if l.starts_with("wget/") {
        "Wget"
    } else if l.contains("python") {
        "Python client"
    } else if l.contains("go-http-client") {
        "Go client"
    } else if l.starts_with("java/") || l.contains("apache-httpclient") || l.contains("okhttp") {
        "Java client"
    } else if l.contains("sqlmap") || l.contains("nikto") || l.contains("nmap") || l.contains("masscan") || l.contains("zgrab") || l.contains("nuclei") {
        "Scanner tool"
    } else if l.contains("edg/") {
        "Edge"
    } else if l.contains("opr/") || l.contains("opera") {
        "Opera"
    } else if l.contains("chrome/") || l.contains("crios/") {
        "Chrome"
    } else if l.contains("firefox/") || l.contains("fxios/") {
        "Firefox"
    } else if l.contains("safari/") {
        "Safari"
    } else if l.contains("trident/") || l.contains("msie ") {
        "Internet Explorer"
    } else {
        "Other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apache(fmt: &str) -> CompiledFormat {
        CompiledFormat::compile(FormatKind::Apache, fmt).unwrap()
    }

    #[test]
    fn epoch_math_round_trips() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11017);
        for d in [-1000, 0, 11017, 20000, 20772] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
    }

    #[test]
    fn clf_and_iso_timestamps_normalise_to_utc() {
        // 10/Oct/2000:13:55:36 -0700 == 2000-10-10T20:55:36Z == 971211336
        assert_eq!(parse_clf_time("[10/Oct/2000:13:55:36 -0700]"), Some((971211336, -420)));
        assert_eq!(parse_clf_time("10/Oct/2000:20:55:36 +0000"), Some((971211336, 0)));
        assert_eq!(parse_clf_time("15/Nov/2026:12:24:57 +0800").unwrap().0, parse_iso_time("2026-11-15T04:24:57Z").unwrap().0);
        assert_eq!(parse_iso_time("2026-11-15T12:24:57+08:00").unwrap(), (parse_iso_time("2026-11-15T04:24:57Z").unwrap().0, 480));
        assert!(parse_clf_time("32/Foo/2000:13:55:36 -0700").is_none());
        assert!(parse_clf_time("10/Oct/2000:25:55:36 -0700").is_none());
        assert!(parse_clf_time("10/Oct/2000:13:55:36").is_none(), "zone is required");
    }

    #[test]
    fn combined_format_full_record() {
        let f = apache(APACHE_COMBINED);
        let line = r#"203.0.113.7 - frank [15/Nov/2026:12:24:57 +0800] "GET /index.php?page=2&token=abc123 HTTP/1.1" 200 2326 "https://ex.test/a?x=1" "Mozilla/5.0 (Windows NT 10.0) Chrome/120.0""#;
        let r = parse_access(&f, line, &[]).unwrap();
        assert_eq!(r.client.as_deref(), Some("203.0.113.7"));
        assert_eq!(r.method.as_deref(), Some("GET"));
        assert_eq!(r.path.as_deref(), Some("/index.php"));
        assert_eq!(r.query.as_deref(), Some("page=2&token=[redacted]"));
        assert_eq!(r.status, Some(200));
        assert_eq!(r.bytes, Some(2326));
        assert_eq!(r.duration_us, None, "combined has no duration: never invented");
        assert_eq!(r.tz_offset_min, 480);
        assert_eq!(ua_family(r.user_agent.as_deref()), "Chrome");
        assert!(!f.has_duration);
    }

    #[test]
    fn custom_client_header_untrusted_without_trusted_proxies() {
        let f = apache(r#"%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\" %{X-Client-IP}i"#);
        assert_eq!(f.forwarded_header.as_deref(), Some("x-client-ip"));
        let line = r#"10.20.1.10 - - [15/Nov/2026:12:24:57 +0800] "POST /login.php HTTP/1.1" 302 - "-" "curl/7.29.0" 198.51.100.4"#;
        let r = parse_access(&f, line, &[]).unwrap();
        assert_eq!(r.client.as_deref(), Some("10.20.1.10"), "Client IP header is NOT trusted without trusted proxies");
        assert_eq!(r.bytes, Some(0));
        let trusted = vec![Cidr::parse("10.20.0.0/16").unwrap()];
        let r = parse_access(&f, line, &trusted).unwrap();
        assert_eq!(r.client.as_deref(), Some("198.51.100.4"));
        assert!(r.forwarded_used);
        assert_eq!(r.peer.as_deref(), Some("10.20.1.10"));
    }

    #[test]
    fn ssl_request_log_and_ipv6_and_duration() {
        let f = apache(APACHE_SSL_REQUEST);
        let r = parse_access(&f, r#"[15/Nov/2026:12:24:57 +0800] 2001:db8::7 TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384 "GET /api/x HTTP/1.1" 512"#, &[]).unwrap();
        assert_eq!(r.client.as_deref(), Some("2001:db8::7"));
        assert_eq!(r.status, None, "ssl_request_log has no status");
        let f = apache(r#"%h %l %u %t "%r" %>s %b %D"#);
        let r = parse_access(&f, r#"::ffff:192.0.2.1 - - [15/Nov/2026:12:24:57 +0000] "GET / HTTP/1.1" 503 10 1500000"#, &[]).unwrap();
        assert_eq!(r.client.as_deref(), Some("192.0.2.1"));
        assert_eq!(r.duration_us, Some(1_500_000));
    }

    #[test]
    fn malformed_and_escaped_lines() {
        let f = apache(APACHE_COMBINED);
        assert!(parse_access(&f, "", &[]).is_err());
        assert!(parse_access(&f, "garbage line", &[]).is_err());
        assert!(parse_access(&f, r#"1.2.3.4 - - [15/Nov/2026:12:24:57 +0800] "GET / HTTP/1.1" 200"#, &[]).is_err(), "truncated line");
        let r = parse_access(&f, r#"1.2.3.4 - - [15/Nov/2026:12:24:57 +0800] "GET /a\"b HTTP/1.1" 400 0 "-" "x \"quoted\" ua""#, &[]).unwrap();
        assert_eq!(r.path.as_deref(), Some("/a\"b"));
        assert_eq!(r.user_agent.as_deref(), Some("x \"quoted\" ua"));
        let r = parse_access(&f, r#"1.2.3.4 - - [15/Nov/2026:12:24:57 +0800] "\x16\x03\x01" 400 226 "-" "-""#, &[]).unwrap();
        assert_eq!(r.method.as_deref(), Some("(invalid)"), "TLS-on-plain-port garbage request");
        assert_eq!(r.status, Some(400));
    }

    #[test]
    fn long_urls_are_clipped_and_tokens_redacted() {
        let f = apache(APACHE_COMMON);
        let long = "/x".repeat(2000);
        let r = parse_access(&f, &format!(r#"1.2.3.4 - - [15/Nov/2026:12:24:57 +0800] "GET {long} HTTP/1.1" 200 1"#), &[]).unwrap();
        assert!(r.path.unwrap().chars().count() <= MAX_PATH_CHARS + 1);
        assert_eq!(redact_path("/reset/aB3dE5gH7jK9mN1pQ3rS5tU7vW9"), "/reset/:token");
        assert_eq!(redact_path("/products/12345"), "/products/12345");
        assert_eq!(redact_query("user=bob&password=hunter2&PHPSESSID=x&q=shoes"), "user=bob&password=[redacted]&PHPSESSID=[redacted]&q=shoes");
    }

    #[test]
    fn nginx_formats() {
        let f = CompiledFormat::compile(FormatKind::Nginx, NGINX_MAIN).unwrap();
        let r = parse_access(&f, r#"198.51.100.2 - - [15/Nov/2026:12:24:57 +0800] "GET /health HTTP/2.0" 404 153 "-" "Go-http-client/1.1" "-""#, &[]).unwrap();
        assert_eq!(r.status, Some(404));
        assert_eq!(ua_family(r.user_agent.as_deref()), "Go client");
        let f = CompiledFormat::compile(FormatKind::Nginx, r#"$remote_addr [$time_iso8601] "$request" $status $body_bytes_sent $request_time $host"#).unwrap();
        let r = parse_access(&f, r#"2001:db8::1 [2026-11-15T12:24:57+08:00] "GET /a?b=1 HTTP/1.1" 200 5 0.250 shop.example"#, &[]).unwrap();
        assert_eq!(r.duration_us, Some(250_000));
        assert_eq!(r.vhost.as_deref(), Some("shop.example"));
        assert!(f.has_duration && f.has_vhost);
        assert!(CompiledFormat::compile(FormatKind::Nginx, "$remote_addr $status").is_err(), "format without timestamp is rejected");
    }

    #[test]
    fn error_logs_apache_and_nginx() {
        let e = parse_error(FormatKind::Apache, "[Sun Nov 15 12:24:57.123456 2026] [mpm_prefork:error] [pid 1234] AH00161: server reached MaxRequestWorkers setting, consider raising the MaxRequestWorkers setting", 480).unwrap();
        assert_eq!(e.category, "worker_limit");
        assert_eq!(e.level, "error");
        assert_eq!(e.module.as_deref(), Some("mpm_prefork"));
        assert_eq!(e.ts, parse_iso_time("2026-11-15T04:24:57Z").unwrap().0);
        let e = parse_error(FormatKind::Apache, "[Sun Nov 15 12:24:58 2026] [:error] [pid 99] [client 203.0.113.9:51234] PHP Fatal error:  Allowed memory size of 134217728 bytes exhausted", 0).unwrap();
        assert_eq!(e.category, "memory");
        assert_eq!(e.client.as_deref(), Some("203.0.113.9"));
        let e = parse_error(FormatKind::Apache, "[Sun Nov 15 12:24:58 2026] [error] [client 1.2.3.4] PHP Warning:  mysqli_connect(): (HY000/1040): Too many connections", 0).unwrap();
        assert_eq!(e.category, "database");
        let e = parse_error(FormatKind::Nginx, "2026/11/15 12:24:57 [error] 1234#0: *5 upstream timed out (110: Connection timed out) while reading response header from upstream, client: 192.0.2.5, server: ex, request: \"GET / HTTP/1.1\"", 480).unwrap();
        assert_eq!(e.category, "upstream");
        assert_eq!(e.client.as_deref(), Some("192.0.2.5"));
        assert!(parse_error(FormatKind::Apache, "not an error line", 0).is_none());
        let e = parse_error(FormatKind::Apache, "[Sun Nov 15 12:24:58 2026] [error] DB login failed password=hunter2", 0).unwrap();
        assert!(!e.message.contains("hunter2"), "secrets in error messages are redacted");
    }
}
