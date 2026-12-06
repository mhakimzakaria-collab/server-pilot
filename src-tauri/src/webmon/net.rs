//! IP address helpers: CIDR parsing/matching (IPv4 and IPv6) and trusted-proxy client attribution.
use std::net::IpAddr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    /// Parses `a.b.c.d`, `a.b.c.d/n`, `v6`, `v6/n`. A bare address is a host route (/32 or /128).
    pub fn parse(text: &str) -> Option<Cidr> {
        let t = text.trim();
        let (a, p) = match t.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (t, None),
        };
        let addr: IpAddr = a.trim_start_matches('[').trim_end_matches(']').parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match p {
            Some(p) => p.parse::<u8>().ok().filter(|p| *p <= max)?,
            None => max,
        };
        Some(Cidr { addr, prefix })
    }

    pub fn contains(&self, ip: &IpAddr) -> bool {
        match (self.addr, normalise(*ip)) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u32::MAX << (32 - self.prefix as u32);
                (u32::from(net) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                if self.prefix == 0 {
                    return true;
                }
                let mask = u128::MAX << (128 - self.prefix as u32);
                (u128::from(net) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

/// IPv4-mapped IPv6 (`::ffff:1.2.3.4`) is treated as the IPv4 address.
pub fn normalise(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Parses an address as it appears in logs: may carry brackets or a `:port` suffix (IPv4 only, or bracketed v6).
pub fn parse_ip(text: &str) -> Option<IpAddr> {
    let t = text.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(normalise(ip));
    }
    if let Some(rest) = t.strip_prefix('[') {
        let inner = rest.split(']').next()?;
        return inner.parse::<IpAddr>().ok().map(normalise);
    }
    if let Some((a, port)) = t.rsplit_once(':') {
        if port.chars().all(|c| c.is_ascii_digit()) && a.contains('.') {
            return a.parse::<IpAddr>().ok().map(normalise);
        }
    }
    None
}

/// Resolves the attributed client address.
///
/// `peer` is the TCP peer (`%h`/`%a`/`$remote_addr`). A forwarded header value (`X-Forwarded-For`, or a custom
/// header such as `%{X-Client-IP}i`) is used **only** when the peer is inside a trusted proxy range. The chain is
/// walked right-to-left, skipping trusted proxies; the first untrusted address is the client. Anything that
/// does not parse as an IP stops the walk (the header is attacker-controlled beyond the last trusted hop).
pub fn attribute_client(peer: Option<IpAddr>, forwarded: Option<&str>, trusted: &[Cidr]) -> (Option<IpAddr>, bool) {
    let Some(peer) = peer else { return (None, false) };
    if trusted.is_empty() || !trusted.iter().any(|c| c.contains(&peer)) {
        return (Some(peer), false);
    }
    let Some(header) = forwarded.map(str::trim).filter(|h| !h.is_empty() && *h != "-") else { return (Some(peer), false) };
    let mut candidate = peer;
    for hop in header.rsplit(',') {
        match parse_ip(hop) {
            Some(ip) => {
                candidate = ip;
                if !trusted.iter().any(|c| c.contains(&ip)) {
                    return (Some(ip), true);
                }
            }
            None => break,
        }
    }
    (Some(candidate), candidate != peer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_matching_v4_v6_and_mapped() {
        let c = Cidr::parse("10.20.0.0/16").unwrap();
        assert!(c.contains(&"10.20.5.7".parse().unwrap()));
        assert!(!c.contains(&"10.30.0.1".parse().unwrap()));
        assert!(c.contains(&"::ffff:10.20.1.1".parse().unwrap()), "IPv4-mapped IPv6 matches the v4 range");
        let c6 = Cidr::parse("2001:db8::/32").unwrap();
        assert!(c6.contains(&"2001:db8:1::5".parse().unwrap()));
        assert!(!c6.contains(&"2001:db9::1".parse().unwrap()));
        assert!(!c6.contains(&"10.0.0.1".parse().unwrap()), "families never cross-match");
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(&"8.8.8.8".parse().unwrap()));
        assert!(Cidr::parse("1.2.3.4").unwrap().contains(&"1.2.3.4".parse().unwrap()));
        assert!(Cidr::parse("1.2.3.4/33").is_none());
        assert!(Cidr::parse("::1/129").is_none());
        assert!(Cidr::parse("nonsense").is_none());
        assert!(Cidr::parse("192.168.1.77/24").unwrap().contains(&"192.168.1.1".parse().unwrap()), "host bits are ignored");
    }

    #[test]
    fn parse_ip_handles_ports_and_brackets() {
        assert_eq!(parse_ip("1.2.3.4:5678"), Some("1.2.3.4".parse().unwrap()));
        assert_eq!(parse_ip("[2001:db8::1]:443"), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(parse_ip("2001:db8::1"), Some("2001:db8::1".parse().unwrap()));
        assert_eq!(parse_ip("-"), None);
        assert_eq!(parse_ip("unknown"), None);
    }

    #[test]
    fn forwarded_header_trusted_only_from_trusted_proxies() {
        let trusted = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let lb: IpAddr = "10.0.0.5".parse().unwrap();
        let outside: IpAddr = "203.0.113.9".parse().unwrap();
        // Untrusted peer: header ignored (spoofing attempt).
        assert_eq!(attribute_client(Some(outside), Some("1.1.1.1"), &trusted), (Some(outside), false));
        // Trusted LB: rightmost untrusted hop wins; leftmost (client-supplied) spoof is ignored.
        assert_eq!(attribute_client(Some(lb), Some("6.6.6.6, 198.51.100.7, 10.0.0.9"), &trusted), (Some("198.51.100.7".parse().unwrap()), true));
        // Garbage in the chain stops the walk.
        assert_eq!(attribute_client(Some(lb), Some("evil, 10.0.0.9"), &trusted), (Some("10.0.0.9".parse().unwrap()), true));
        // No trusted proxies configured: header never used.
        assert_eq!(attribute_client(Some(lb), Some("1.1.1.1"), &[]), (Some(lb), false));
        assert_eq!(attribute_client(Some(lb), Some("-"), &trusted), (Some(lb), false));
    }
}
