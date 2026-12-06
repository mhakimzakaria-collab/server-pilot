//! Secret redaction applied before anything is logged, audited or stored in history.

pub fn redact(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    // Private key blocks.
    let mut rest = value;
    while let Some(start) = rest.find("-----BEGIN") {
        out.push_str(&rest[..start]);
        match rest[start..].find("-----END") {
            Some(end_rel) => {
                let after_end = start + end_rel + "-----END".len();
                let close = rest[after_end..].find("-----").map(|i| after_end + i + 5).unwrap_or(rest.len());
                out.push_str("[PRIVATE KEY REDACTED]");
                rest = &rest[close..];
            }
            None => {
                out.push_str("[PRIVATE KEY REDACTED]");
                rest = "";
            }
        }
    }
    out.push_str(rest);
    redact_assignments(&out)
}

fn redact_assignments(value: &str) -> String {
    const KEYS: [&str; 7] = ["password", "passwd", "pwd", "token", "api_key", "apikey", "secret"];
    let lower = value.to_ascii_lowercase();
    let bytes = value.as_bytes();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    'outer: while i < value.len() {
        for key in KEYS {
            if lower[i..].starts_with(key) {
                let mut j = i + key.len();
                while j < bytes.len() && bytes[j] == b' ' {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'=' || bytes[j] == b':') {
                    j += 1;
                    while j < bytes.len() && bytes[j] == b' ' {
                        j += 1;
                    }
                    let mut k = j;
                    while k < bytes.len() && !matches!(bytes[k], b' ' | b',' | b';' | b'\n' | b'&') {
                        k += 1;
                    }
                    out.push_str(&value[i..j]);
                    out.push_str("[REDACTED]");
                    i = k;
                    continue 'outer;
                }
            }
        }
        let ch = value[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::redact;
    #[test]
    fn redacts_assignments_and_keys() {
        assert_eq!(redact("user=a password=hunter2 x"), "user=a password=[REDACTED] x");
        assert_eq!(redact("TOKEN: abc;"), "TOKEN: [REDACTED];");
        let key = "a -----BEGIN OPENSSH PRIVATE KEY-----\nzzz\n-----END OPENSSH PRIVATE KEY----- b";
        assert_eq!(redact(key), "a [PRIVATE KEY REDACTED] b");
        assert_eq!(redact("héllo"), "héllo");
    }
}
