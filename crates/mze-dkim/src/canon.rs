//! RFC 6376 §3.4 canonicalization.

use crate::mail::{HeaderField, is_wsp};

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Canon {
    Simple,
    Relaxed,
}

/// Canonical form of one header field, ending in CRLF.
pub fn header(field: &HeaderField, c: Canon) -> Vec<u8> {
    match c {
        Canon::Simple => field.raw.clone(),
        Canon::Relaxed => {
            let mut out = field.name().to_ascii_lowercase();
            out.push(b':');
            out.extend_from_slice(&relaxed_value(field.raw_value()));
            out.extend_from_slice(b"\r\n");
            out
        }
    }
}

/// Relaxed form of a header value: unfolded, whitespace runs collapsed to one space, and
/// leading and trailing whitespace removed (RFC 6376 §3.4.2).
pub fn relaxed_value(raw_value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw_value.len());
    let mut pending_space = false;
    let mut i = 0;
    while i < raw_value.len() {
        let b = raw_value[i];
        if b == b'\r' && raw_value.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if is_wsp(b) {
            pending_space = true;
        } else {
            if pending_space && !out.is_empty() {
                out.push(b' ');
            }
            pending_space = false;
            out.push(b);
        }
        i += 1;
    }
    out
}

/// Canonical body (RFC 6376 §3.4.3 and §3.4.4).
pub fn body(body: &[u8], c: Canon) -> Vec<u8> {
    let mut lines: Vec<Vec<u8>> = split_lines(body);
    if c == Canon::Relaxed {
        for line in &mut lines {
            let mut out = Vec::with_capacity(line.len());
            let mut pending_space = false;
            for &b in line.iter() {
                if is_wsp(b) {
                    pending_space = true;
                } else {
                    if pending_space {
                        out.push(b' ');
                    }
                    pending_space = false;
                    out.push(b);
                }
            }
            *line = out;
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return match c {
            Canon::Simple => b"\r\n".to_vec(),
            Canon::Relaxed => Vec::new(),
        };
    }
    let mut out = Vec::with_capacity(body.len() + 2);
    for line in lines {
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// Splits on CRLF. A final line without CRLF is kept as a line.
fn split_lines(body: &[u8]) -> Vec<Vec<u8>> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut i = 0;
    while i + 1 < body.len() {
        if body[i] == b'\r' && body[i + 1] == b'\n' {
            lines.push(body[start..i].to_vec());
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < body.len() {
        lines.push(body[start..].to_vec());
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail::parse;

    // RFC 6376 §3.4.5 example.
    const MSG: &[u8] = b"A: X\r\nB : Y\t\r\n\tZ  \r\n\r\n C \r\nD \t E\r\n\r\n\r\n";

    #[test]
    fn rfc6376_relaxed_example() {
        let m = parse(MSG).unwrap();
        let h: Vec<u8> = m
            .headers
            .iter()
            .flat_map(|f| header(f, Canon::Relaxed))
            .collect();
        assert_eq!(h, b"a:X\r\nb:Y Z\r\n");
        assert_eq!(body(&m.body, Canon::Relaxed), b" C\r\nD E\r\n");
    }

    #[test]
    fn rfc6376_simple_example() {
        let m = parse(MSG).unwrap();
        let h: Vec<u8> = m
            .headers
            .iter()
            .flat_map(|f| header(f, Canon::Simple))
            .collect();
        assert_eq!(h, b"A: X\r\nB : Y\t\r\n\tZ  \r\n");
        assert_eq!(body(&m.body, Canon::Simple), b" C \r\nD \t E\r\n");
    }

    #[test]
    fn empty_bodies() {
        assert_eq!(body(b"", Canon::Simple), b"\r\n");
        assert_eq!(body(b"\r\n\r\n", Canon::Simple), b"\r\n");
        assert_eq!(body(b"", Canon::Relaxed), b"");
        assert_eq!(body(b"  \r\n", Canon::Relaxed), b"");
    }

    #[test]
    fn missing_final_crlf_is_added() {
        assert_eq!(body(b"abc", Canon::Simple), b"abc\r\n");
        assert_eq!(body(b"abc  ", Canon::Relaxed), b"abc\r\n");
    }
}
