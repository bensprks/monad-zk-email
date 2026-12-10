//! Raw message splitting (RFC 5322 header fields and body).

use crate::{Error, Result};

/// One header field exactly as it appears on the wire, including folding and the final CRLF.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderField {
    pub raw: Vec<u8>,
}

impl HeaderField {
    /// The field name as written (case preserved, trailing whitespace removed).
    pub fn name(&self) -> &[u8] {
        let colon = self
            .raw
            .iter()
            .position(|&b| b == b':')
            .expect("parsed fields have a colon");
        trim_end_wsp(&self.raw[..colon])
    }

    /// True if the field name matches `name` case-insensitively.
    pub fn is(&self, name: &str) -> bool {
        self.name().eq_ignore_ascii_case(name.as_bytes())
    }

    /// Everything after the colon, without the final CRLF (folding kept).
    pub fn raw_value(&self) -> &[u8] {
        let colon = self.raw.iter().position(|&b| b == b':').unwrap();
        let end = self.raw.len() - 2;
        &self.raw[colon + 1..end]
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    pub headers: Vec<HeaderField>,
    pub body: Vec<u8>,
}

impl Message {
    /// Header fields named `name`, top to bottom.
    pub fn all(&self, name: &str) -> impl Iterator<Item = &HeaderField> {
        self.headers.iter().filter(move |h| h.is(name))
    }
}

/// Converts lone LF line endings to CRLF. Mail clients often save `.eml` files with LF endings;
/// DKIM is computed over the CRLF wire form.
pub fn normalize_line_endings(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len() + raw.len() / 32);
    let mut prev = 0u8;
    for &b in raw {
        if b == b'\n' && prev != b'\r' {
            out.push(b'\r');
        }
        out.push(b);
        prev = b;
    }
    out
}

/// Splits a CRLF message into header fields and body. The header block ends at the first empty line.
pub fn parse(raw: &[u8]) -> Result<Message> {
    let raw = normalize_line_endings(raw);
    let mut headers: Vec<HeaderField> = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = find_crlf(&raw, pos).ok_or(Error::Message("header block not terminated"))?;
        let line = &raw[pos..line_end + 2];
        pos = line_end + 2;
        if line == b"\r\n" {
            break;
        }
        match line[0] {
            b' ' | b'\t' => {
                let last = headers
                    .last_mut()
                    .ok_or(Error::Message("continuation before first field"))?;
                last.raw.extend_from_slice(line);
            }
            _ => {
                let colon = line
                    .iter()
                    .position(|&b| b == b':')
                    .ok_or(Error::Message("header line without colon"))?;
                let name = trim_end_wsp(&line[..colon]);
                if name.is_empty() || !name.iter().all(|&b| (33..=126).contains(&b)) {
                    return Err(Error::Message("invalid field name"));
                }
                headers.push(HeaderField { raw: line.to_vec() });
            }
        }
    }
    Ok(Message {
        headers,
        body: raw[pos..].to_vec(),
    })
}

fn find_crlf(buf: &[u8], from: usize) -> Option<usize> {
    buf[from..]
        .windows(2)
        .position(|w| w == b"\r\n")
        .map(|i| from + i)
}

pub(crate) fn is_wsp(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

pub(crate) fn trim_end_wsp(s: &[u8]) -> &[u8] {
    let mut end = s.len();
    while end > 0 && is_wsp(s[end - 1]) {
        end -= 1;
    }
    &s[..end]
}

/// Extracts the single mailbox address of a From value (already unfolded), lowercased.
/// Accepts `addr@domain` or `Display Name <addr@domain>`; rejects groups and address lists.
pub fn from_address(value: &[u8]) -> Result<String> {
    let value = std::str::from_utf8(value).map_err(|_| Error::Message("From is not UTF-8"))?;
    let addr = match value.rfind('<') {
        Some(open) => {
            let close = value[open..]
                .find('>')
                .ok_or(Error::Message("unterminated angle address"))?
                + open;
            if !value[close + 1..].trim().is_empty() {
                return Err(Error::Policy("From must hold exactly one mailbox"));
            }
            if value[..open].contains('<') {
                return Err(Error::Policy("From must hold exactly one mailbox"));
            }
            &value[open + 1..close]
        }
        None => value.trim(),
    };
    if addr.contains(',') || addr.contains(';') {
        return Err(Error::Policy("From must hold exactly one mailbox"));
    }
    if addr.is_empty()
        || addr
            .bytes()
            .any(|b| b <= b' ' || b >= 0x7f || b == b'"' || b == b'<' || b == b'>' || b == b'\\')
    {
        return Err(Error::Policy("unsupported From address syntax"));
    }
    let at = addr
        .rfind('@')
        .ok_or(Error::Policy("From address has no domain"))?;
    if at == 0 || at + 1 == addr.len() || addr[..at].contains('@') {
        return Err(Error::Policy("unsupported From address syntax"));
    }
    Ok(addr.to_ascii_lowercase())
}

/// The domain part of a lowercased address.
pub fn address_domain(address: &str) -> &str {
    &address[address.rfind('@').map_or(0, |i| i + 1)..]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_folded_fields_and_body() {
        let m = parse(b"From: a@b.c\r\nSubject: hello\r\n  world\r\n\r\nbody\r\n").unwrap();
        assert_eq!(m.headers.len(), 2);
        assert_eq!(m.headers[1].raw, b"Subject: hello\r\n  world\r\n");
        assert_eq!(m.headers[1].raw_value(), b" hello\r\n  world");
        assert_eq!(m.body, b"body\r\n");
    }

    #[test]
    fn lf_files_are_normalized() {
        let m = parse(b"From: a@b.c\nSubject: x\n\nbody\n").unwrap();
        assert_eq!(m.headers[0].raw, b"From: a@b.c\r\n");
        assert_eq!(m.body, b"body\r\n");
    }

    #[test]
    fn from_address_forms() {
        assert_eq!(
            from_address(b"Alice@Example.com").unwrap(),
            "alice@example.com"
        );
        assert_eq!(
            from_address(b"\"Alice\" <alice@example.com>").unwrap(),
            "alice@example.com"
        );
        // The address in angle brackets wins over an address-like display name.
        assert_eq!(
            from_address(b"\"bob@evil.test\" <alice@example.com>").unwrap(),
            "alice@example.com"
        );
        assert!(from_address(b"a@x.com, b@y.com").is_err());
        assert!(from_address(b"<a@x.com>, <b@y.com>").is_err());
        assert!(from_address(b"no-domain").is_err());
    }
}
