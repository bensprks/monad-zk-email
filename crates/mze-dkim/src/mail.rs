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

/// Longest address the statement accepts (the commitment's fixed width).
pub const MAX_ADDRESS_BYTES: usize = 120;

/// Extracts the single mailbox address of a relaxed-canonical From value `V`, lowercased.
///
/// The grammar, identical to the DKIM circuit's (`docs/public-inputs.md`, rule 4):
///
/// - **Bare form** (no `<` in `V`): `V = A`.
/// - **Angle form**: `V = D "<" A ">"`, with `>` the last byte of `V`. The display name `D` is
///   read left to right. Outside quotes its bytes are `0x20..=0x7e` except `,` `;` `@` `:` `>`
///   `\`; a `"` opens a quoted part, and the first `<` ends `D`. Inside quotes the bytes are
///   `0x20..=0x7e` except `\` (no escapes), and the next `"` closes the quoted part.
/// - **Address** `A`: 1..=120 bytes in `0x21..=0x7e`, none of `" ( ) , ; : < > \ [ ]`, with
///   exactly one `@` that is neither its first nor its last byte.
///
/// So `"Doe, John" <j@x.com>` and RFC 2047 encoded-words are accepted, while address lists,
/// groups, `attacker@x.com <victim@x.com>`, comments and raw non-ASCII are refused.
pub fn from_address(value: &[u8]) -> Result<String> {
    const ONE: Error = Error::Policy("From must hold exactly one mailbox");
    let addr = if !value.contains(&b'<') {
        value
    } else {
        let mut quoted = false;
        let mut open = None;
        for (i, &b) in value.iter().enumerate() {
            if !(0x20..=0x7e).contains(&b) || b == b'\\' {
                return Err(ONE);
            }
            if b == b'"' {
                quoted = !quoted;
            } else if !quoted {
                if b == b'<' {
                    open = Some(i);
                    break;
                }
                if matches!(b, b',' | b';' | b'@' | b':' | b'>') {
                    return Err(ONE);
                }
            }
        }
        let open = open.ok_or(ONE)?;
        if value.last() != Some(&b'>') {
            return Err(ONE);
        }
        &value[open + 1..value.len() - 1]
    };
    let bad = |b: u8| {
        !(0x21..=0x7e).contains(&b)
            || matches!(
                b,
                b'"' | b'(' | b')' | b',' | b';' | b':' | b'<' | b'>' | b'\\' | b'[' | b']'
            )
    };
    if addr.is_empty() || addr.len() > MAX_ADDRESS_BYTES || addr.iter().any(|&b| bad(b)) {
        return Err(Error::Policy("unsupported From address syntax"));
    }
    let ats: Vec<usize> = addr
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'@')
        .map(|(i, _)| i)
        .collect();
    match ats[..] {
        [at] if at != 0 && at + 1 != addr.len() => {}
        [] => return Err(Error::Policy("From address has no domain")),
        _ => return Err(Error::Policy("unsupported From address syntax")),
    }
    // Every byte is printable ASCII, so this is valid UTF-8.
    Ok(String::from_utf8(addr.to_ascii_lowercase()).unwrap())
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
        for (v, want) in [
            (&b"Alice@Example.com"[..], "alice@example.com"),
            (b"\"Alice\" <alice@example.com>", "alice@example.com"),
            (b"Alice Example <alice@example.com>", "alice@example.com"),
            (b"<alice@example.com>", "alice@example.com"),
            (
                b"\"bob@evil.test\" <alice@example.com>",
                "alice@example.com",
            ),
            (b"\"Doe, John\" <john@example.com>", "john@example.com"),
            (
                b"\"<victim@corp.com>\" <attacker@corp.com>",
                "attacker@corp.com",
            ),
            (b"\"a\" b (c) \"d;e\" <x@example.com>", "x@example.com"),
            (b"=?UTF-8?B?WsO2ZQ==?= <zoe@example.com>", "zoe@example.com"),
        ] {
            assert_eq!(
                from_address(v).unwrap(),
                want,
                "{}",
                String::from_utf8_lossy(v)
            );
        }
    }

    #[test]
    fn from_address_refuses_more_than_one_mailbox() {
        for v in [
            // A second mailbox before an angle address: the first parser returned the victim.
            &b"attacker@corp.com, <victim@corp.com>"[..],
            b"attacker@corp.com <victim@corp.com>",
            b"attacker@corp.com; <victim@corp.com>",
            b"a@x.com, b@y.com",
            b"<a@x.com>, <b@y.com>",
            b"Attacker <attacker@corp.com> <victim@corp.com>",
            b"<victim@corp.com> attacker@corp.com",
            b"<victim@corp.com> <attacker@corp.com>",
            b"group: a@x.com, b@y.com;",
            b"undisclosed-recipients:;",
            b"Doe, John <john@example.com>",
            b"\"unterminated <a@x.com>",
            b"\"a\\\"b\" <a@x.com>",
            b"Name > <a@x.com>",
            b"Name <a@x.com",
            b"Name a@x.com>",
            b"<a@x.com> trailing",
        ] {
            assert!(from_address(v).is_err(), "{}", String::from_utf8_lossy(v));
        }
        // Raw non-ASCII display names are refused (encoded-words are fine).
        assert!(from_address("Zoë <zoe@example.com>".as_bytes()).is_err());
        assert!(from_address("\"Zoë\" <zoe@example.com>".as_bytes()).is_err());
    }

    #[test]
    fn from_address_refuses_bad_addresses() {
        for v in [
            &b""[..],
            b"<>",
            b"no-domain",
            b"@example.com",
            b"alice@",
            b"a@b@example.com",
            b"alice@example.com (Victim <victim@example.com>)",
            b"alice@example.com (comment)",
            b"al ice@example.com",
            b"\"alice\"@example.com",
            b"alice@[127.0.0.1]",
            "zoë@example.com".as_bytes(),
        ] {
            assert!(from_address(v).is_err(), "{}", String::from_utf8_lossy(v));
        }
        let long = format!("{}@example.com", "a".repeat(MAX_ADDRESS_BYTES - 11));
        assert_eq!(long.len(), MAX_ADDRESS_BYTES + 1);
        assert!(from_address(long.as_bytes()).is_err());
        assert!(from_address(&long.as_bytes()[1..]).is_ok());
    }
}
