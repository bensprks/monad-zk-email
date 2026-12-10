//! `DKIM-Signature` tag-list parsing (RFC 6376 §3.2 and §3.5).

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::canon::Canon;
use crate::mail::is_wsp;
use crate::{Error, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimSignature {
    pub algorithm: String,
    pub canon_header: Canon,
    pub canon_body: Canon,
    /// `d=`, lowercased.
    pub domain: String,
    /// `s=`, lowercased.
    pub selector: String,
    /// `h=`, lowercased, in order (duplicates kept: they oversign).
    pub signed_headers: Vec<String>,
    pub body_hash: Vec<u8>,
    pub signature: Vec<u8>,
    /// `l=`, if present. This project rejects it (see `verify`).
    pub body_length: Option<u64>,
    pub timestamp: Option<u64>,
    pub expiration: Option<u64>,
}

/// Splits a tag list into `(name, value)` pairs, whitespace-trimmed. Rejects duplicate tags.
pub fn tag_list(value: &[u8]) -> Result<Vec<(String, Vec<u8>)>> {
    let mut out: Vec<(String, Vec<u8>)> = Vec::new();
    for spec in value.split(|&b| b == b';') {
        let spec = trim_fws(spec);
        if spec.is_empty() {
            continue;
        }
        let eq = spec
            .iter()
            .position(|&b| b == b'=')
            .ok_or(Error::Signature("tag without '='"))?;
        let name =
            std::str::from_utf8(trim_fws(&spec[..eq])).map_err(|_| Error::Signature("tag name"))?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(Error::Signature("tag name"));
        }
        if out.iter().any(|(n, _)| n == name) {
            return Err(Error::Signature("duplicate tag"));
        }
        out.push((name.to_string(), trim_fws(&spec[eq + 1..]).to_vec()));
    }
    Ok(out)
}

fn trim_fws(s: &[u8]) -> &[u8] {
    let ws = |b: &u8| is_wsp(*b) || *b == b'\r' || *b == b'\n';
    let start = s.iter().position(|b| !ws(b)).unwrap_or(s.len());
    let end = s.iter().rposition(|b| !ws(b)).map_or(start, |i| i + 1);
    &s[start..end]
}

fn strip_fws(s: &[u8]) -> Vec<u8> {
    s.iter()
        .copied()
        .filter(|&b| !(is_wsp(b) || b == b'\r' || b == b'\n'))
        .collect()
}

fn ascii(v: &[u8], what: &'static str) -> Result<String> {
    String::from_utf8(strip_fws(v)).map_err(|_| Error::Signature(what))
}

fn number(v: &[u8], what: &'static str) -> Result<u64> {
    let s = ascii(v, what)?;
    if s.is_empty() || s.len() > 12 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::Signature(what));
    }
    s.parse().map_err(|_| Error::Signature(what))
}

impl DkimSignature {
    /// Parses the raw value (after the colon) of a `DKIM-Signature` field.
    pub fn parse(raw_value: &[u8]) -> Result<Self> {
        let tags = tag_list(raw_value)?;
        let get = |name: &str| {
            tags.iter()
                .find(|(n, _)| n == name)
                .map(|(_, v)| v.as_slice())
        };
        let req = |name: &'static str| get(name).ok_or(Error::Signature(name));

        if ascii(req("v")?, "v")? != "1" {
            return Err(Error::Signature("v"));
        }
        let algorithm = ascii(req("a")?, "a")?.to_ascii_lowercase();
        let (canon_header, canon_body) = match get("c") {
            None => (Canon::Simple, Canon::Simple),
            Some(c) => {
                let c = ascii(c, "c")?.to_ascii_lowercase();
                let mut parts = c.splitn(2, '/');
                let parse = |s: Option<&str>| match s {
                    None | Some("simple") => Ok(Canon::Simple),
                    Some("relaxed") => Ok(Canon::Relaxed),
                    _ => Err(Error::Signature("c")),
                };
                (parse(parts.next())?, parse(parts.next())?)
            }
        };
        let domain = ascii(req("d")?, "d")?.to_ascii_lowercase();
        let selector = ascii(req("s")?, "s")?.to_ascii_lowercase();
        let signed_headers: Vec<String> = ascii(req("h")?, "h")?
            .split(':')
            .map(|h| h.trim().to_ascii_lowercase())
            .collect();
        if signed_headers.iter().any(|h| h.is_empty()) {
            return Err(Error::Signature("h"));
        }
        let body_hash = STANDARD
            .decode(strip_fws(req("bh")?))
            .map_err(|_| Error::Signature("bh"))?;
        let signature = STANDARD
            .decode(strip_fws(req("b")?))
            .map_err(|_| Error::Signature("b"))?;
        let body_length = get("l").map(|v| number(v, "l")).transpose()?;
        let timestamp = get("t").map(|v| number(v, "t")).transpose()?;
        let expiration = get("x").map(|v| number(v, "x")).transpose()?;
        Ok(Self {
            algorithm,
            canon_header,
            canon_body,
            domain,
            selector,
            signed_headers,
            body_hash,
            signature,
            body_length,
            timestamp,
            expiration,
        })
    }
}

/// Returns `raw` (a whole `DKIM-Signature` field) with the value of its `b=` tag removed, keeping
/// everything else byte for byte (RFC 6376 §3.7).
pub fn strip_b_value(raw: &[u8]) -> Result<Vec<u8>> {
    let colon = raw
        .iter()
        .position(|&b| b == b':')
        .ok_or(Error::Signature("no colon"))?;
    let mut out = raw[..=colon].to_vec();
    let value = &raw[colon + 1..];
    let mut found = false;
    for (i, chunk) in value.split(|&b| b == b';').enumerate() {
        if i > 0 {
            out.push(b';');
        }
        let eq = chunk.iter().position(|&b| b == b'=');
        let is_b = eq.is_some_and(|eq| trim_fws(&chunk[..eq]) == b"b");
        if is_b {
            if found {
                return Err(Error::Signature("duplicate tag"));
            }
            found = true;
            out.extend_from_slice(&chunk[..=eq.unwrap()]);
            // Keep a trailing CRLF if `b=` is the last tag.
            if chunk.ends_with(b"\r\n") {
                out.extend_from_slice(b"\r\n");
            }
        } else {
            out.extend_from_slice(chunk);
        }
    }
    if !found {
        return Err(Error::Signature("b"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tags() {
        let v = b" v=1; a=rsa-sha256; c=relaxed/simple; d=Example.COM;\r\n s=sel; h=From:Subject:from;\r\n bh=AAAA; b=AA\r\n AA";
        let s = DkimSignature::parse(v).unwrap();
        assert_eq!(s.domain, "example.com");
        assert_eq!(s.canon_header, Canon::Relaxed);
        assert_eq!(s.canon_body, Canon::Simple);
        assert_eq!(s.signed_headers, ["from", "subject", "from"]);
        assert_eq!(s.signature, vec![0, 0, 0]);
    }

    #[test]
    fn rejects_duplicate_tags() {
        assert!(tag_list(b"a=1; a=2").is_err());
        assert!(tag_list(b"d=x.com; d =x.com").is_err());
        assert!(tag_list(b"s = a; s=b").is_err());
    }

    /// RFC 6376 §3.2 allows FWS around `=`; relaxed canonicalization leaves single spaces. Spaces
    /// inside a `d=`, `s=` or `c=` value are not part of the value (the circuit skips them too).
    #[test]
    fn whitespace_around_and_inside_tag_values() {
        let v = b" v=1; a=rsa-sha256; c = relaxed / relaxed; d = Exa mple.com ; s = sel ; h=from; bh=AAAA; b=AAAA";
        let s = DkimSignature::parse(v).unwrap();
        assert_eq!(s.domain, "example.com");
        assert_eq!(s.selector, "sel");
        assert_eq!(
            (s.canon_header, s.canon_body),
            (Canon::Relaxed, Canon::Relaxed)
        );
        let l =
            DkimSignature::parse(b"v=1; a=rsa-sha256; d=x.com; s=s; h=from; bh=AAAA; b=AAAA; l =5")
                .unwrap();
        assert_eq!(l.body_length, Some(5)); // and `verify` refuses any l=
    }

    #[test]
    fn strips_b_only() {
        let raw = b"DKIM-Signature: v=1; bh=xyz; b=abc\r\n def; d=x\r\n";
        assert_eq!(
            strip_b_value(raw).unwrap(),
            b"DKIM-Signature: v=1; bh=xyz; b=; d=x\r\n"
        );
        let last = b"DKIM-Signature: v=1; b=abc\r\n";
        assert_eq!(strip_b_value(last).unwrap(), b"DKIM-Signature: v=1; b=\r\n");
    }
}
