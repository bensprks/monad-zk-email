//! Native DKIM verification under the policy the statement enforces.
//!
//! On top of RFC 6376 this refuses: algorithms other than `rsa-sha256`; the `l=` body-length tag;
//! signatures whose `h=` omits From or Subject; messages with more than one From or Subject field;
//! and a `d=` that differs from the From address's domain. See `docs/dkim-pitfalls.md`.

use sha2::{Digest, Sha256};

use crate::canon::{self, Canon};
use crate::dns::RsaPublicKey;
use crate::mail::{self, Message};
use crate::signature::{DkimSignature, strip_b_value};
use crate::{Error, Result, rsa};

/// A byte range `[start, start + len)` inside the header hash input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Span {
    pub start: usize,
    pub len: usize,
}

#[derive(Clone, Debug)]
pub struct Verified {
    pub signature: DkimSignature,
    /// The exact bytes SHA-256 hashes for the signature: the selected header fields, then the
    /// `DKIM-Signature` field with an empty `b=` and no final CRLF, all canonicalized.
    pub header_input: Vec<u8>,
    pub header_digest: [u8; 32],
    /// Canonical From and Subject fields inside `header_input`.
    pub from_field: Span,
    pub subject_field: Span,
    /// Canonical `DKIM-Signature` field and its `d=` and `s=` values inside `header_input`.
    pub dkim_field: Span,
    pub d_value: Span,
    pub s_value: Span,
    pub from_address: String,
    /// The Subject value after relaxed canonicalization, whatever `c=` says.
    pub subject: Vec<u8>,
    pub body_hash_ok: bool,
}

/// Verifies the message's `DKIM-Signature` for (`domain`, `selector`) under `key`.
pub fn verify(msg: &Message, key: &RsaPublicKey, domain: &str, selector: &str) -> Result<Verified> {
    let mut froms = msg.all("from");
    let from = froms.next().ok_or(Error::Policy("no From field"))?;
    if froms.next().is_some() {
        return Err(Error::Policy("more than one From field"));
    }
    let mut subjects = msg.all("subject");
    let subject = subjects.next().ok_or(Error::Policy("no Subject field"))?;
    if subjects.next().is_some() {
        return Err(Error::Policy("more than one Subject field"));
    }
    let from_address = mail::from_address(&canon::relaxed_value(from.raw_value()))?;

    let mut last_err = Error::Policy("no DKIM-Signature for this domain and selector");
    for field in msg.all("dkim-signature") {
        let sig = match DkimSignature::parse(field.raw_value()) {
            Ok(s) => s,
            Err(e) => {
                last_err = e;
                continue;
            }
        };
        if sig.domain != domain || sig.selector != selector {
            continue;
        }
        return check(msg, key, field, sig, &from_address, subject);
    }
    Err(last_err)
}

fn check(
    msg: &Message,
    key: &RsaPublicKey,
    dkim: &mail::HeaderField,
    sig: DkimSignature,
    from_address: &str,
    subject: &mail::HeaderField,
) -> Result<Verified> {
    if sig.algorithm != "rsa-sha256" {
        return Err(Error::Policy("only a=rsa-sha256 is supported"));
    }
    if sig.body_length.is_some() {
        return Err(Error::Policy("l= (body length) is not accepted"));
    }
    if !sig.signed_headers.iter().any(|h| h == "from")
        || !sig.signed_headers.iter().any(|h| h == "subject")
    {
        return Err(Error::Policy("h= must cover From and Subject"));
    }
    if mail::address_domain(from_address) != sig.domain {
        return Err(Error::Policy("d= must equal the From domain"));
    }

    // Header fields in h= order, each taking the bottom-most unused instance (RFC 6376 §5.4.2).
    let mut used = vec![false; msg.headers.len()];
    let mut header_input = Vec::new();
    let mut from_field = None;
    let mut subject_field = None;
    for name in &sig.signed_headers {
        let Some(idx) = (0..msg.headers.len())
            .rev()
            .find(|&i| !used[i] && msg.headers[i].is(name))
        else {
            continue; // Oversigned: absent fields contribute nothing.
        };
        used[idx] = true;
        let c = canon::header(&msg.headers[idx], sig.canon_header);
        let span = Span {
            start: header_input.len(),
            len: c.len(),
        };
        if name == "from" {
            from_field = Some(span);
        } else if name == "subject" {
            subject_field = Some(span);
        }
        header_input.extend_from_slice(&c);
    }
    let stripped = mail::HeaderField {
        raw: strip_b_value(&dkim.raw)?,
    };
    let mut c = canon::header(&stripped, sig.canon_header);
    c.truncate(c.len() - 2);
    let dkim_field = Span {
        start: header_input.len(),
        len: c.len(),
    };
    let (d_value, s_value) = tag_spans(&c, dkim_field.start)?;
    header_input.extend_from_slice(&c);

    let header_digest: [u8; 32] = Sha256::digest(&header_input).into();
    if !rsa::verify(&key.n, &sig.signature, &header_digest) {
        return Err(Error::BadSignature);
    }
    let body_hash_ok =
        Sha256::digest(canon::body(&msg.body, sig.canon_body)).as_slice() == sig.body_hash;

    Ok(Verified {
        header_input,
        header_digest,
        from_field: from_field.expect("h= covers from"),
        subject_field: subject_field.expect("h= covers subject"),
        dkim_field,
        d_value,
        s_value,
        from_address: from_address.to_string(),
        subject: canon::relaxed_value(subject.raw_value()),
        body_hash_ok,
        signature: sig,
    })
}

/// Spans of the `d=` and `s=` values in a canonical `DKIM-Signature` field.
fn tag_spans(field: &[u8], base: usize) -> Result<(Span, Span)> {
    let colon = field.iter().position(|&b| b == b':').unwrap();
    let mut pos = colon + 1;
    let (mut d, mut s) = (None, None);
    for chunk in field[colon + 1..].split(|&b| b == b';') {
        if let Some(eq) = chunk.iter().position(|&b| b == b'=') {
            let name = chunk[..eq].trim_ascii();
            let v = &chunk[eq + 1..];
            let lead = v.iter().take_while(|b| b.is_ascii_whitespace()).count();
            let len = v.trim_ascii().len();
            let span = Span {
                start: base + pos + eq + 1 + lead,
                len,
            };
            match name {
                b"d" => d = Some(span),
                b"s" => s = Some(span),
                _ => {}
            }
        }
        pos += chunk.len() + 1;
    }
    Ok((
        d.ok_or(Error::Signature("d"))?,
        s.ok_or(Error::Signature("s"))?,
    ))
}

/// Re-exported for callers that canonicalize bodies themselves.
pub fn body_hash(body: &[u8], c: Canon) -> [u8; 32] {
    Sha256::digest(canon::body(body, c)).into()
}
