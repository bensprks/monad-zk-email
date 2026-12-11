//! DKIM key records (RFC 6376 §3.6.1) and the DER they carry.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use num_bigint::BigUint;

use crate::signature::tag_list;
use crate::{Error, Result};

/// The only RSA modulus size the statement supports.
pub const MODULUS_BITS: u64 = 2048;
pub const MODULUS_BYTES: usize = 256;
/// The only public exponent the statement supports.
pub const EXPONENT: u32 = 65_537;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RsaPublicKey {
    pub n: BigUint,
}

impl RsaPublicKey {
    /// Big-endian modulus, exactly 256 bytes: the form `DkimKeyRegistry.storeKey` takes.
    pub fn modulus_bytes(&self) -> [u8; MODULUS_BYTES] {
        let be = self.n.to_bytes_be();
        let mut out = [0u8; MODULUS_BYTES];
        out[MODULUS_BYTES - be.len()..].copy_from_slice(&be);
        out
    }
}

/// Parses a TXT record such as `v=DKIM1; k=rsa; p=MIIBIjANBg...` and enforces RSA-2048, e = 65537.
/// An empty `p=` means the key was revoked by the domain.
pub fn parse_key_record(txt: &str) -> Result<RsaPublicKey> {
    let tags = tag_list(txt.as_bytes()).map_err(|_| Error::KeyRecord("tag list"))?;
    let get = |name: &str| {
        tags.iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    };
    if let Some(v) = get("v")
        && (v != b"DKIM1" || tags[0].0 != "v")
    {
        return Err(Error::KeyRecord("v"));
    }
    if let Some(k) = get("k")
        && !k.eq_ignore_ascii_case(b"rsa")
    {
        return Err(Error::Key("only k=rsa is supported"));
    }
    if let Some(h) = get("h") {
        let ok = h
            .split(|&b| b == b':')
            .any(|a| a.trim_ascii().eq_ignore_ascii_case(b"sha256"));
        if !ok {
            return Err(Error::Key("key record does not allow sha256"));
        }
    }
    let p = get("p").ok_or(Error::KeyRecord("p"))?;
    let p: Vec<u8> = p
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if p.is_empty() {
        return Err(Error::Key("key revoked (empty p=)"));
    }
    let der = STANDARD
        .decode(&p)
        .map_err(|_| Error::KeyRecord("p is not base64"))?;
    let (n, e) = rsa_from_der(&der)?;
    if n.bits() != MODULUS_BITS {
        return Err(Error::Key(if n.bits() < MODULUS_BITS {
            "key shorter than 2048 bits"
        } else {
            "key longer than 2048 bits"
        }));
    }
    if e != BigUint::from(EXPONENT) {
        return Err(Error::Key("exponent is not 65537"));
    }
    if !n.bit(0) {
        return Err(Error::Key("even modulus"));
    }
    Ok(RsaPublicKey { n })
}

/// Accepts a SubjectPublicKeyInfo (the usual DKIM form) or a bare PKCS#1 RSAPublicKey.
fn rsa_from_der(der: &[u8]) -> Result<(BigUint, BigUint)> {
    let (tag, body, rest) = tlv(der)?;
    if tag != 0x30 || !rest.is_empty() {
        return Err(Error::KeyRecord("DER: expected SEQUENCE"));
    }
    let (first_tag, _, _) = tlv(body)?;
    let rsa_key = if first_tag == 0x30 {
        // SubjectPublicKeyInfo: AlgorithmIdentifier, BIT STRING.
        let (_, alg, rest) = tlv(body)?;
        let (oid_tag, oid, _) = tlv(alg)?;
        const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        if oid_tag != 0x06 || oid != RSA_ENCRYPTION {
            return Err(Error::Key("not an rsaEncryption key"));
        }
        let (bs_tag, bits, rest) = tlv(rest)?;
        if bs_tag != 0x03 || !rest.is_empty() || bits.first() != Some(&0) {
            return Err(Error::KeyRecord("DER: expected BIT STRING"));
        }
        let (t, k, rest) = tlv(&bits[1..])?;
        if t != 0x30 || !rest.is_empty() {
            return Err(Error::KeyRecord("DER: expected RSAPublicKey"));
        }
        k
    } else {
        body
    };
    let (t1, n, rest) = tlv(rsa_key)?;
    let (t2, e, rest) = tlv(rest)?;
    if t1 != 0x02 || t2 != 0x02 || !rest.is_empty() {
        return Err(Error::KeyRecord("DER: expected two INTEGERs"));
    }
    Ok((BigUint::from_bytes_be(n), BigUint::from_bytes_be(e)))
}

/// Reads one DER TLV: `(tag, contents, remainder)`.
fn tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let err = Error::KeyRecord("DER: truncated");
    let (&tag, rest) = buf.split_first().ok_or(err.clone())?;
    let (&len0, mut rest) = rest.split_first().ok_or(err.clone())?;
    let len = if len0 < 0x80 {
        len0 as usize
    } else {
        let n = (len0 & 0x7f) as usize;
        if n == 0 || n > 2 || rest.len() < n {
            return Err(err);
        }
        let l = rest[..n].iter().fold(0usize, |a, &b| (a << 8) | b as usize);
        rest = &rest[n..];
        l
    };
    if rest.len() < len {
        return Err(err);
    }
    Ok((tag, &rest[..len], &rest[len..]))
}
