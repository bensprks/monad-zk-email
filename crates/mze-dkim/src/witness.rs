//! Everything the DKIM email prover needs, built from a raw `.eml` and the DNS key record.

use num_bigint::BigUint;
use serde::Serialize;

use crate::canon::Canon;
use crate::dns::{self, MODULUS_BYTES};
use crate::rsa::{self, MulModStep};
use crate::statement::{self, Command, Salt, Statement};
use crate::verify::{self, Span, Verified};
use crate::{Error, Result, mail};

#[derive(Clone, Debug, Serialize)]
pub struct DkimWitness {
    /// SHA-256 preimage of the signature: canonical signed headers + stripped `DKIM-Signature`.
    #[serde(with = "hex_vec")]
    pub header_input: Vec<u8>,
    #[serde(with = "hex_vec")]
    pub header_digest: Vec<u8>,
    pub from_field: Span,
    pub subject_field: Span,
    pub dkim_field: Span,
    pub d_value: Span,
    pub s_value: Span,
    pub canonicalization: crate::canon::Canon,
    pub from_address: String,
    pub subject: String,
    pub command: Command,
    /// RSA values as 187 11-bit limbs, least significant first.
    pub modulus_limbs: Vec<u32>,
    pub signature_limbs: Vec<u32>,
    /// `signature^65537 mod n`: 16 squarings, then one multiplication by the signature.
    pub modexp: Vec<MulModStep>,
    #[serde(with = "hex_vec")]
    pub encoded_message: Vec<u8>,
    pub commitment: String,
    pub nullifier: String,
    #[serde(with = "hex_vec")]
    pub command_hash: Vec<u8>,
    pub public_inputs: Vec<u32>,
    /// Native check of `bh=`. Not part of the statement: the circuit needs only the signed headers.
    pub body_hash_ok: bool,
}

/// Verifies `eml` under the key in `dns_txt` (published at `<selector>._domainkey.<domain>`)
/// and builds the witness for `salt`.
pub fn build(
    eml: &[u8],
    dns_txt: &str,
    domain: &str,
    selector: &str,
    salt: &Salt,
) -> Result<DkimWitness> {
    let key = dns::parse_key_record(dns_txt)?;
    let msg = mail::parse(eml)?;
    let v: Verified = verify::verify(&msg, &key, domain, selector)?;
    // The circuit splits `H` into fields at CRLF (docs/public-inputs.md, rule 2): header
    // canonicalization must be relaxed, and no CR or LF may occur outside a CRLF.
    if v.signature.canon_header != Canon::Relaxed {
        return Err(Error::Policy("header canonicalization must be relaxed"));
    }
    if !crlf_only(&v.header_input) {
        return Err(Error::Policy(
            "a signed field holds a CR or LF outside CRLF",
        ));
    }
    // The circuit's SHA-256 rows hold the Subject value and the signed headers together.
    let max = statement::max_header_bytes(v.subject.len());
    if v.header_input.len() > max {
        return Err(Error::HeaderTooLong {
            len: v.header_input.len(),
            max,
        });
    }
    let command = Command::parse(&v.subject)
        .ok_or(Error::Policy("Subject is not a monad-zk-email command"))?;

    let signature: [u8; MODULUS_BYTES] = v
        .signature
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| Error::Signature("b length"))?;
    let commitment = statement::email_commitment(salt, &v.from_address)?;
    let nullifier = statement::nullifier(salt, &v.header_digest);
    let st = Statement {
        modulus: key.modulus_bytes(),
        domain: v.signature.domain.clone(),
        selector: v.signature.selector.clone(),
        commitment,
        command_hash: command.hash(),
        nullifier,
    };
    let s = BigUint::from_bytes_be(&signature);
    let modexp = rsa::modexp_witness(&key.n, &s);
    let em = rsa::encoded_message(&v.header_digest);
    debug_assert_eq!(
        rsa::from_limbs(&modexp.last().unwrap().r),
        BigUint::from_bytes_be(&em)
    );

    Ok(DkimWitness {
        public_inputs: st.public_inputs()?,
        header_digest: v.header_digest.to_vec(),
        from_field: v.from_field,
        subject_field: v.subject_field,
        dkim_field: v.dkim_field,
        d_value: v.d_value,
        s_value: v.s_value,
        canonicalization: v.signature.canon_header,
        from_address: v.from_address.clone(),
        subject: String::from_utf8_lossy(&v.subject).into_owned(),
        command,
        modulus_limbs: rsa::limbs(&key.n),
        signature_limbs: rsa::limbs(&s),
        modexp,
        encoded_message: em.to_vec(),
        commitment: statement::digest_hex(&commitment),
        nullifier: statement::digest_hex(&nullifier),
        command_hash: st.command_hash.to_vec(),
        body_hash_ok: v.body_hash_ok,
        header_input: v.header_input,
    })
}

/// True if every CR in `h` is followed by LF and every LF follows a CR.
fn crlf_only(h: &[u8]) -> bool {
    h.iter().enumerate().all(|(i, &b)| match b {
        b'\r' => h.get(i + 1) == Some(&b'\n'),
        b'\n' => i > 0 && h[i - 1] == b'\r',
        _ => true,
    })
}

mod hex_vec {
    use serde::Serializer;

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&format!("0x{}", hex::encode(v)))
    }
}
