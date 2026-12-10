//! DKIM email processing for the monad-zk-email statement.
//!
//! - [`mail`]: splits a raw `.eml` into header fields and body.
//! - [`canon`]: RFC 6376 `simple` and `relaxed` header and body canonicalization.
//! - [`signature`]: parses the `DKIM-Signature` tag list.
//! - [`dns`]: parses a DKIM key record (`v=DKIM1; k=rsa; p=...`) to an RSA-2048 public key.
//! - [`rsa`]: PKCS#1 v1.5 SHA-256 verification and the modular-exponentiation witness.
//! - [`verify`]: native DKIM verification under this project's stricter policy.
//! - [`statement`]: commitment, nullifier, Subject command and the public-input vector.
//! - [`witness`]: everything a prover needs, from a raw email and a DNS key record.

pub mod canon;
pub mod dns;
pub mod mail;
pub mod rsa;
pub mod signature;
pub mod statement;
pub mod verify;
pub mod witness;

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("malformed message: {0}")]
    Message(&'static str),
    #[error("malformed DKIM-Signature: {0}")]
    Signature(&'static str),
    #[error("DKIM policy violation: {0}")]
    Policy(&'static str),
    #[error("malformed DKIM key record: {0}")]
    KeyRecord(&'static str),
    #[error("unsupported key: {0}")]
    Key(&'static str),
    #[error("body hash mismatch")]
    BodyHash,
    #[error("RSA signature does not verify")]
    BadSignature,
    #[error("signed headers are {len} bytes; the circuit accepts at most {max}")]
    HeaderTooLong { len: usize, max: usize },
    #[error("statement input out of range: {0}")]
    Statement(&'static str),
}

pub type Result<T> = core::result::Result<T, Error>;
