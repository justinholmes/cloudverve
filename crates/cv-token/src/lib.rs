//! Ed25519 JWTs, signing-key rotation, and issuer metadata for cloudverve.

use std::{io, path::PathBuf};
use thiserror::Error;

mod jwt;
mod keys;
mod oidc;

pub use jwt::{mint, verify, Claims, Expectations};
pub use keys::{FileKeyProvider, SigningKey, SigningKeyProvider, VerificationKey};
pub use oidc::{discovery_document, jwks};

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("JWT is malformed or has an unsupported header")]
    InvalidToken,
    #[error("JWT exceeds 8 KiB")]
    TokenTooLarge,
    #[error("JWT key ID is unknown")]
    UnknownKey,
    #[error("JWT signature is invalid")]
    InvalidSignature,
    #[error("JWT claims are invalid")]
    InvalidClaims,
    #[error("JWT issuer does not match")]
    IssuerMismatch,
    #[error("JWT audience does not match")]
    AudienceMismatch,
    #[error("JWT has expired")]
    Expired,
    #[error("JWT is not yet valid")]
    NotYetValid,
    #[error("could not encode JWT")]
    Encode(#[from] serde_json::Error),
    #[error("invalid Ed25519 PKCS#8 signing key")]
    InvalidSigningKey,
    #[error("no signing keys found in {0}")]
    NoSigningKeys(PathBuf),
    #[error("invalid Ed25519 PKCS#8 key file: {0}")]
    InvalidKeyFile(PathBuf),
    #[error("signing key is readable by group or others: {0}")]
    InsecureKeyPermissions(PathBuf),
    #[error("Unix signing-key permissions are unavailable on this platform")]
    UnsupportedKeyPermissions,
    #[error("could not access signing keys at {path}")]
    KeyIo {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
}
