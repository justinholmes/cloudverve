//! Ed25519 JWTs, signing-key rotation, and issuer metadata for cloudverve.

use std::{io, path::PathBuf};
use thiserror::Error;

mod delegation;
mod jwt;
mod keys;
mod oidc;

pub use delegation::{
    mint_delegation, verified_delegation_expiry, verify_delegation, DelegationScope,
};
pub use jwt::{
    certificate_thumbprint, mint, verify, verify_certificate_bound, Audience,
    CertificateConfirmation, Claims, Expectations, MetaDelegation, RequestOrigin, TokenType,
    SERVICE_TOKEN_LIFETIME_SECONDS,
};
pub use keys::{FileKeyProvider, SigningKey, SigningKeyProvider, VerificationKey};
pub use oidc::{advertise_mtls, discovery_document, jwks, oauth_authorization_server_metadata};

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
    #[error("JWT token type does not match")]
    TokenTypeMismatch,
    #[error("JWT has expired")]
    Expired,
    #[error("JWT is not yet valid")]
    NotYetValid,
    #[error("could not encode JWT")]
    Encode(#[from] serde_json::Error),
    #[error("issuer must be an HTTPS URL without user information, query, fragment, or empty interior path segments")]
    InvalidIssuer,
    #[error("invalid Ed25519 PKCS#8 signing key")]
    InvalidSigningKey,
    #[error("no signing keys found in {0}")]
    NoSigningKeys(PathBuf),
    #[error("invalid Ed25519 PKCS#8 key file: {0}")]
    InvalidKeyFile(PathBuf),
    #[error("signing-key directory has untrusted ownership or allows group or other writes: {0}")]
    InsecureKeyDirectory(PathBuf),
    #[error("signing key has untrusted ownership or grants group or other permissions: {0}")]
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
