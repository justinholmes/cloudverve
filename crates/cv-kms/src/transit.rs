//! Operations on immutable per-version backing keys.
use async_trait::async_trait;
use cv_bao::{
    transit::{
        CipherOptions, DecryptInput, EncryptInput, HashAlgorithm, ImportHash, ImportKey, KeyConfig,
        SecretBytes, SignatureOptions, Verification,
    },
    BaoClient, BaoError,
};

use zeroize::Zeroizing;

use crate::{envelope::DEK_LEN, Algorithm};

#[async_trait]
pub trait Transit: Send + Sync {
    async fn generate(&self, backing: &str, algorithm: Algorithm) -> cv_bao::Result<()>;
    async fn import(
        &self,
        backing: &str,
        algorithm: Algorithm,
        wrapped: &[u8],
    ) -> cv_bao::Result<()>;
    async fn wrapping_key(&self) -> cv_bao::Result<String>;
    async fn encrypt(
        &self,
        backing: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<String>;
    async fn decrypt(
        &self,
        backing: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<SecretBytes>;
    /// Decodes a wrapped DEK into a caller-owned, zeroizing allocation.
    async fn decrypt_dek(
        &self,
        backing: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
        output: &mut Zeroizing<[u8; DEK_LEN]>,
    ) -> cv_bao::Result<()>;
    async fn sign(
        &self,
        backing: &str,
        algorithm: Algorithm,
        message: &[u8],
    ) -> cv_bao::Result<String>;
    async fn generate_mac(&self, backing: &str, message: &[u8]) -> cv_bao::Result<String>;
    async fn verify_mac(&self, backing: &str, message: &[u8], mac: &str) -> cv_bao::Result<bool>;
    async fn public_key(&self, backing: &str) -> cv_bao::Result<String>;
    async fn trim(&self, backing: &str) -> cv_bao::Result<()>;
    async fn exists(&self, backing: &str) -> cv_bao::Result<bool>;
    async fn discard(&self, backing: &str) -> cv_bao::Result<()>;
}

pub struct BaoTransit {
    crypto: BaoClient,
    lifecycle: BaoClient,
    mount: String,
}

impl BaoTransit {
    pub fn new(crypto: BaoClient, lifecycle: BaoClient, mount: String) -> cv_bao::Result<Self> {
        crypto.transit(&mount)?;
        lifecycle.transit(&mount)?;
        Ok(Self {
            crypto,
            lifecycle,
            mount,
        })
    }

    fn crypto(&self) -> cv_bao::Result<cv_bao::transit::Transit<'_>> {
        self.crypto.transit(&self.mount)
    }

    fn lifecycle(&self) -> cv_bao::Result<cv_bao::transit::Transit<'_>> {
        self.lifecycle.transit(&self.mount)
    }
}

#[async_trait]
impl Transit for BaoTransit {
    async fn generate(&self, backing: &str, algorithm: Algorithm) -> cv_bao::Result<()> {
        self.lifecycle()?
            .create_key(backing, algorithm.into())
            .await
    }

    async fn import(
        &self,
        backing: &str,
        algorithm: Algorithm,
        wrapped: &[u8],
    ) -> cv_bao::Result<()> {
        self.lifecycle()?
            .import(
                backing,
                &ImportKey {
                    key_type: algorithm.into(),
                    ciphertext: wrapped,
                    hash_function: ImportHash::Sha256,
                    allow_rotation: true,
                },
            )
            .await
    }

    async fn wrapping_key(&self) -> cv_bao::Result<String> {
        self.lifecycle()?.wrapping_key().await
    }

    async fn encrypt(
        &self,
        backing: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<String> {
        Ok(self
            .crypto()?
            .encrypt(
                backing,
                &[EncryptInput {
                    plaintext,
                    key_version: Some(1),
                    options: CipherOptions {
                        associated_data: aad,
                        ..Default::default()
                    },
                }],
            )
            .await?
            .pop()
            .ok_or(BaoError::Decode)??
            .ciphertext)
    }

    async fn decrypt(
        &self,
        backing: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
    ) -> cv_bao::Result<SecretBytes> {
        // Transit uses RSA-OAEP with SHA-256 when the backing key is RSA.
        self.crypto()?
            .decrypt(
                backing,
                &[DecryptInput {
                    ciphertext,
                    options: CipherOptions {
                        associated_data: aad,
                        ..Default::default()
                    },
                }],
            )
            .await?
            .pop()
            .ok_or(BaoError::Decode)?
    }

    async fn decrypt_dek(
        &self,
        backing: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
        output: &mut Zeroizing<[u8; DEK_LEN]>,
    ) -> cv_bao::Result<()> {
        self.crypto()?
            .decrypt_into(
                backing,
                &DecryptInput {
                    ciphertext,
                    options: CipherOptions {
                        associated_data: aad,
                        ..Default::default()
                    },
                },
                output,
            )
            .await
    }

    async fn sign(
        &self,
        backing: &str,
        algorithm: Algorithm,
        message: &[u8],
    ) -> cv_bao::Result<String> {
        self.crypto()?
            .sign(
                backing,
                message,
                Some(1),
                algorithm.signing_hash(),
                &SignatureOptions {
                    salt_length: matches!(
                        algorithm,
                        Algorithm::Rsa2048 | Algorithm::Rsa3072 | Algorithm::Rsa4096
                    )
                    .then_some("hash"),
                    ..Default::default()
                },
            )
            .await
    }

    async fn generate_mac(&self, backing: &str, message: &[u8]) -> cv_bao::Result<String> {
        self.crypto()?
            .hmac(backing, message, Some(1), HashAlgorithm::Sha2_256)
            .await
    }

    async fn verify_mac(&self, backing: &str, message: &[u8], mac: &str) -> cv_bao::Result<bool> {
        self.crypto()?
            .verify(
                backing,
                message,
                Verification::Hmac(mac),
                HashAlgorithm::Sha2_256,
                &SignatureOptions::default(),
            )
            .await
    }

    async fn public_key(&self, backing: &str) -> cv_bao::Result<String> {
        self.lifecycle()?.export_public_key(backing, Some(1)).await
    }

    async fn trim(&self, backing: &str) -> cv_bao::Result<()> {
        let transit = self.lifecycle()?;
        let metadata = match transit.read_key(backing).await {
            Ok(metadata) => metadata,
            Err(BaoError::NotFound) => return Ok(()),
            Err(error) => return Err(error),
        };
        if metadata.min_available_version >= 2 {
            return Ok(());
        }
        // Transit retains its latest version. The successor has no facade version
        // and exists solely to make the destroyed material eligible for trimming.
        if metadata.latest_version < 2 {
            transit.rotate(backing).await?;
        }
        transit
            .config_key(
                backing,
                &KeyConfig {
                    min_decryption_version: Some(2),
                    min_encryption_version: Some(2),
                    ..Default::default()
                },
            )
            .await?;
        transit.trim(backing, 2).await
    }

    async fn exists(&self, backing: &str) -> cv_bao::Result<bool> {
        match self.lifecycle()?.read_key(backing).await {
            Ok(_) => Ok(true),
            Err(BaoError::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn discard(&self, backing: &str) -> cv_bao::Result<()> {
        let transit = self.lifecycle()?;
        let metadata = match transit.read_key(backing).await {
            Ok(metadata) => metadata,
            Err(BaoError::NotFound) => return Ok(()),
            Err(error) => return Err(error),
        };
        if !metadata.deletion_allowed {
            transit
                .config_key(
                    backing,
                    &KeyConfig {
                        deletion_allowed: Some(true),
                        ..Default::default()
                    },
                )
                .await?;
        }
        match transit.delete_key(backing).await {
            Ok(()) | Err(BaoError::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
}
