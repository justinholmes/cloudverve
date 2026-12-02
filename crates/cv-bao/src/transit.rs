//! Transit key management and cryptographic operations.

use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD, Engine};
use reqwest::Method;
use secrecy::{ExposeSecretMut, SecretBox};
use serde::{de::DeserializeOwned, Deserialize, Serialize, Serializer};
use serde_json::value::RawValue;
use zeroize::{Zeroize, Zeroizing};

use crate::{append, data, encode, BaoError, Mount, Result, StatusHandling};

pub struct Transit<'a>(pub(crate) Mount<'a>);

pub type SecretBytes = SecretBox<[u8]>;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub enum KeyType {
    #[serde(rename = "aes256-gcm96")]
    Aes256Gcm96,
    #[serde(rename = "ecdsa-p256")]
    EcP256,
    #[serde(rename = "ecdsa-p384")]
    EcP384,
    #[serde(rename = "rsa-2048")]
    Rsa2048,
    #[serde(rename = "rsa-3072")]
    Rsa3072,
    #[serde(rename = "rsa-4096")]
    Rsa4096,
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "hmac")]
    Hmac,
}

#[derive(Debug, Deserialize)]
pub struct KeyMetadata {
    pub name: String,
    #[serde(rename = "type")]
    pub key_type: String,
    pub latest_version: u32,
    pub min_decryption_version: u32,
    pub min_encryption_version: u32,
    #[serde(default)]
    pub min_available_version: u32,
    pub deletion_allowed: bool,
    /// Automatic rotation interval in seconds.
    #[serde(default)]
    pub auto_rotate_period: u64,
    #[serde(default)]
    pub keys: BTreeMap<u32, KeyVersion>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum KeyVersion {
    Timestamp(u64),
    Asymmetric {
        creation_time: String,
        public_key: String,
    },
}

#[derive(Default, Serialize)]
pub struct KeyConfig<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_decryption_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_encryption_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deletion_allowed: Option<bool>,
    /// OpenBao duration such as `"24h"` or `"0"` to disable rotation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_rotate_period: Option<&'a str>,
}

/// OpenBao accepts these values as standard base64.
#[derive(Default, Serialize)]
pub struct CipherOptions<'a> {
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_base64"
    )]
    pub context: Option<&'a [u8]>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_base64"
    )]
    pub associated_data: Option<&'a [u8]>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_base64"
    )]
    pub nonce: Option<&'a [u8]>,
}

#[derive(Serialize)]
pub struct EncryptInput<'a> {
    #[serde(serialize_with = "serialize_base64")]
    pub plaintext: &'a [u8],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u32>,
    #[serde(flatten)]
    pub options: CipherOptions<'a>,
}

#[derive(Serialize)]
pub struct DecryptInput<'a> {
    pub ciphertext: &'a str,
    #[serde(flatten)]
    pub options: CipherOptions<'a>,
}

#[derive(Serialize)]
pub struct RewrapInput<'a> {
    pub ciphertext: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_version: Option<u32>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_base64"
    )]
    pub context: Option<&'a [u8]>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_base64"
    )]
    pub nonce: Option<&'a [u8]>,
}

#[derive(Debug, Deserialize)]
pub struct Ciphertext {
    pub ciphertext: String,
    /// OpenBao may omit this field. The ciphertext itself always embeds its version.
    pub key_version: Option<u32>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DatakeyMode {
    Plaintext,
    Wrapped,
}

#[derive(Debug)]
pub struct Datakey {
    pub wrapped: Ciphertext,
    pub plaintext: Option<SecretBytes>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HashAlgorithm {
    Sha2_224,
    Sha2_256,
    Sha2_384,
    Sha2_512,
    Sha3_224,
    Sha3_256,
    Sha3_384,
    Sha3_512,
    None,
}

impl HashAlgorithm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Sha2_224 => "sha2-224",
            Self::Sha2_256 => "sha2-256",
            Self::Sha2_384 => "sha2-384",
            Self::Sha2_512 => "sha2-512",
            Self::Sha3_224 => "sha3-224",
            Self::Sha3_256 => "sha3-256",
            Self::Sha3_384 => "sha3-384",
            Self::Sha3_512 => "sha3-512",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SignatureAlgorithm {
    Pss,
    Pkcs1v15,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MarshalingAlgorithm {
    Asn1,
    Jws,
}

#[derive(Default, Serialize)]
pub struct SignatureOptions<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prehashed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<SignatureAlgorithm>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub marshaling_algorithm: Option<MarshalingAlgorithm>,
    /// RSA-PSS salt length in bytes, or an OpenBao setting such as `"hash"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub salt_length: Option<&'a str>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "optional_base64"
    )]
    pub context: Option<&'a [u8]>,
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Verification<'a> {
    Signature(&'a str),
    Hmac(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ImportHash {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Serialize)]
pub struct ImportKey<'a> {
    #[serde(rename = "type")]
    pub key_type: KeyType,
    /// RSA-OAEP-wrapped ephemeral key followed by AES-KWP-wrapped key material.
    #[serde(serialize_with = "serialize_base64")]
    pub ciphertext: &'a [u8],
    pub hash_function: ImportHash,
    pub allow_rotation: bool,
}

#[derive(Deserialize)]
struct PublicKey {
    public_key: String,
}

impl Transit<'_> {
    pub async fn create_key(&self, name: &str, key_type: KeyType) -> Result<()> {
        let body = match key_type {
            KeyType::Hmac => serde_json::json!({ "type": key_type, "key_size": 32 }),
            _ => serde_json::json!({ "type": key_type }),
        };
        self.0.update(&["keys", name], &body).await
    }

    pub async fn read_key(&self, name: &str) -> Result<KeyMetadata> {
        self.0.read(&["keys", name]).await
    }

    /// Permanently deletes an abandoned backing key after deletion is enabled.
    pub async fn delete_key(&self, name: &str) -> Result<()> {
        self.0
            .request(
                Method::DELETE,
                append(self.0.url.clone(), ["keys", name])?,
                None,
                StatusHandling::Standard,
            )
            .await
            .map(|_| ())
    }

    pub async fn rotate(&self, name: &str) -> Result<()> {
        self.0
            .update(&["keys", name, "rotate"], &serde_json::json!({}))
            .await
    }

    pub async fn config_key(&self, name: &str, config: &KeyConfig<'_>) -> Result<()> {
        self.0.update(&["keys", name, "config"], config).await
    }

    pub async fn trim(&self, name: &str, min_available_version: u32) -> Result<()> {
        self.0
            .update(
                &["keys", name, "trim"],
                &serde_json::json!({ "min_available_version": min_available_version }),
            )
            .await
    }

    /// Returns one result per input, in input order.
    pub async fn encrypt(
        &self,
        name: &str,
        input: &[EncryptInput<'_>],
    ) -> Result<Vec<Result<Ciphertext>>> {
        self.batch(
            "encrypt",
            name,
            input,
            StatusHandling::TransitBatch,
            decode_item,
        )
        .await
    }

    /// Returns zeroizing plaintext for successful items in input order.
    pub async fn decrypt(
        &self,
        name: &str,
        input: &[DecryptInput<'_>],
    ) -> Result<Vec<Result<SecretBytes>>> {
        self.batch(
            "decrypt",
            name,
            input,
            StatusHandling::TransitDecrypt,
            |item| decode_base64(plaintext(item)?),
        )
        .await
    }

    /// Decodes one plaintext directly into its final zeroizing allocation.
    pub async fn decrypt_into<const N: usize>(
        &self,
        name: &str,
        input: &DecryptInput<'_>,
        output: &mut Zeroizing<[u8; N]>,
    ) -> Result<()> {
        self.batch(
            "decrypt",
            name,
            std::slice::from_ref(input),
            StatusHandling::TransitDecrypt,
            |item| decode_base64_into(plaintext(item)?, output.as_mut()),
        )
        .await?
        .pop()
        .ok_or(BaoError::Decode)?
    }

    async fn batch<I: Serialize, O>(
        &self,
        operation: &str,
        name: &str,
        input: &[I],
        handling: StatusHandling,
        mut decode_item: impl FnMut(&[u8]) -> Result<O>,
    ) -> Result<Vec<Result<O>>> {
        #[derive(Serialize)]
        struct BatchRequest<'a, I> {
            batch_input: &'a [I],
        }
        #[derive(Deserialize)]
        struct BatchResponse<'a> {
            #[serde(borrow)]
            batch_results: Vec<&'a serde_json::value::RawValue>,
        }
        #[derive(Deserialize)]
        struct Item {
            error: Option<serde::de::IgnoredAny>,
        }

        let url = append(self.0.url.clone(), [operation, name])?;
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let request = encode(&BatchRequest { batch_input: input })?;
        let body = self
            .0
            .request(Method::POST, url, Some(request), handling)
            .await?;
        let response: BatchResponse<'_> = data(&body)?;
        if response.batch_results.len() != input.len() {
            return Err(BaoError::Decode);
        }
        Ok(response
            .batch_results
            .into_iter()
            .map(|item| {
                let item = item.get();
                if crate::decode::<Item>(item.as_bytes())?.error.is_some() {
                    return Err(BaoError::BatchItem);
                }
                decode_item(item.as_bytes())
            })
            .collect())
    }

    pub async fn datakey(
        &self,
        name: &str,
        mode: DatakeyMode,
        bits: Option<u16>,
        options: &CipherOptions<'_>,
    ) -> Result<Datakey> {
        #[derive(Serialize)]
        struct Request<'a> {
            #[serde(skip_serializing_if = "Option::is_none")]
            bits: Option<u16>,
            #[serde(flatten)]
            options: &'a CipherOptions<'a>,
        }
        #[derive(Deserialize)]
        struct Response<'a> {
            ciphertext: String,
            key_version: Option<u32>,
            #[serde(borrow)]
            plaintext: Option<&'a RawValue>,
        }

        let path = match mode {
            DatakeyMode::Plaintext => "plaintext",
            DatakeyMode::Wrapped => "wrapped",
        };
        let body = self
            .0
            .post(
                &["datakey", path, name],
                &Request { bits, options },
                StatusHandling::Secret,
            )
            .await?;
        let response: Response<'_> = data(&body)?;
        let plaintext = match (mode, response.plaintext) {
            (DatakeyMode::Plaintext, Some(value)) => Some(decode_base64(base64_text(value)?)?),
            (DatakeyMode::Wrapped, None) => None,
            _ => return Err(BaoError::Decode),
        };
        Ok(Datakey {
            wrapped: Ciphertext {
                ciphertext: response.ciphertext,
                key_version: response.key_version,
            },
            plaintext,
        })
    }

    pub async fn rewrap(&self, name: &str, input: &RewrapInput<'_>) -> Result<Ciphertext> {
        self.0.write(&["rewrap", name], input).await
    }

    pub async fn sign(
        &self,
        name: &str,
        input: &[u8],
        key_version: Option<u32>,
        hash: HashAlgorithm,
        options: &SignatureOptions<'_>,
    ) -> Result<String> {
        #[derive(Serialize)]
        struct Request<'a> {
            #[serde(serialize_with = "serialize_base64")]
            input: &'a [u8],
            #[serde(skip_serializing_if = "Option::is_none")]
            key_version: Option<u32>,
            #[serde(flatten)]
            options: &'a SignatureOptions<'a>,
        }
        #[derive(Deserialize)]
        struct Response {
            signature: String,
        }
        let response: Response = self
            .0
            .write(
                &["sign", name, hash.as_str()],
                &Request {
                    input,
                    key_version,
                    options,
                },
            )
            .await?;
        Ok(response.signature)
    }

    pub async fn verify(
        &self,
        name: &str,
        input: &[u8],
        proof: Verification<'_>,
        hash: HashAlgorithm,
        options: &SignatureOptions<'_>,
    ) -> Result<bool> {
        #[derive(Serialize)]
        struct Request<'a> {
            #[serde(serialize_with = "serialize_base64")]
            input: &'a [u8],
            #[serde(flatten)]
            proof: Verification<'a>,
            #[serde(flatten)]
            options: &'a SignatureOptions<'a>,
        }
        #[derive(Deserialize)]
        struct Response {
            valid: bool,
        }
        let response: Response = self
            .0
            .write(
                &["verify", name, hash.as_str()],
                &Request {
                    input,
                    proof,
                    options,
                },
            )
            .await?;
        Ok(response.valid)
    }

    pub async fn hmac(
        &self,
        name: &str,
        input: &[u8],
        key_version: Option<u32>,
        hash: HashAlgorithm,
    ) -> Result<String> {
        #[derive(Serialize)]
        struct Request<'a> {
            #[serde(serialize_with = "serialize_base64")]
            input: &'a [u8],
            #[serde(skip_serializing_if = "Option::is_none")]
            key_version: Option<u32>,
        }
        #[derive(Deserialize)]
        struct Response {
            hmac: String,
        }
        let response: Response = self
            .0
            .write(
                &["hmac", name, hash.as_str()],
                &Request { input, key_version },
            )
            .await?;
        Ok(response.hmac)
    }

    /// Reads a public key from transit's key metadata without enabling private key export.
    pub async fn export_public_key(&self, name: &str, version: Option<u32>) -> Result<String> {
        let mut key = self.read_key(name).await?;
        match key.keys.remove(&version.unwrap_or(key.latest_version)) {
            Some(KeyVersion::Asymmetric { public_key, .. }) => Ok(public_key),
            _ => Err(BaoError::NotFound),
        }
    }

    pub async fn wrapping_key(&self) -> Result<String> {
        let url = append(self.0.url.clone(), ["wrapping_key"])?;
        let data: PublicKey = self
            .0
            .read_url_with_handling(url, StatusHandling::TransitImport)
            .await?;
        Ok(data.public_key)
    }

    pub async fn import(&self, name: &str, input: &ImportKey<'_>) -> Result<()> {
        self.update_import(&["keys", name, "import"], input).await
    }

    /// Adds a BYOK version to an existing imported key.
    pub async fn import_version(
        &self,
        name: &str,
        ciphertext: &[u8],
        hash_function: ImportHash,
    ) -> Result<()> {
        #[derive(Serialize)]
        struct Request<'a> {
            #[serde(serialize_with = "serialize_base64")]
            ciphertext: &'a [u8],
            hash_function: ImportHash,
        }
        self.update_import(
            &["keys", name, "import_version"],
            &Request {
                ciphertext,
                hash_function,
            },
        )
        .await
    }

    async fn update_import(&self, path: &[&str], input: &impl Serialize) -> Result<()> {
        self.0
            .request(
                Method::POST,
                append(self.0.url.clone(), path.iter().copied())?,
                Some(encode(input)?),
                StatusHandling::TransitImport,
            )
            .await
            .map(|_| ())
    }
}

fn serialize_base64<S: Serializer>(
    bytes: &[u8],
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    let text = Zeroizing::new(STANDARD.encode(bytes));
    serializer.serialize_str(&text)
}

fn optional_base64<S: Serializer>(
    bytes: &Option<&[u8]>,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    match bytes {
        Some(bytes) => serialize_base64(bytes, serializer),
        None => serializer.serialize_none(),
    }
}

fn decode_item<O: DeserializeOwned>(item: &[u8]) -> Result<O> {
    crate::decode(item)
}

fn plaintext(item: &[u8]) -> Result<&str> {
    #[derive(Deserialize)]
    struct Plaintext<'a> {
        #[serde(borrow)]
        plaintext: &'a RawValue,
    }

    base64_text(crate::decode::<Plaintext<'_>>(item)?.plaintext)
}

fn base64_text(value: &RawValue) -> Result<&str> {
    // OpenBao emits base64 without JSON escapes. Borrow the raw string so a
    // deserializer never creates a separate copy of the encoded plaintext.
    value
        .get()
        .strip_prefix('"')
        .and_then(|quoted| quoted.strip_suffix('"'))
        .ok_or(BaoError::Decode)
}

fn decode_base64(text: &str) -> Result<SecretBytes> {
    if !text.len().is_multiple_of(4) {
        return Err(BaoError::Decode);
    }
    let size = text.len() / 4 * 3;
    let padding = text
        .bytes()
        .rev()
        .take(2)
        .take_while(|&byte| byte == b'=')
        .count();
    let mut bytes = SecretBox::new(vec![0; size - padding].into_boxed_slice());
    decode_base64_into(text, bytes.expose_secret_mut())?;
    Ok(bytes)
}

fn decode_base64_into(text: &str, bytes: &mut [u8]) -> Result<()> {
    match STANDARD.decode_slice(text, bytes) {
        Ok(size) if size == bytes.len() => Ok(()),
        _ => {
            bytes.zeroize();
            Err(BaoError::Decode)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::ExposeSecret;

    #[test]
    fn plaintext_decodes_into_exact_size_secret_allocation() {
        for data in [b"".as_slice(), b"a", b"ab", b"abc", &[0xab; 32]] {
            let encoded = STANDARD.encode(data);
            let secret = decode_base64(&encoded).unwrap();
            assert_eq!(secret.expose_secret(), data);
            let mut oversized = Zeroizing::new(vec![0xff; data.len() + 1]);
            assert_eq!(
                decode_base64_into(&encoded, &mut oversized),
                Err(BaoError::Decode)
            );
            assert!(oversized.iter().all(|&byte| byte == 0));
        }
    }

    #[test]
    fn hmac_metadata_can_omit_the_keys_map() {
        let metadata: KeyMetadata = serde_json::from_value(serde_json::json!({
            "name": "mac",
            "type": "hmac",
            "latest_version": 2,
            "min_decryption_version": 2,
            "min_encryption_version": 2,
            "deletion_allowed": false,
            "min_available_version": 2
        }))
        .unwrap();
        assert_eq!(metadata.min_available_version, 2);
        assert!(metadata.keys.is_empty());
    }
}
