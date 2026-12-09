use async_trait::async_trait;
use base64::{engine::general_purpose::STANDARD, Engine};
use cv_api::ApiError;
use cv_bao::{kv::KvSecret, BaoClient, BaoError};
use cv_kms::{DekHandle, WrappedDek};
use secrecy::{ExposeSecret, SecretString};
use serde::{ser::SerializeStruct, Deserialize, Serialize, Serializer};
use zeroize::Zeroizing;

/// Maximum decoded payload in bytes.
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(Clone))]
#[serde(deny_unknown_fields)]
pub struct Payload {
    data: SecretString,
}

impl Payload {
    pub fn into_bytes(self) -> Result<Zeroizing<Vec<u8>>, ApiError> {
        let raw = self.data.expose_secret();
        let mut decoded = Zeroizing::new(vec![0; raw.len().div_ceil(4) * 3]);
        let len = STANDARD
            .decode_slice(raw, &mut decoded)
            .map_err(|_| invalid_payload())?;
        decoded.truncate(len);
        Ok(decoded)
    }

    pub fn from_base64(data: SecretString) -> Result<Self, ApiError> {
        let raw = data.expose_secret();
        if raw.len() > MAX_PAYLOAD_BYTES.div_ceil(3) * 4 {
            return Err(invalid_payload());
        }
        let mut decoded = Zeroizing::new(vec![0; raw.len().div_ceil(4) * 3]);
        let len = STANDARD
            .decode_slice(raw, &mut decoded)
            .map_err(|_| invalid_payload())?;
        if len > MAX_PAYLOAD_BYTES {
            return Err(invalid_payload());
        }
        Ok(Self { data })
    }

    pub(crate) fn encoded_len(&self) -> usize {
        self.data.expose_secret().len()
    }

    pub(crate) fn validate(self) -> Result<Self, ApiError> {
        Self::from_base64(self.data)
    }
}

impl Serialize for Payload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut payload = serializer.serialize_struct("Payload", 1)?;
        payload.serialize_field("data", self.data.expose_secret())?;
        payload.end()
    }
}

fn invalid_payload() -> ApiError {
    ApiError::InvalidArgument("Invalid base64 payload or payload exceeds 64 KiB".into())
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(test, derive(Clone))]
#[serde(deny_unknown_fields)]
pub(crate) struct StoredPayload {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_data"
    )]
    pub data: Option<SecretString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope: Option<EncryptedPayload>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(test, derive(Clone))]
#[serde(deny_unknown_fields)]
pub(crate) struct EncryptedPayload {
    pub wrapped_dek: WrappedDek,
    ciphertext: String,
}

fn serialize_data<S: Serializer>(
    data: &Option<SecretString>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    data.as_ref()
        .map(ExposeSecret::expose_secret)
        .serialize(serializer)
}

impl StoredPayload {
    pub fn legacy(payload: Payload) -> Self {
        Self {
            data: Some(payload.data),
            envelope: None,
        }
    }

    pub fn encrypt(
        payload: &Payload,
        dek: &DekHandle,
        wrapped_dek: WrappedDek,
        path: &str,
    ) -> Result<Self, ApiError> {
        let ciphertext = dek.seal(payload.data.expose_secret().as_bytes(), path.as_bytes())?;
        Ok(Self {
            data: None,
            envelope: Some(EncryptedPayload {
                wrapped_dek,
                ciphertext: STANDARD.encode(ciphertext),
            }),
        })
    }
}

impl EncryptedPayload {
    pub fn decrypt(self, dek: &DekHandle, path: &str) -> Result<Payload, ApiError> {
        let ciphertext = STANDARD
            .decode(self.ciphertext)
            .map_err(|_| invalid_stored_payload())?;
        let plaintext = dek.open(&ciphertext, path.as_bytes())?;
        let data = std::str::from_utf8(&plaintext).map_err(|_| invalid_stored_payload())?;
        read_legacy(data.to_owned().into())
    }
}

pub(crate) fn read_legacy(data: SecretString) -> Result<Payload, ApiError> {
    Payload::from_base64(data).map_err(|_| invalid_stored_payload())
}

pub(crate) fn invalid_stored_payload() -> ApiError {
    ApiError::Internal("Invalid stored secret payload".into())
}

#[async_trait]
pub(crate) trait PayloadStore: Send + Sync {
    async fn put(&self, path: &str, payload: &StoredPayload) -> Result<(), ApiError>;
    async fn get(&self, path: &str) -> Result<StoredPayload, ApiError>;
    async fn purge(&self, path: &str, seal: bool) -> Result<(), ApiError>;
}

pub(crate) struct KvPayloads {
    pub client: BaoClient,
    pub mount: String,
}

#[async_trait]
impl PayloadStore for KvPayloads {
    async fn put(&self, path: &str, payload: &StoredPayload) -> Result<(), ApiError> {
        let kv = self.client.kv(&self.mount).map_err(backend_error)?;
        let object = KvSecret::from_serializable(payload).map_err(backend_error)?;
        let version = kv
            .put(path, &object, Some(0))
            .await
            .map_err(backend_error)?;
        if version.version != 1 || version.state.destroyed {
            return Err(backend_error(BaoError::Decode));
        }
        Ok(())
    }

    async fn get(&self, path: &str) -> Result<StoredPayload, ApiError> {
        let kv = self.client.kv(&self.mount).map_err(backend_error)?;
        let version = kv.get(path, Some(1)).await.map_err(backend_error)?;
        if version.metadata.version != 1 || version.metadata.state.destroyed {
            return Err(backend_error(BaoError::Decode));
        }
        version.secret.expose_as().map_err(backend_error)
    }

    async fn purge(&self, path: &str, seal: bool) -> Result<(), ApiError> {
        let kv = self.client.kv(&self.mount).map_err(backend_error)?;
        if seal {
            // A cancelled write may reach OpenBao after a cleaner starts. Both writes use
            // CAS zero, so either the original payload or the empty object occupies version
            // one. Destroy retains that version's metadata and fences any late writer.
            let empty =
                KvSecret::from_serializable(&serde_json::json!({})).map_err(backend_error)?;
            match kv.put(path, &empty, Some(0)).await {
                Ok(_) | Err(BaoError::CasConflict) => {}
                Err(error) => return Err(backend_error(error)),
            }
        }
        kv.destroy(path, &[1]).await.map_err(backend_error)
    }
}

fn backend_error(error: BaoError) -> ApiError {
    match error {
        BaoError::Timeout | BaoError::Transport => {
            ApiError::Unavailable("Secret payload storage unavailable; retry shortly".into())
        }
        BaoError::Http(status) if status.is_server_error() || status.as_u16() == 429 => {
            ApiError::Unavailable("Secret payload storage unavailable; retry shortly".into())
        }
        BaoError::CasConflict => ApiError::Aborted("Secret payload write conflicted".into()),
        _ => ApiError::Internal("Secret payload storage failed".into()),
    }
}
