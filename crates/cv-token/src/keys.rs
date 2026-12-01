use aws_lc_rs::{
    digest::{digest, SHA256},
    signature::{Ed25519KeyPair, KeyPair, Signature},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::{path::Path, sync::Arc};

#[cfg(unix)]
use std::{
    fs::{self, File},
    io::Read,
    os::unix::fs::PermissionsExt,
};

use crate::{Error, Result};

/// Supplies the active signing key and the public keys trusted for verification.
pub trait SigningKeyProvider: Send + Sync {
    fn current(&self) -> Result<SigningKey>;
    fn verification_keys(&self) -> Result<Vec<VerificationKey>>;
}

/// An Ed25519 signing key loaded from unencrypted DER-encoded PKCS#8.
#[derive(Clone)]
pub struct SigningKey {
    key_pair: Arc<Ed25519KeyPair>,
    verification_key: VerificationKey,
}

impl SigningKey {
    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self> {
        let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8).map_err(|_| Error::InvalidSigningKey)?;
        let public_key = key_pair
            .public_key()
            .as_ref()
            .try_into()
            .map_err(|_| Error::InvalidSigningKey)?;
        Ok(Self {
            key_pair: Arc::new(key_pair),
            verification_key: VerificationKey::from_public_key(public_key),
        })
    }

    pub fn verification_key(&self) -> &VerificationKey {
        &self.verification_key
    }

    pub(crate) fn sign(&self, input: &[u8]) -> Signature {
        self.key_pair.sign(input)
    }
}

/// An Ed25519 public key with its SHA-256 JWK thumbprint as the key ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationKey {
    kid: String,
    public_key: [u8; 32],
}

impl VerificationKey {
    pub fn from_public_key(public_key: [u8; 32]) -> Self {
        let x = URL_SAFE_NO_PAD.encode(public_key);
        // RFC 8037 §2 specifies these members in lexicographic order for the thumbprint.
        let canonical_jwk = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
        let kid = URL_SAFE_NO_PAD.encode(digest(&SHA256, canonical_jwk.as_bytes()).as_ref());
        Self { kid, public_key }
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn public_key(&self) -> &[u8; 32] {
        &self.public_key
    }
}

/// A snapshot of the Ed25519 keys in an operator-managed directory.
///
/// Reopen the directory after a rotation. The most recently modified key signs,
/// with filename order breaking timestamp ties. All loaded public keys verify.
pub struct FileKeyProvider {
    current: SigningKey,
    verification_keys: Vec<VerificationKey>,
}

impl FileKeyProvider {
    /// Loads regular `*.pk8` files whose group and other read bits are clear.
    #[cfg(unix)]
    pub fn open(dir: impl AsRef<Path>) -> Result<Self> {
        let dir = dir.as_ref();
        let mut newest = None;
        let mut verification_keys = Vec::new();

        for entry in fs::read_dir(dir).map_err(|err| key_io(dir, err))? {
            let entry = entry.map_err(|err| key_io(dir, err))?;
            let path = entry.path();
            if path.extension().is_none_or(|extension| extension != "pk8") {
                continue;
            }
            if !entry
                .file_type()
                .map_err(|err| key_io(&path, err))?
                .is_file()
            {
                return Err(Error::InvalidKeyFile(path));
            }

            let mut file = File::open(&path).map_err(|err| key_io(&path, err))?;
            let metadata = file.metadata().map_err(|err| key_io(&path, err))?;
            if !metadata.is_file() {
                return Err(Error::InvalidKeyFile(path));
            }
            if metadata.permissions().mode() & 0o044 != 0 {
                return Err(Error::InsecureKeyPermissions(path));
            }

            let modified = metadata.modified().map_err(|err| key_io(&path, err))?;
            let mut pkcs8 = Vec::new();
            file.read_to_end(&mut pkcs8)
                .map_err(|err| key_io(&path, err))?;
            let key =
                SigningKey::from_pkcs8(&pkcs8).map_err(|_| Error::InvalidKeyFile(path.clone()))?;
            verification_keys.push(key.verification_key().clone());

            let order = (modified, path);
            if newest
                .as_ref()
                .is_none_or(|(previous, _)| &order > previous)
            {
                newest = Some((order, key));
            }
        }

        let (_, current) = newest.ok_or_else(|| Error::NoSigningKeys(dir.to_owned()))?;
        verification_keys.sort_unstable_by(|a, b| a.kid().cmp(b.kid()));
        verification_keys.dedup();
        Ok(Self {
            current,
            verification_keys,
        })
    }

    /// Reports that Unix file mode checks are unavailable on this platform.
    #[cfg(not(unix))]
    pub fn open(_dir: impl AsRef<Path>) -> Result<Self> {
        Err(Error::UnsupportedKeyPermissions)
    }
}

impl SigningKeyProvider for FileKeyProvider {
    fn current(&self) -> Result<SigningKey> {
        Ok(self.current.clone())
    }

    fn verification_keys(&self) -> Result<Vec<VerificationKey>> {
        Ok(self.verification_keys.clone())
    }
}

#[cfg(unix)]
fn key_io(path: &Path, source: std::io::Error) -> Error {
    Error::KeyIo {
        path: path.to_owned(),
        source,
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{mint, verify, Claims, Expectations};
    use aws_lc_rs::rand::SystemRandom;
    use std::{
        fs::{FileTimes, OpenOptions},
        io::Write,
        os::unix::fs::OpenOptionsExt,
        path::PathBuf,
        time::{Duration, UNIX_EPOCH},
    };
    use uuid::Uuid;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("cv-token-{}", Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn write_key(path: &Path, mode: u32, modified: u64) -> VerificationKey {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8v1(&SystemRandom::new()).unwrap();
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(pkcs8.as_ref()).unwrap();
        file.set_times(FileTimes::new().set_modified(UNIX_EPOCH + Duration::from_secs(modified)))
            .unwrap();
        file.set_permissions(fs::Permissions::from_mode(mode))
            .unwrap();
        SigningKey::from_pkcs8(pkcs8.as_ref())
            .unwrap()
            .verification_key()
            .clone()
    }

    #[test]
    fn key_rotation_old_tokens_verify_new_sign() {
        let dir = TestDirectory::new();
        let older = write_key(&dir.0.join("z-older.pk8"), 0o600, 100);
        let original = FileKeyProvider::open(&dir.0).unwrap();
        let issuer = "https://example.internal/";
        let audience = "cloudverve";
        let claims = Claims::new(issuer, "user:alice@example.internal", audience);
        let old_token = mint(&original, &claims).unwrap();

        let newer = write_key(&dir.0.join("a-newer.pk8"), 0o600, 200);
        let rotated = FileKeyProvider::open(&dir.0).unwrap();
        let keys = rotated.verification_keys().unwrap();
        let expected = Expectations {
            issuer,
            audience,
            leeway: Duration::from_secs(60),
        };
        assert_eq!(rotated.current().unwrap().verification_key(), &newer);
        assert_eq!(keys.len(), 2);
        assert_eq!(verify(&keys, &old_token, &expected).unwrap(), claims);
        let new_token = mint(&rotated, &claims).unwrap();
        assert_eq!(verify(&[newer], &new_token, &expected).unwrap(), claims);
        assert!(verify(&[older], &new_token, &expected).is_err());
    }

    #[test]
    fn file_provider_rejects_world_readable() {
        let dir = TestDirectory::new();
        write_key(&dir.0.join("secure.pk8"), 0o600, 200);
        let insecure = dir.0.join("insecure.pk8");
        write_key(&insecure, 0o604, 100);
        assert!(matches!(
            FileKeyProvider::open(&dir.0),
            Err(Error::InsecureKeyPermissions(path)) if path == insecure
        ));
        fs::set_permissions(&insecure, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(
            FileKeyProvider::open(&dir.0),
            Err(Error::InsecureKeyPermissions(path)) if path == insecure
        ));
        fs::set_permissions(&insecure, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(FileKeyProvider::open(&dir.0).is_ok());
    }
}
