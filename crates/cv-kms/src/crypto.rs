use cv_bao::transit::SecretBytes;

use super::*;

impl Kms {
    pub async fn encrypt(
        &self,
        caller: &Principal,
        key: &str,
        plaintext: &[u8],
        aad: Option<&[u8]>,
    ) -> Result<Encryption> {
        let fences = self
            .authorize(
                caller,
                resource(key, ResourceKind::Key)?,
                "kms:keys.encrypt",
            )
            .await?;
        let record = self.read::<KeyRecord>(location(KEYS, key)).await?;
        require_purpose(&record.0.key, Purpose::SymmetricEncrypt)?;
        let primary = record
            .0
            .key
            .primary_version
            .as_deref()
            .ok_or_else(|| precondition("Key has no primary version"))?;
        let version = self.enabled(key, primary).await?;
        let (_, id) = version_parts(primary)?;
        let aad = bound_aad(primary, aad);
        self.crypto_fence(fences, &version, Some(&record)).await?;
        let ciphertext = bao(self
            .transit
            .encrypt(&version.0.backing, plaintext, Some(&aad)))
        .await?;
        Ok(Encryption {
            ciphertext: tagged(id, backing_payload(&ciphertext)?),
            key_version: primary.into(),
        })
    }

    pub async fn decrypt(
        &self,
        caller: &Principal,
        key: &str,
        ciphertext: &str,
        aad: Option<&[u8]>,
    ) -> Result<SecretBytes> {
        let fences = self
            .authorize(
                caller,
                resource(key, ResourceKind::Key)?,
                "kms:keys.decrypt",
            )
            .await?;
        let record = self.read::<KeyRecord>(location(KEYS, key)).await?;
        require_purpose(&record.0.key, Purpose::SymmetricEncrypt)?;
        let (id, payload) = split_tag(ciphertext).ok_or_else(|| invalid("Invalid ciphertext"))?;
        let name = version_name(key, id);
        let version = self.enabled(key, &name).await?;
        let aad = bound_aad(&name, aad);
        self.crypto_fence(fences, &version, None).await?;
        bao(self
            .transit
            .decrypt(&version.0.backing, &tagged(1, payload), Some(&aad)))
        .await
    }

    pub async fn asymmetric_decrypt(
        &self,
        caller: &Principal,
        name: &str,
        ciphertext: &str,
    ) -> Result<SecretBytes> {
        let (_, version, _) = self
            .crypto_version(
                caller,
                name,
                "kms:keys.decrypt",
                Some(Purpose::AsymmetricDecrypt),
            )
            .await?;
        bao(self
            .transit
            .decrypt(&version.backing, &tagged(1, ciphertext), None))
        .await
    }

    pub async fn sign(&self, caller: &Principal, name: &str, message: &[u8]) -> Result<String> {
        let (key, version, _) = self
            .crypto_version(caller, name, "kms:keys.sign", Some(Purpose::AsymmetricSign))
            .await?;
        let signature = bao(self.transit.sign(&version.backing, key.algorithm, message)).await?;
        Ok(backing_payload(&signature)?.into())
    }

    pub async fn generate_mac(
        &self,
        caller: &Principal,
        name: &str,
        message: &[u8],
    ) -> Result<String> {
        let (_, version, id) = self
            .crypto_version(caller, name, "kms:keys.generate-mac", Some(Purpose::Mac))
            .await?;
        let mac = bao(self.transit.generate_mac(&version.backing, message)).await?;
        Ok(tagged(id, backing_payload(&mac)?))
    }

    pub async fn verify_mac(
        &self,
        caller: &Principal,
        name: &str,
        message: &[u8],
        mac: &str,
    ) -> Result<bool> {
        let (_, version, id) = self
            .crypto_version(caller, name, "kms:keys.verify-mac", Some(Purpose::Mac))
            .await?;
        let (_, payload) = split_tag(mac)
            .filter(|(selected, _)| *selected == id)
            .ok_or_else(|| invalid("MAC must identify the selected key version"))?;
        bao(self
            .transit
            .verify_mac(&version.backing, message, &tagged(1, payload)))
        .await
    }

    pub async fn get_public_key(&self, caller: &Principal, name: &str) -> Result<String> {
        let (_, version, _) = self
            .crypto_version(caller, name, "kms:versions.get-public-key", None)
            .await?;
        bao(self.transit.public_key(&version.backing)).await
    }

    async fn crypto_version(
        &self,
        caller: &Principal,
        name: &str,
        permission: &str,
        purpose: Option<Purpose>,
    ) -> Result<(Key, VersionRecord, u64)> {
        let (key, id) = version_parts(name)?;
        // The public-key permission applies to the version. Other cryptographic
        // permissions apply to the key even when the call selects a version.
        let target = if purpose.is_none() {
            resource(name, ResourceKind::KeyVersion)?
        } else {
            resource(key, ResourceKind::Key)?
        };
        let fences = self.authorize(caller, target, permission).await?;
        let record = self.read::<KeyRecord>(location(KEYS, key)).await?;
        match purpose {
            Some(purpose) => require_purpose(&record.0.key, purpose)?,
            None if matches!(
                record.0.key.purpose,
                Purpose::AsymmetricSign | Purpose::AsymmetricDecrypt
            ) => {}
            None => return Err(precondition("Public keys require an asymmetric purpose")),
        }
        let version = self.enabled(key, name).await?;
        self.crypto_fence(fences, &version, None).await?;
        Ok((record.0.key, version.0, id))
    }

    async fn crypto_fence(
        &self,
        mut fences: Vec<Compare>,
        version: &Entry<VersionRecord>,
        primary: Option<&Entry<KeyRecord>>,
    ) -> Result<()> {
        fences.push(version.fence());
        if let Some(key) = primary {
            fences.push(key.fence());
        }
        self.commit(fences, vec![]).await?;
        Ok(())
    }
}

pub(super) fn require_purpose(key: &Key, purpose: Purpose) -> Result<()> {
    if key.purpose == purpose && key.algorithm.supports(purpose) {
        Ok(())
    } else {
        Err(precondition("Key purpose does not allow this operation"))
    }
}

pub(super) fn bound_aad(version: &str, aad: Option<&[u8]>) -> Vec<u8> {
    // Canonical names contain no NUL. Bind the exact version to its ciphertext
    // even if two versions have been imported with identical material.
    let mut bound = b"cloudverve-kms\0".to_vec();
    bound.extend_from_slice(version.as_bytes());
    bound.push(0);
    bound.extend_from_slice(aad.unwrap_or_default());
    bound
}

pub(super) fn split_tag(value: &str) -> Option<(u64, &str)> {
    let (id, data) = value.strip_prefix("vault:v")?.split_once(':')?;
    if data.is_empty() || data.contains(':') {
        return None;
    }
    Some((parse_version(id)?, data))
}

fn tagged(id: u64, data: &str) -> String {
    format!("vault:v{id}:{data}")
}

fn backing_payload(value: &str) -> Result<&str> {
    split_tag(value)
        .filter(|(id, _)| *id == 1)
        .map(|(_, data)| data)
        .ok_or_else(internal)
}
