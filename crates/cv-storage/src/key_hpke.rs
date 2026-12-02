//! Single-message RFC 9180 base mode, with a caller-owned plaintext buffer.

use std::ptr::NonNull;

use aws_lc_sys::*;
use zeroize::Zeroizing;

const INFO: &[u8] = b"cloudverve.storage.v1/StorageKeys/Release";
const PUBLIC_LEN: usize = 32;
const DEK_LEN: usize = 32;
const CIPHERTEXT_LEN: usize = DEK_LEN + 16;

struct Key(NonNull<EVP_HPKE_KEY>);
struct Context(NonNull<EVP_HPKE_CTX>);

impl Key {
    fn new() -> Option<Self> {
        // The allocator returns a zero-initialized HPKE key or null.
        NonNull::new(unsafe { EVP_HPKE_KEY_new() }).map(Self)
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // This is the unique owner of the allocated key.
        unsafe { EVP_HPKE_KEY_free(self.0.as_ptr()) };
    }
}

impl Context {
    fn new() -> Option<Self> {
        // The allocator returns a zero-initialized HPKE context or null.
        NonNull::new(unsafe { EVP_HPKE_CTX_new() }).map(Self)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // This is the unique owner of the allocated context.
        unsafe { EVP_HPKE_CTX_free(self.0.as_ptr()) };
    }
}

pub(super) fn generate() -> Option<([u8; PUBLIC_LEN], Zeroizing<[u8; PUBLIC_LEN]>)> {
    let key = Key::new()?;
    let mut pk = [0; PUBLIC_LEN];
    let mut sk = Zeroizing::new([0; PUBLIC_LEN]);
    let mut len = 0;
    // Key is allocated and both output buffers have the advertised capacity.
    unsafe {
        if EVP_HPKE_KEY_generate(key.0.as_ptr(), EVP_hpke_x25519_hkdf_sha256()) != 1
            || EVP_HPKE_KEY_public_key(key.0.as_ptr(), pk.as_mut_ptr(), &mut len, pk.len()) != 1
            || len != pk.len()
            || EVP_HPKE_KEY_private_key(key.0.as_ptr(), sk.as_mut_ptr(), &mut len, sk.len()) != 1
            || len != sk.len()
        {
            return None;
        }
    }
    Some((pk, sk))
}

pub(super) fn seal(
    recipient: &[u8; PUBLIC_LEN],
    aad: &[u8],
    dek: &[u8; DEK_LEN],
) -> Option<([u8; PUBLIC_LEN], [u8; CIPHERTEXT_LEN])> {
    let ctx = Context::new()?;
    let mut enc = [0; PUBLIC_LEN];
    let mut ct = [0; CIPHERTEXT_LEN];
    let mut len = 0;
    // Setup and seal borrow live slices of the exact lengths supplied to C.
    unsafe {
        if EVP_HPKE_CTX_setup_sender(
            ctx.0.as_ptr(),
            enc.as_mut_ptr(),
            &mut len,
            enc.len(),
            EVP_hpke_x25519_hkdf_sha256(),
            EVP_hpke_hkdf_sha256(),
            EVP_hpke_aes_128_gcm(),
            recipient.as_ptr(),
            recipient.len(),
            INFO.as_ptr(),
            INFO.len(),
        ) != 1
            || len != enc.len()
            || EVP_HPKE_CTX_seal(
                ctx.0.as_ptr(),
                ct.as_mut_ptr(),
                &mut len,
                ct.len(),
                dek.as_ptr(),
                dek.len(),
                aad.as_ptr(),
                aad.len(),
            ) != 1
            || len != ct.len()
        {
            return None;
        }
    }
    Some((enc, ct))
}

pub(super) fn open(
    secret: &[u8; PUBLIC_LEN],
    aad: &[u8],
    enc: &[u8],
    ct: &[u8],
) -> Option<Zeroizing<[u8; DEK_LEN]>> {
    if enc.len() != PUBLIC_LEN || ct.len() != CIPHERTEXT_LEN {
        return None;
    }
    let key = Key::new()?;
    let ctx = Context::new()?;
    let mut dek = Zeroizing::new([0; DEK_LEN]);
    let mut len = 0;
    // All pointers refer to live buffers, and the library writes plaintext
    // directly into the zeroizing array, including on authentication failure.
    unsafe {
        if EVP_HPKE_KEY_init(
            key.0.as_ptr(),
            EVP_hpke_x25519_hkdf_sha256(),
            secret.as_ptr(),
            secret.len(),
        ) != 1
            || EVP_HPKE_CTX_setup_recipient(
                ctx.0.as_ptr(),
                key.0.as_ptr(),
                EVP_hpke_hkdf_sha256(),
                EVP_hpke_aes_128_gcm(),
                enc.as_ptr(),
                enc.len(),
                INFO.as_ptr(),
                INFO.len(),
            ) != 1
            || EVP_HPKE_CTX_open(
                ctx.0.as_ptr(),
                dek.as_mut_ptr(),
                &mut len,
                dek.len(),
                ct.as_ptr(),
                ct.len(),
                aad.as_ptr(),
                aad.len(),
            ) != 1
            || len != dek.len()
        {
            return None;
        }
    }
    Some(dek)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ciphertext_authenticates_the_exact_delivery_request() {
        let (pk, sk) = generate().unwrap();
        let dek = Zeroizing::new([7; DEK_LEN]);
        let (enc, ciphertext) = seal(&pk, b"format step and boot", &dek).unwrap();
        assert_eq!(
            *open(&sk, b"format step and boot", &enc, &ciphertext).unwrap(),
            *dek
        );
        assert!(open(&sk, b"attach step and boot", &enc, &ciphertext).is_none());
    }
}
