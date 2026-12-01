use std::sync::Arc;

use aws_lc_rs::{
    pkcs8::Document,
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use rcgen::{CertificateParams, DnType, PublicKeyData, SigningKey, PKCS_ECDSA_P256_SHA256};
use rustls::{
    crypto::aws_lc_rs::sign::any_ecdsa_type,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    sign::CertifiedKey,
    SignatureScheme,
};
use x509_parser::{parse_x509_certificate, prelude::GeneralName};

use crate::{Error, IssuedCertificate, Result};

const FABRIC_NAME: &str = "cloudverve-fabric";

pub(crate) struct Identity {
    pub certified: Arc<CertifiedKey>,
    not_before: u64,
    not_after: u64,
    pub renew_at: u64,
}

impl Identity {
    pub fn new(chain: Vec<CertificateDer<'static>>, key: &[u8], node_id: &str) -> Result<Self> {
        let (leaf, issuers) = chain.split_first().ok_or(Error::InvalidIdentity)?;
        let (remaining, certificate) =
            parse_x509_certificate(leaf).map_err(|_| Error::InvalidIdentity)?;
        if !remaining.is_empty() || certificate.is_ca() {
            return Err(Error::InvalidIdentity);
        }
        if !certificate
            .subject()
            .iter_common_name()
            .map(|attr| attr.as_str().ok())
            .eq([Some(node_id)])
        {
            return Err(Error::InvalidIdentity);
        }
        let san = certificate
            .subject_alternative_name()
            .map_err(|_| Error::InvalidIdentity)?
            .ok_or(Error::InvalidIdentity)?;
        if ![FABRIC_NAME, node_id].into_iter().all(|expected| {
            san.value.general_names.iter().any(|name| {
                matches!(name, GeneralName::DNSName(name) if name.eq_ignore_ascii_case(expected))
            })
        }) {
            return Err(Error::InvalidIdentity);
        }
        let eku = certificate
            .extended_key_usage()
            .map_err(|_| Error::InvalidIdentity)?;
        if eku.is_some_and(|eku| !(eku.value.any || eku.value.client_auth && eku.value.server_auth))
        {
            return Err(Error::InvalidIdentity);
        }

        let not_before = u64::try_from(certificate.validity().not_before.timestamp())
            .map_err(|_| Error::InvalidIdentity)?;
        let not_after = u64::try_from(certificate.validity().not_after.timestamp())
            .map_err(|_| Error::InvalidIdentity)?;
        let lifetime = not_after
            .checked_sub(not_before)
            .filter(|&ttl| ttl > 0)
            .ok_or(Error::InvalidIdentity)?;
        for issuer in issuers {
            let (remaining, _) =
                parse_x509_certificate(issuer).map_err(|_| Error::InvalidIdentity)?;
            if !remaining.is_empty() {
                return Err(Error::InvalidIdentity);
            }
        }

        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key));
        let key = any_ecdsa_type(&key).map_err(|_| Error::InvalidIdentity)?;
        if key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
            .is_none()
        {
            return Err(Error::InvalidIdentity);
        }
        let certified = CertifiedKey::new(chain, key);
        certified.keys_match().map_err(|_| Error::InvalidIdentity)?;
        Ok(Self {
            certified: Arc::new(certified),
            not_before,
            not_after,
            renew_at: not_before + (lifetime * 2).div_ceil(3),
        })
    }

    pub fn is_current(&self, now: u64) -> bool {
        (self.not_before..self.not_after).contains(&now)
    }
}

pub(crate) fn create_request(node_id: &str) -> Result<(String, Document)> {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
        .map_err(|_| Error::KeyGeneration)?;
    let der = key.to_pkcs8v1().map_err(|_| Error::KeyGeneration)?;
    let mut params = CertificateParams::new(vec![FABRIC_NAME.into(), node_id.into()])
        .map_err(|_| Error::KeyGeneration)?;
    params.distinguished_name.push(DnType::CommonName, node_id);
    let csr = params
        .serialize_request(&CsrKey(key))
        .and_then(|request| request.pem())
        .map_err(|_| Error::KeyGeneration)?;
    Ok((csr, der))
}

// The rcgen adapter borrows the public key and delegates signing without serializing
// another copy of the private key. The original PKCS#8 document zeroizes on drop.
struct CsrKey(EcdsaKeyPair);

impl PublicKeyData for CsrKey {
    fn der_bytes(&self) -> &[u8] {
        self.0.public_key().as_ref()
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl SigningKey for CsrKey {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rcgen::Error> {
        self.0
            .sign(&SystemRandom::new(), message)
            .map(|signature| signature.as_ref().to_vec())
            .map_err(|_| rcgen::Error::RemoteKeyError)
    }
}

pub(crate) fn issued_chain(issued: &IssuedCertificate) -> Result<Vec<CertificateDer<'static>>> {
    let mut chain = vec![parse_pem_cert(&issued.certificate)?];
    for pem in std::iter::once(&issued.issuing_ca).chain(&issued.ca_chain) {
        let cert = parse_pem_cert(pem)?;
        if !chain.contains(&cert) {
            chain.push(cert);
        }
    }
    Ok(chain)
}

fn parse_pem_cert(pem: &str) -> Result<CertificateDer<'static>> {
    let mut certs = CertificateDer::pem_slice_iter(pem.as_bytes());
    let cert = certs
        .next()
        .ok_or(Error::InvalidIdentity)?
        .map_err(|_| Error::InvalidIdentity)?;
    if certs.next().is_some() {
        return Err(Error::InvalidIdentity);
    }
    Ok(cert)
}
