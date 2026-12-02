use std::{path::Path, sync::Arc, time::Duration};

use aws_lc_rs::{
    pkcs8::Document,
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use rcgen::{CertificateParams, DnType, PublicKeyData, SigningKey, PKCS_ECDSA_P256_SHA256};
use rustls::{
    crypto::aws_lc_rs::sign::any_ecdsa_type,
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
    sign::CertifiedKey,
    RootCertStore, SignatureScheme,
};
use uuid::Uuid;
use webpki::{EndEntityCert, KeyUsage, ALL_VERIFICATION_ALGS};
use x509_parser::{
    certificate::X509Certificate,
    oid_registry::{OID_USERID, OID_X509_SERIALNUMBER},
    parse_x509_certificate,
    prelude::GeneralName,
};

use crate::{Error, IssuedCertificate, Jitter, Result};

use cv_fabric::FABRIC_NAME;
pub(crate) const CERTIFICATE_TTL_HOURS: u64 = 72;
const BACKDATING_ALLOWANCE: u64 = 5 * 60;
const MAX_LIFETIME: u64 = CERTIFICATE_TTL_HOURS * 60 * 60 + BACKDATING_ALLOWANCE;
const NOT_BEFORE_SKEW: u64 = 60;

pub(crate) fn load_roots(path: &Path) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(path).map_err(|_| Error::InvalidNodeCa)? {
        roots
            .add(cert.map_err(|_| Error::InvalidNodeCa)?)
            .map_err(|_| Error::InvalidNodeCa)?;
    }
    if roots.is_empty() {
        return Err(Error::InvalidNodeCa);
    }
    Ok(roots)
}

#[derive(Clone, Copy)]
pub(crate) enum Scope {
    Node,
    Compute { instance: Uuid, assignment: Uuid },
}

const USER_ID_OID: &[u64] = &[0, 9, 2342, 19200300, 100, 1, 1];
const SERIAL_NUMBER_OID: &[u64] = &[2, 5, 4, 5];

pub(crate) struct Identity {
    pub certified: Arc<CertifiedKey>,
    not_before: u64,
    not_after: u64,
}

impl Identity {
    pub(crate) fn for_assignment(self, assignment_id: Uuid, instance_id: Uuid) -> Result<Self> {
        let leaf = parse_der_cert(&self.certified.cert[0])?;
        let subject = leaf.subject();
        let assignment = assignment_id.to_string();
        let instance = instance_id.to_string();
        if !subject
            .iter_by_oid(&OID_X509_SERIALNUMBER)
            .map(|attribute| attribute.as_str().ok())
            .eq([Some(assignment.as_str())])
            || !subject
                .iter_by_oid(&OID_USERID)
                .map(|attribute| attribute.as_str().ok())
                .eq([Some(instance.as_str())])
            || !subject
                .iter_organizational_unit()
                .map(|attribute| attribute.as_str().ok())
                .eq([Some("node-agent")])
        {
            return Err(Error::InvalidIdentity);
        }
        Ok(self)
    }

    #[cfg(all(test, unix))]
    pub fn new(
        chain: Vec<CertificateDer<'static>>,
        key: &[u8],
        node_id: &str,
        roots: &RootCertStore,
        now: u64,
    ) -> Result<Self> {
        Self::new_scoped(chain, key, node_id, Scope::Node, roots, now)
    }

    pub fn new_scoped(
        chain: Vec<CertificateDer<'static>>,
        key: &[u8],
        node_id: &str,
        scope: Scope,
        roots: &RootCertStore,
        now: u64,
    ) -> Result<Self> {
        let (leaf, issuers) = chain.split_first().ok_or(Error::InvalidIdentity)?;
        let certificate = parse_der_cert(leaf)?;
        for issuer in issuers {
            parse_der_cert(issuer)?;
        }
        if certificate.is_ca() {
            return Err(Error::InvalidIdentity);
        }
        let not_before = u64::try_from(certificate.validity().not_before.timestamp())
            .map_err(|_| Error::InvalidIdentity)?;
        let not_after = u64::try_from(certificate.validity().not_after.timestamp())
            .map_err(|_| Error::InvalidIdentity)?;
        if now >= not_after {
            return Err(Error::CertificateExpired);
        }
        if !(1..=MAX_LIFETIME).contains(&not_after.saturating_sub(not_before)) {
            return Err(Error::InvalidIdentity);
        }
        if not_before > now.saturating_add(NOT_BEFORE_SKEW) {
            return Err(Error::CertificateNotCurrent);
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
        let [GeneralName::DNSName(first), GeneralName::DNSName(second)] =
            san.value.general_names.as_slice()
        else {
            return Err(Error::InvalidIdentity);
        };
        if !((first.eq_ignore_ascii_case(FABRIC_NAME) && second.eq_ignore_ascii_case(node_id))
            || (second.eq_ignore_ascii_case(FABRIC_NAME) && first.eq_ignore_ascii_case(node_id)))
        {
            return Err(Error::InvalidIdentity);
        }
        if let Scope::Compute {
            instance,
            assignment,
        } = scope
        {
            let subject = certificate.subject();
            let matches_id = |oid, id: Uuid| {
                subject
                    .iter_by_oid(oid)
                    .map(|attr| attr.as_str().ok())
                    .eq([Some(id.to_string().as_str())])
            };
            let user_id = OID_USERID;
            let serial_number = OID_X509_SERIALNUMBER;
            if !subject
                .iter_organizational_unit()
                .map(|attr| attr.as_str().ok())
                .eq([Some("compute")])
                || !matches_id(&user_id, instance)
                || !matches_id(&serial_number, assignment)
            {
                return Err(Error::InvalidIdentity);
            }
        }
        let usage = certificate
            .key_usage()
            .map_err(|_| Error::InvalidIdentity)?
            .ok_or(Error::InvalidIdentity)?;
        let eku = certificate
            .extended_key_usage()
            .map_err(|_| Error::InvalidIdentity)?
            .ok_or(Error::InvalidIdentity)?;
        if !usage.value.digital_signature()
            || eku.value.any
            || !eku.value.client_auth
            || eku.value.server_auth != matches!(scope, Scope::Node)
        {
            return Err(Error::InvalidIdentity);
        }

        // Advance validation time only for a leaf within the notBefore allowance.
        // Expiry is checked against the actual clock and is never extended.
        let time = UnixTime::since_unix_epoch(Duration::from_secs(now.max(not_before)));
        let end_entity = EndEntityCert::try_from(leaf).map_err(|_| Error::InvalidIdentity)?;
        for usage in [
            Some(KeyUsage::client_auth()),
            matches!(scope, Scope::Node).then(KeyUsage::server_auth),
        ]
        .into_iter()
        .flatten()
        {
            end_entity
                .verify_for_usage(
                    ALL_VERIFICATION_ALGS,
                    &roots.roots,
                    issuers,
                    time,
                    usage,
                    None,
                    None,
                )
                .map_err(|_| Error::UntrustedChain)?;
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
        })
    }

    pub fn is_current(&self, now: u64) -> bool {
        self.not_before <= now.saturating_add(NOT_BEFORE_SKEW) && now < self.not_after
    }

    pub fn lifetime(&self) -> u64 {
        self.not_after - self.not_before
    }

    pub fn remaining(&self, now: Duration) -> Duration {
        Duration::from_secs(self.not_after).saturating_sub(now)
    }

    pub fn renewal_time(&self, jitter: Jitter) -> u64 {
        let nominal = (self.lifetime() * 2).div_ceil(3);
        let variation = nominal / 10;
        let age = jitter(nominal - variation, nominal + variation);
        self.not_before + age.min(self.lifetime() - 1)
    }
}

fn parse_der_cert(der: &[u8]) -> Result<X509Certificate<'_>> {
    let (remaining, cert) = parse_x509_certificate(der).map_err(|_| Error::InvalidIdentity)?;
    if !remaining.is_empty() {
        return Err(Error::InvalidIdentity);
    }
    Ok(cert)
}

#[cfg(all(test, unix))]
pub(crate) fn create_request(node_id: &str) -> Result<(String, Document)> {
    create_scoped_request(node_id, Scope::Node)
}

pub(crate) fn create_scoped_request(node_id: &str, scope: Scope) -> Result<(String, Document)> {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING)
        .map_err(|_| Error::KeyGeneration)?;
    let der = key.to_pkcs8v1().map_err(|_| Error::KeyGeneration)?;
    let mut params = CertificateParams::new(vec![FABRIC_NAME.into(), node_id.into()])
        .map_err(|_| Error::KeyGeneration)?;
    params.distinguished_name.push(DnType::CommonName, node_id);
    if let Scope::Compute {
        instance,
        assignment,
    } = scope
    {
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "compute");
        params.distinguished_name.push(
            DnType::CustomDnType(USER_ID_OID.to_vec()),
            instance.to_string(),
        );
        params.distinguished_name.push(
            DnType::CustomDnType(SERIAL_NUMBER_OID.to_vec()),
            assignment.to_string(),
        );
    }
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
