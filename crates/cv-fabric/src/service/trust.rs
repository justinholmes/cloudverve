use std::{collections::HashSet, io, sync::Arc};

use cv_iam::{
    resource::{valid_id, valid_uuid},
    ComponentKind, InstanceIdentity, TrustIdentity,
};
use cv_token::certificate_thumbprint;
use rustls::{
    pki_types::{CertificateDer, UnixTime},
    server::{danger::ClientCertVerifier, WebPkiClientVerifier},
    RootCertStore,
};
use x509_parser::{
    oid_registry::{OID_USERID, OID_X509_SERIALNUMBER},
    parse_x509_certificate,
};

use crate::{CredentialKind, PeerIdentity};

/// A configured CA that issues service leaves directly for one region and component.
pub struct ServiceCa {
    pub region: String,
    pub component: ComponentKind,
    pub certificate: CertificateDer<'static>,
}

struct Authority {
    identity: TrustIdentity,
    verifier: Arc<dyn ClientCertVerifier>,
}

/// Regional component trust for both token exchange and verification.
pub struct ServiceTrust {
    roots: RootCertStore,
    authorities: Vec<Authority>,
}

impl ServiceTrust {
    pub fn new(cas: impl IntoIterator<Item = ServiceCa>) -> io::Result<Self> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid service issuing CA");
        let mut roots = RootCertStore::empty();
        let mut authorities = Vec::new();
        let mut keys = HashSet::new();
        for ca in cas {
            let (remaining, cert) =
                parse_x509_certificate(ca.certificate.as_ref()).map_err(|_| invalid())?;
            if !remaining.is_empty()
                || !cert.is_ca()
                || !valid_id(&ca.region)
                || !keys.insert(cert.public_key().raw.to_vec())
            {
                return Err(invalid());
            }
            let mut root = RootCertStore::empty();
            root.add(ca.certificate.clone()).map_err(io::Error::other)?;
            roots
                .add(ca.certificate.clone())
                .map_err(io::Error::other)?;
            let verifier = WebPkiClientVerifier::builder_with_provider(
                Arc::new(root),
                Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
            )
            .build()
            .map_err(io::Error::other)?;
            authorities.push(Authority {
                identity: TrustIdentity {
                    region: ca.region,
                    component: ca.component,
                    issuer_sha256: certificate_thumbprint(ca.certificate.as_ref()),
                },
                verifier,
            });
        }
        if authorities.is_empty() {
            return Err(invalid());
        }
        Ok(Self { roots, authorities })
    }

    pub fn roots(&self) -> &RootCertStore {
        &self.roots
    }

    pub fn identities(&self) -> impl Iterator<Item = &TrustIdentity> {
        self.authorities.iter().map(|ca| &ca.identity)
    }

    /// The caller must obtain the leaf from a verified TLS connection. Recheck
    /// its validity and pin the direct issuing CA to derive the trust domain.
    pub fn identify(
        &self,
        leaf: &CertificateDer<'_>,
        kind: CredentialKind,
    ) -> Option<InstanceIdentity> {
        let peer = PeerIdentity::from_leaf(leaf)?;
        if peer.kind() != kind || kind == CredentialKind::MetaPeer {
            return None;
        }
        let (_, cert) = parse_x509_certificate(leaf.as_ref()).ok()?;
        let subject = cert.subject();
        let component = only(subject.iter_organizational_unit())?.as_str().ok()?;
        let instance = only(subject.iter_by_oid(&OID_USERID))?.as_str().ok()?;
        let assignment = only(subject.iter_by_oid(&OID_X509_SERIALNUMBER))?
            .as_str()
            .ok()?;
        if !valid_uuid(instance) || !valid_uuid(assignment) {
            return None;
        }
        let now = UnixTime::now();
        let ca = only(
            self.authorities
                .iter()
                .filter(|ca| ca.verifier.verify_client_cert(leaf, &[], now).is_ok()),
        )?;
        let expected_component = match ca.identity.component {
            ComponentKind::NodeAgent => "node-agent",
            ComponentKind::Control => "control",
            ComponentKind::StorageWorker => "storage-worker",
            ComponentKind::Registry => "registry",
            ComponentKind::MetaClient => "meta-client",
            ComponentKind::Compute => "compute",
            ComponentKind::Kms => "kms",
            ComponentKind::Secrets => "secrets",
        };
        if component != expected_component {
            return None;
        }
        Some(InstanceIdentity {
            trust: ca.identity.clone(),
            node_id: peer.node_id().into(),
            instance_id: instance.into(),
            assignment_id: assignment.into(),
        })
    }
}

fn only<T>(mut values: impl Iterator<Item = T>) -> Option<T> {
    let first = values.next()?;
    values.next().is_none().then_some(first)
}
