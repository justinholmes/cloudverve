use std::{sync::Arc, time::Duration};

use cv_fabric::{transport, ClientTls, CredentialKind};
use cv_storage::fabric::VerifiedCallerContext;
use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair};
use rustls::{pki_types::CertificateDer, sign::SingleCertAndKey, RootCertStore};
use tokio::io::duplex;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tonic::transport::server::Connected;
use uuid::Uuid;

pub(super) struct Pki {
    issuer: Issuer<'static, KeyPair>,
    pub(super) roots: RootCertStore,
}

impl Pki {
    pub(super) fn new() -> Self {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let key = KeyPair::generate().unwrap();
        let mut roots = RootCertStore::empty();
        roots
            .add(params.self_signed(&key).unwrap().der().clone())
            .unwrap();
        Self {
            issuer: Issuer::new(params, key),
            roots,
        }
    }

    pub(super) fn leaf(
        &self,
        id: &str,
        kind: CredentialKind,
        assignment: Uuid,
    ) -> (CertificateDer<'static>, Arc<SingleCertAndKey>) {
        let mut params = CertificateParams::new(vec![id.into(), kind.san().into()]).unwrap();
        params.distinguished_name.push(DnType::CommonName, id);
        params
            .distinguished_name
            .push(DnType::OrganizationalUnitName, "node-agent");
        params.distinguished_name.push(
            DnType::CustomDnType(vec![2, 5, 4, 5]),
            assignment.to_string(),
        );
        params.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(
            &key.serialize_der().try_into().unwrap(),
        )
        .unwrap();
        let der = cert.der().clone();
        (
            der.clone(),
            Arc::new(rustls::sign::CertifiedKey::new(vec![der], key).into()),
        )
    }
}

pub(super) async fn verified_context(
    local: &str,
    assignment: Uuid,
    budget: Duration,
) -> Arc<VerifiedCallerContext> {
    let pki = Pki::new();
    let server = pki.leaf(local, CredentialKind::Node, Uuid::new_v4()).1;
    let client = pki.leaf("control-a", CredentialKind::Command, assignment).1;
    let server = TlsAcceptor::from(transport::server_tls(server, pki.roots.clone()).unwrap());
    let client = TlsConnector::from(
        ClientTls::new(pki.roots, client, vec![b"h2".to_vec()])
            .for_node(local)
            .unwrap(),
    );
    let (client_io, server_io) = duplex(16 * 1024);
    let (_, server) = tokio::try_join!(
        client.connect(local.to_owned().try_into().unwrap(), client_io),
        server.accept(server_io),
    )
    .unwrap();
    let mut request = transport::request((), "control-a", local, budget);
    request
        .metadata_mut()
        .insert("authorization", "Bearer bound-token".parse().unwrap());
    request
        .metadata_mut()
        .insert("cv-delegation", "delegated-operation".parse().unwrap());
    request.extensions_mut().insert(server.connect_info());
    Arc::new(VerifiedCallerContext::from_request(&request, local).unwrap())
}
