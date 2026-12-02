#![cfg(unix)]

use std::{
    env, fs,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use cv_bao::{
    pki::{AssignmentCsr, IssuedCertificate},
    pki_admin::{PkiAdmin, PkiAdminError, WrappedSecretId},
    test_support::post_secret,
    AuthMethod, BaoClient, BaoConfig, BaoError,
};
use cv_control::node_pki::{Assignment, Error, Kind};
use cv_fabric::PeerIdentity;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, UnixTime},
    server::WebPkiClientVerifier,
    RootCertStore,
};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::json;
use url::Url;
use uuid::Uuid;
use x509_parser::{
    oid_registry::{OID_USERID, OID_X509_SERIALNUMBER},
    parse_x509_certificate,
};

static LIVE_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Live {
    addr: Url,
    ca: PathBuf,
    bao: PkiAdmin,
    dir: tempfile::TempDir,
    test_id: Uuid,
}

impl Live {
    fn connect() -> Self {
        let addr: Url = env::var("BAO_ADDR").expect("set BAO_ADDR").parse().unwrap();
        let ca = PathBuf::from(env::var_os("BAO_CACERT").expect("set BAO_CACERT"));
        let token = SecretString::from(env::var("BAO_TOKEN").expect("set BAO_TOKEN"));
        let bao = PkiAdmin::connect(addr.clone(), &ca, token).unwrap();
        Self {
            addr,
            ca,
            bao,
            dir: tempfile::tempdir().unwrap(),
            test_id: Uuid::new_v4(),
        }
    }

    async fn provisioner(
        &self,
        assignment: &Assignment,
        node: &str,
        instance: Uuid,
        kind: Kind,
    ) -> PkiAdmin {
        let name = self.provisioner_policy_name(assignment, kind);
        let policy = assignment
            .provisioning_policy(node, instance, kind)
            .unwrap();
        self.bao.write_acl_policy(&name, &policy, -1).await.unwrap();
        let token = self.bao.create_test_token(&name).await.unwrap();
        PkiAdmin::connect(self.addr.clone(), &self.ca, token).unwrap()
    }

    fn provisioner_policy_name(&self, assignment: &Assignment, kind: Kind) -> String {
        format!(
            "test-provisioner-{}-{}",
            self.test_id,
            assignment.role(kind)
        )
    }

    fn client(&self, mount: &str, auth: AuthMethod) -> BaoClient {
        BaoClient::new_with_auth_mount(
            BaoConfig {
                addr: self.addr.clone(),
                ca_pem: self.ca.clone(),
                timeout: Duration::from_secs(5),
                auth,
                max_response_bytes: None,
            },
            mount,
        )
        .unwrap()
    }

    fn approle(&self, credential: &Credential, wrapped: WrappedSecretId, label: &str) -> BaoClient {
        let path = self.dir.path().join(format!("{label}.wrap"));
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .unwrap();
        use std::io::Write;
        writeln!(file, "{}", wrapped.wrapping_token.expose_secret()).unwrap();
        self.client(
            &credential.assignment.approle_mount(),
            AuthMethod::AppRole {
                role_name: credential.assignment.role(credential.kind),
                role_id: wrapped.role_id,
                secret_id_file: path,
                secret_id_lookup_token: None,
            },
        )
    }

    fn cert(&self, credential: &Credential, leaf: &Path) -> BaoClient {
        self.client(
            &credential.assignment.cert_mount(),
            AuthMethod::Cert {
                cert: leaf.to_path_buf(),
                key: credential.key.clone(),
            },
        )
    }

    async fn cleanup(&self, assignments: &[Assignment; 4]) {
        for assignment in assignments {
            self.bao
                .delete_acl_policy(&assignment.policy())
                .await
                .unwrap();
            for kind in Kind::ALL {
                self.bao
                    .delete_acl_policy(&self.provisioner_policy_name(assignment, kind))
                    .await
                    .unwrap();
                self.bao
                    .delete_acl_policy(&assignment.signing_policy(kind))
                    .await
                    .unwrap();
            }
        }
        for region in [&assignments[0], &assignments[3]] {
            self.bao
                .disable_auth_mount(&region.approle_mount())
                .await
                .unwrap();
            self.bao
                .disable_auth_mount(&region.cert_mount())
                .await
                .unwrap();
            for kind in Kind::ALL {
                self.bao
                    .disable_pki_mount(&region.mount(kind))
                    .await
                    .unwrap();
            }
        }
    }
}

struct Credential {
    assignment: Assignment,
    assignment_id: String,
    instance: Uuid,
    instance_id: String,
    kind: Kind,
    provisioner: PkiAdmin,
    node: &'static str,
    sans: String,
    ca: CertificateDer<'static>,
    csr: String,
    key: PathBuf,
}

impl Credential {
    async fn prepare(
        live: &Live,
        assignment: &(Assignment, Uuid),
        kind: Kind,
        node: &'static str,
        label: &str,
    ) -> Self {
        let (assignment, id) = assignment;
        let instance = Uuid::new_v4();
        let provisioner = live.provisioner(assignment, node, instance, kind).await;
        let denied = provisioner
            .write_acl_policy(
                "outside-provisioning-scope",
                "path \"sys/mounts\" { capabilities = [\"read\"] }",
                -1,
            )
            .await;
        assert!(
            matches!(denied, Err(PkiAdminError::Response { status, .. }) if status.as_u16() == 403)
        );
        assignment
            .setup_signing_role(&live.bao, node, instance, kind, None)
            .await
            .unwrap();
        let ca = assignment
            .provision(&provisioner, node, instance, kind)
            .await
            .unwrap();
        let reused = assignment
            .provision(&provisioner, node, instance, kind)
            .await
            .unwrap();
        assert_eq!(ca, reused);
        let ca = CertificateDer::from_pem_slice(ca.as_bytes()).unwrap();
        assert_eq!(
            ca,
            CertificateDer::from_pem_slice(reused.as_bytes()).unwrap()
        );
        let (_, root) = parse_x509_certificate(ca.as_ref()).unwrap();
        assert!(root.is_ca());
        assert!(root.subject_alternative_name().unwrap().is_none());

        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, node);
        let key_pair = KeyPair::generate().unwrap();
        let csr = params.serialize_request(&key_pair).unwrap().pem().unwrap();
        let key = live.dir.path().join(format!("{label}.key"));
        fs::write(&key, key_pair.serialize_pem()).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        Self {
            assignment: assignment.clone(),
            assignment_id: id.to_string(),
            instance,
            instance_id: instance.to_string(),
            kind,
            provisioner,
            node,
            sans: format!("{},{node}", kind.marker()),
            ca,
            csr,
            key,
        }
    }

    async fn wrap(&self) -> WrappedSecretId {
        self.assignment
            .wrap(&self.provisioner, self.node, self.kind)
            .await
            .unwrap()
    }

    fn request(&self) -> AssignmentCsr<'_> {
        AssignmentCsr {
            csr: &self.csr,
            common_name: self.node,
            alt_names: &self.sans,
            serial_number: &self.assignment_id,
            user_ids: &self.instance_id,
            ttl: "72h",
        }
    }

    async fn sign(
        &self,
        client: &BaoClient,
        request: &AssignmentCsr<'_>,
    ) -> Result<IssuedCertificate, BaoError> {
        client
            .pki(&self.assignment.mount(self.kind))?
            .issue_assignment(&self.assignment.role(self.kind), request)
            .await
    }

    fn check_leaf(&self, certificate: &IssuedCertificate, live: &Live, label: &str) -> PathBuf {
        let path = live.dir.path().join(format!("{label}.pem"));
        fs::write(&path, &certificate.certificate).unwrap();
        assert_eq!(
            CertificateDer::from_pem_slice(certificate.issuing_ca.as_bytes()).unwrap(),
            self.ca
        );

        let leaf = CertificateDer::from_pem_slice(certificate.certificate.as_bytes()).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(self.ca.clone()).unwrap();
        WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .unwrap()
        .verify_client_cert(&leaf, &[], UnixTime::now())
        .unwrap();
        let identity = PeerIdentity::from_leaf(&leaf).expect("exact node CN and two DNS SANs");
        assert_eq!(identity.node_id(), self.node);
        assert_eq!(identity.kind().san(), self.kind.marker());
        let (_, leaf) = parse_x509_certificate(leaf.as_ref()).unwrap();
        assert!(leaf
            .subject()
            .iter_by_oid(&OID_X509_SERIALNUMBER)
            .map(|value| value.as_str().unwrap())
            .eq([self.assignment_id.as_str()]));
        assert!(leaf
            .subject()
            .iter_by_oid(&OID_USERID)
            .map(|value| value.as_str().unwrap())
            .eq([self.instance_id.as_str()]));
        path
    }
}

fn denied_login<T>(result: Result<T, BaoError>) {
    match result {
        Err(BaoError::PermissionDenied) => (),
        Err(BaoError::Http(status)) if status.as_u16() == 400 => (),
        Err(error) => panic!("unexpected OpenBao login error: {error}"),
        Ok(_) => panic!("OpenBao accepted a denied login"),
    }
}

async fn assert_single_use_secret(live: &Live, primary: &Credential) {
    #[derive(Deserialize)]
    struct SecretId {
        secret_id: SecretString,
        secret_id_num_uses: u64,
    }
    #[derive(Deserialize)]
    struct Unwrapped {
        data: SecretId,
    }

    let wrapped = primary.wrap().await;
    let transport = live.approle(
        primary,
        WrappedSecretId {
            role_id: wrapped.role_id.clone(),
            wrapping_token: wrapped.wrapping_token.clone(),
        },
        "single-use",
    );
    let unwrapped: Unwrapped = post_secret(
        &transport,
        &["sys", "wrapping", "unwrap"],
        Some(&wrapped.wrapping_token),
        &json!({}),
    )
    .await
    .unwrap();
    assert_eq!(unwrapped.data.secret_id_num_uses, 1);

    #[derive(serde::Serialize)]
    struct AppRoleLogin<'a> {
        role_id: &'a str,
        secret_id: &'a str,
    }

    let auth = AppRoleLogin {
        role_id: wrapped.role_id.expose_secret(),
        secret_id: unwrapped.data.secret_id.expose_secret(),
    };
    let mount = primary.assignment.approle_mount();
    let path = ["auth", &mount, "login"];
    post_secret::<serde::de::IgnoredAny>(&transport, &path, None, &auth)
        .await
        .unwrap();
    denied_login(post_secret::<serde::de::IgnoredAny>(&transport, &path, None, &auth).await);
}

async fn assert_wrong_cert_role(
    live: &Live,
    source: &Credential,
    leaf: &Path,
    target: &Credential,
) {
    let client = live.cert(source, leaf);
    let mount = target.assignment.cert_mount();
    denied_login(
        post_secret::<serde::de::IgnoredAny>(
            &client,
            &["auth", &mount, "login"],
            None,
            &json!({"name": target.assignment.role(target.kind)}),
        )
        .await,
    );
}

async fn assignment_signing(live: &Live, assignments: &[(Assignment, Uuid); 4]) {
    let fabric = Kind::FabricNode;
    let primary = Credential::prepare(live, &assignments[0], fabric, "node-one", "primary").await;
    let other = Credential::prepare(live, &assignments[1], fabric, "node-two", "other").await;
    let replacement =
        Credential::prepare(live, &assignments[2], fabric, "node-one", "replacement").await;
    let foreign = Credential::prepare(live, &assignments[3], fabric, "node-one", "foreign").await;
    let command =
        Credential::prepare(live, &assignments[0], Kind::Command, "node-one", "command").await;
    let meta = Credential::prepare(live, &assignments[0], Kind::MetaPeer, "node-one", "meta").await;
    let authorities = [&primary, &other, &replacement, &foreign, &command, &meta];
    for (i, credential) in authorities.iter().enumerate() {
        assert!(authorities[..i]
            .iter()
            .all(|earlier| earlier.ca != credential.ca));
    }
    assert_single_use_secret(live, &primary).await;

    let bootstrap = live.approle(&primary, primary.wrap().await, "bootstrap");
    let initial = primary.sign(&bootstrap, &primary.request()).await.unwrap();
    let leaf = primary.check_leaf(&initial, live, "primary");
    let renewal = live.cert(&primary, &leaf);
    let renewed = primary.sign(&renewal, &primary.request()).await.unwrap();
    primary.check_leaf(&renewed, live, "renewed");
    assert_ne!(initial.certificate, renewed.certificate);
    assert_issuer_name_independent(live, &primary, &bootstrap, &leaf).await;
    let outstanding = live.approle(&primary, primary.wrap().await, "outstanding");

    let other_client = live.approle(&other, other.wrap().await, "other");
    let other_leaf = other.check_leaf(
        &other.sign(&other_client, &other.request()).await.unwrap(),
        live,
        "other",
    );
    let command_client = live.approle(&command, command.wrap().await, "command");
    let command_leaf = command.check_leaf(
        &command
            .sign(&command_client, &command.request())
            .await
            .unwrap(),
        live,
        "command",
    );
    let meta_client = live.approle(&meta, meta.wrap().await, "meta");
    let meta_leaf = meta.check_leaf(
        &meta.sign(&meta_client, &meta.request()).await.unwrap(),
        live,
        "meta",
    );

    for client in [&bootstrap, &renewal] {
        for target in [&other, &foreign, &replacement, &command, &meta] {
            assert_eq!(
                target.sign(client, &target.request()).await.unwrap_err(),
                BaoError::PermissionDenied
            );
        }
        for request in [
            AssignmentCsr {
                common_name: "node-two",
                ..primary.request()
            },
            AssignmentCsr {
                alt_names: "cloudverve-fabric,node-one,node-two",
                ..primary.request()
            },
            AssignmentCsr {
                serial_number: &other.assignment_id,
                ..primary.request()
            },
        ] {
            assert_eq!(
                primary.sign(client, &request).await.unwrap_err(),
                BaoError::PermissionDenied
            );
        }
    }
    for (source, leaf) in [
        (&other, other_leaf),
        (&command, command_leaf),
        (&meta, meta_leaf),
    ] {
        assert_wrong_cert_role(live, source, &leaf, &primary).await;
    }
    for target in [&replacement, &foreign] {
        assert_wrong_cert_role(live, &primary, &leaf, target).await;
    }
    assert_eq!(
        meta.sign(&command_client, &meta.request())
            .await
            .unwrap_err(),
        BaoError::PermissionDenied
    );
    assert_eq!(
        command
            .sign(&meta_client, &command.request())
            .await
            .unwrap_err(),
        BaoError::PermissionDenied
    );

    primary.assignment.retire(&live.bao).await.unwrap();
    primary.assignment.retire(&live.bao).await.unwrap();
    for (credential, client) in [
        (&primary, &bootstrap),
        (&primary, &renewal),
        (&command, &command_client),
        (&meta, &meta_client),
    ] {
        assert_eq!(
            credential
                .sign(client, &credential.request())
                .await
                .unwrap_err(),
            BaoError::PermissionDenied
        );
    }
    denied_login(outstanding.login().await);
    assert_wrong_cert_role(live, &primary, &leaf, &primary).await;
    assert!(matches!(
        primary
            .assignment
            .provision(
                &primary.provisioner,
                primary.node,
                primary.instance,
                primary.kind
            )
            .await,
        Err(Error::AssignmentConflict)
    ));
    other.sign(&other_client, &other.request()).await.unwrap();
    let replacement_client = live.approle(&replacement, replacement.wrap().await, "replacement");
    replacement
        .sign(&replacement_client, &replacement.request())
        .await
        .unwrap();
}

async fn assert_issuer_name_independent(
    live: &Live,
    credential: &Credential,
    bootstrap: &BaoClient,
    leaf: &Path,
) {
    let (assignment, kind) = (&credential.assignment, credential.kind);
    let (mount, role) = (assignment.mount(kind), assignment.role(kind));
    let issuer_id = credential
        .provisioner
        .signing_role_issuer_ref(&mount, &role)
        .await
        .unwrap()
        .unwrap();
    Uuid::parse_str(&issuer_id).expect("signing role must reference the original issuer UUID");
    live.bao
        .rename_test_issuer(&mount, &issuer_id, "previous-display-name")
        .await
        .unwrap();
    let renamed = credential
        .sign(bootstrap, &credential.request())
        .await
        .unwrap();
    credential.check_leaf(&renamed, live, "after-rename");

    let replacement = live.bao.generate_root(&mount, &role).await.unwrap();
    assert_ne!(issuer_id, replacement.issuer_id);
    assert_ne!(
        credential.ca,
        CertificateDer::from_pem_slice(replacement.certificate.as_bytes()).unwrap()
    );
    let issuers = live.bao.issuers(&mount).await.unwrap();
    assert_eq!(
        issuers
            .iter()
            .find(|issuer| issuer.name == role)
            .unwrap()
            .issuer
            .issuer_id,
        replacement.issuer_id
    );
    let reassigned = credential
        .sign(bootstrap, &credential.request())
        .await
        .unwrap();
    credential.check_leaf(&reassigned, live, "after-name-reassignment");
    assert_scoped_role_writes_denied(credential, &issuer_id, &replacement.issuer_id).await;

    let (node, instance) = (credential.node, credential.instance);
    assert!(matches!(
        assignment
            .setup_signing_role(
                &live.bao,
                node,
                instance,
                kind,
                Some(Uuid::parse_str(&replacement.issuer_id).unwrap())
            )
            .await,
        Err(Error::IssuerConflict(_))
    ));
    assignment
        .setup_signing_role(&live.bao, node, instance, kind, None)
        .await
        .unwrap();
    let ca = assignment
        .provision(&credential.provisioner, node, instance, kind)
        .await
        .unwrap();
    assert_eq!(
        credential.ca,
        CertificateDer::from_pem_slice(ca.as_bytes()).unwrap()
    );
    let renewal = live.cert(credential, leaf);
    let renewed = credential
        .sign(&renewal, &credential.request())
        .await
        .unwrap();
    credential.check_leaf(&renewed, live, "renewed-after-reprovisioning");
}

async fn assert_scoped_role_writes_denied(
    credential: &Credential,
    issuer_id: &str,
    replacement_id: &str,
) {
    let mount = credential.assignment.mount(credential.kind);
    let role = credential.assignment.role(credential.kind);
    let fields = json!({
        "issuer_ref": issuer_id, "allowed_domains": [credential.node, credential.kind.marker()],
        "allow_bare_domains": true, "allow_localhost": false, "allow_ip_sans": false,
        "allow_wildcard_certificates": false, "enforce_hostnames": true,
        "allow_any_name": false, "allow_glob_domains": false, "allow_subdomains": false,
        "use_csr_common_name": false, "use_csr_sans": false, "require_cn": true,
        "allowed_serial_numbers": [credential.assignment_id], "allowed_user_ids": [credential.instance_id],
        "ou": ["node-agent"], "key_type": "ec", "key_bits": 256,
        "key_usage": ["DigitalSignature"], "ttl": "72h", "max_ttl": "72h",
    });
    for (field, value) in [
        ("issuer_ref", json!(issuer_id)),
        ("issuer_ref", json!(replacement_id)),
        ("issuer_ref", json!("default")),
        ("allowed_domains", json!("node-two,cloudverve-fabric")),
        ("allowed_uri_sans", json!("spiffe://region/node-two")),
        ("allowed_other_sans", json!("1.2.3.4;UTF8:node-two")),
        ("enforce_hostnames", json!(false)),
        ("allow_any_name", json!(true)),
        ("allow_wildcard_certificates", json!(true)),
        ("use_csr_sans", json!(true)),
        ("require_cn", json!(false)),
        ("issuer_ref", serde_json::Value::Null),
    ] {
        let mut changed = fields.as_object().unwrap().clone();
        if value.is_null() {
            changed.remove(field);
        } else {
            changed.insert(field.into(), value);
        }
        let denied = credential
            .provisioner
            .write_signing_role(&mount, &role, &changed)
            .await;
        assert!(
            matches!(denied, Err(PkiAdminError::Response { status, .. }) if status.as_u16() == 403),
            "provisioning token could change or remove {field}: {denied:?}",
        );
    }
}

#[tokio::test]
#[ignore = "Controller: requires an HTTPS OpenBao test server (BAO_ADDR, BAO_TOKEN, BAO_CACERT)"]
async fn openbao_assignment_issuance_renewal_and_retirement() {
    let _guard = LIVE_TESTS.lock().await;
    let live = Arc::new(Live::connect());
    let region = format!("pki-test-{}", Uuid::new_v4().simple());
    let remote = format!("{region}-other");
    let assignments = [&region, &region, &region, &remote].map(|region| {
        let id = Uuid::new_v4();
        (Assignment::new(region, id).unwrap(), id)
    });

    let test = tokio::spawn({
        let live = live.clone();
        let assignments = assignments.clone();
        async move { assignment_signing(&live, &assignments).await }
    })
    .await;
    live.cleanup(&assignments.map(|(assignment, _)| assignment))
        .await;
    test.unwrap();
}

#[tokio::test]
#[ignore = "Controller: requires an HTTPS OpenBao test server (BAO_ADDR, BAO_TOKEN, BAO_CACERT)"]
async fn openbao_provisioning_rejects_public_key_reuse_across_mounts() {
    let _guard = LIVE_TESTS.lock().await;
    let live = Arc::new(Live::connect());
    let assignment = Assignment::new(
        format!("pki-reuse-{}", Uuid::new_v4().simple()),
        Uuid::new_v4(),
    )
    .unwrap();
    let kind = Kind::FabricNode;
    let first = assignment.mount(kind);
    let second = assignment.mount(Kind::Command);
    let test = tokio::spawn({
        let (live, assignment) = (live.clone(), assignment.clone());
        let (first, second) = (first.clone(), second.clone());
        async move {
            let instance = Uuid::new_v4();
            let provisioner = live
                .provisioner(&assignment, "node-one", instance, kind)
                .await;
            let key = KeyPair::generate().unwrap();
            live.bao.ensure_pki_mount(&first).await.unwrap();
            import_test_issuer(&live, &first, "first-ca", &key).await;
            import_test_issuer(&live, &first, "rotated-ca", &key).await;
            assert_eq!(live.bao.issuers(&first).await.unwrap().len(), 2);
            assignment
                .setup_signing_role(&live.bao, "node-one", instance, kind, None)
                .await
                .unwrap();
            assignment
                .provision(&provisioner, "node-one", instance, kind)
                .await
                .unwrap();

            live.bao.ensure_pki_mount(&second).await.unwrap();
            import_test_issuer(&live, &second, "second-ca", &key).await;
            assignment
                .provision(&provisioner, "node-one", instance, kind)
                .await
        }
    })
    .await;
    live.bao.disable_pki_mount(&first).await.unwrap();
    live.bao.disable_pki_mount(&second).await.unwrap();
    live.bao
        .disable_auth_mount(&assignment.approle_mount())
        .await
        .unwrap();
    live.bao
        .disable_auth_mount(&assignment.cert_mount())
        .await
        .unwrap();
    for policy in [
        live.provisioner_policy_name(&assignment, kind),
        assignment.policy(),
        assignment.signing_policy(kind),
    ] {
        live.bao.delete_acl_policy(&policy).await.unwrap();
    }
    assert!(
        matches!(test.unwrap(), Err(Error::SharedIssuerKey { first: a, second: b })
        if (a.starts_with(&format!("{first}/issuer/")) && b.starts_with(&format!("{second}/issuer/")))
            || (a.starts_with(&format!("{second}/issuer/")) && b.starts_with(&format!("{first}/issuer/"))))
    );
}

async fn import_test_issuer(live: &Live, mount: &str, name: &str, key: &KeyPair) {
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, name);
    let certificate = params.self_signed(key).unwrap();
    let bundle = format!("{}\n{}", certificate.pem().trim_end(), key.serialize_pem());
    live.bao.import_test_issuer(mount, &bundle).await.unwrap();
}
