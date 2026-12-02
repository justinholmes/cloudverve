//! OpenBao enrollment and retirement for operator-assigned regional nodes.

use std::collections::BTreeMap;

use cv_bao::{
    pki_admin::{AuthMount, Issuer, NamedIssuer, PkiAdmin, PkiAdminError, WrappedSecretId},
    BaoClient, BaoError,
};
use rustls::pki_types::{pem::PemObject, CertificateDer};
use serde_json::json;
use uuid::Uuid;

const LEAF_TTL: &str = "72h";

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum Kind {
    FabricNode,
    Registry,
    MetaClient,
    MetaPeer,
    Command,
}

impl Kind {
    pub const ALL: [Self; 5] = [
        Self::FabricNode,
        Self::Registry,
        Self::MetaClient,
        Self::MetaPeer,
        Self::Command,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::FabricNode => "fabric-node",
            Self::Registry => "registry",
            Self::MetaClient => "meta-client",
            Self::MetaPeer => "meta-peer",
            Self::Command => "command",
        }
    }

    pub fn marker(self) -> &'static str {
        match self {
            Self::MetaPeer => cv_fabric::META_NAME,
            Self::Command => cv_fabric::COMMAND_NAME,
            _ => cv_fabric::FABRIC_NAME,
        }
    }

    fn component(self) -> &'static str {
        match self {
            Self::FabricNode => "node-agent",
            Self::Command => "control",
            _ => self.name(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid region or assignment UUID")]
    InvalidAssignment,
    #[error("invalid node ID or instance UUID")]
    InvalidIdentity,
    #[error("the assignment is retired or belongs to a different node")]
    AssignmentConflict,
    #[error("the signing role already belongs to a different instance")]
    InstanceConflict,
    #[error("OpenBao signing role {0} is missing; run node-pki setup-signing-role")]
    MissingSigningRole(String),
    #[error("OpenBao signing role {0} has a mutable issuer reference; run node-pki setup-signing-role with the trusted --issuer-id")]
    UnpinnedSigningRole(String),
    #[error("OpenBao signing role {0} is already pinned to a different issuer UUID")]
    IssuerConflict(String),
    #[error("--issuer-id requires an existing OpenBao signing role")]
    IssuerWithoutRole,
    #[error("OpenBao issuer UUID {issuer_id} was not found in {mount}")]
    MissingIssuer { mount: String, issuer_id: String },
    #[error("invalid OpenBao issuer certificate in {0}")]
    InvalidIssuer(String),
    #[error("OpenBao issuer public key is shared by {first} and {second}")]
    SharedIssuerKey { first: String, second: String },
    #[error(transparent)]
    OpenBao(#[from] PkiAdminError),
}

#[derive(Clone)]
pub struct Assignment {
    region: String,
    id: Uuid,
}

impl Assignment {
    pub fn new(region: impl Into<String>, id: Uuid) -> Result<Self, Error> {
        let region = region.into();
        if !cv_iam::resource::valid_id(&region) || id.is_nil() {
            return Err(Error::InvalidAssignment);
        }
        Ok(Self { region, id })
    }

    pub fn mount(&self, kind: Kind) -> String {
        format!("cv-{}-{}", self.region, kind.name())
    }

    pub fn role(&self, kind: Kind) -> String {
        format!("{}-{}", kind.name(), self.id)
    }

    pub fn approle_mount(&self) -> String {
        format!("cv-{}-approle", self.region)
    }

    pub fn cert_mount(&self) -> String {
        format!("cv-{}-cert", self.region)
    }

    pub fn policy(&self) -> String {
        format!("cv-node-{}-{}", self.region, self.id)
    }

    pub fn signing_policy(&self, kind: Kind) -> String {
        format!("cv-sign-{}-{}", self.region, self.role(kind))
    }

    fn signing_path(&self, kind: Kind) -> String {
        format!("{}/sign/{}", self.mount(kind), self.role(kind))
    }

    fn retired_policy(&self) -> String {
        let mut policy = deny("auth/token/renew-self");
        for kind in Kind::ALL {
            policy.push_str(&deny(&self.signing_path(kind)));
        }
        policy
    }

    pub fn provisioning_policy(
        &self,
        node: &str,
        instance: Uuid,
        kind: Kind,
    ) -> Result<String, Error> {
        let signing = self.signing_acl(node, instance, kind)?;
        let mut policy = include_str!("../openbao-node-provisioning.hcl").to_owned();
        for (placeholder, value) in [
            ("@mount@", self.mount(kind)),
            ("@approle@", self.approle_mount()),
            ("@cert@", self.cert_mount()),
            ("@role@", self.role(kind)),
            ("@assignment-policy@", self.policy()),
            ("@signing-policy@", self.signing_policy(kind)),
            ("@assignment-acl@", json!(active_policy(node)).to_string()),
            ("@signing-acl@", json!(signing).to_string()),
        ] {
            policy = policy.replace(placeholder, &value);
        }
        Ok(policy)
    }

    pub async fn is_fenced(&self, bao: &BaoClient) -> Result<bool, BaoError> {
        match bao.acl_policy(&self.policy()).await {
            Ok(policy) => {
                Ok(policy.cas_required
                    && policy.policy.trim_end() == self.retired_policy().trim_end())
            }
            Err(BaoError::NotFound) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Operator-only setup. An existing UUID pin is preserved on retries.
    pub async fn setup_signing_role(
        &self,
        bao: &PkiAdmin,
        node: &str,
        instance: Uuid,
        kind: Kind,
        issuer_id: Option<Uuid>,
    ) -> Result<(), Error> {
        self.claim_enrollment(bao, node, instance, kind).await?;
        let mount = self.mount(kind);
        let role = self.role(kind);
        bao.ensure_pki_mount(&mount).await?;
        let existing = bao.signing_role_issuer_ref(&mount, &role).await?;
        let requested = issuer_id.map(|id| id.to_string());
        let issuer_id = match existing {
            Some(id) if cv_iam::resource::valid_uuid(&id) => {
                if requested.is_some_and(|requested| requested != id) {
                    return Err(Error::IssuerConflict(role));
                }
                Some(id)
            }
            Some(_) => Some(requested.ok_or_else(|| Error::UnpinnedSigningRole(role.clone()))?),
            None if requested.is_some() => return Err(Error::IssuerWithoutRole),
            None => None,
        };
        let issuer = match issuer_id {
            Some(id) => checked_issuer_by_id(bao, &mount, &id).await?,
            None => match checked_issuer(bao, &mount, |issuer| issuer.name == role).await? {
                Some(issuer) => issuer,
                None => {
                    let issuer = bao.generate_root(&mount, &role).await?;
                    checked_issuer_by_id(bao, &mount, &issuer.issuer_id).await?
                }
            },
        };
        bao.write_signing_role(
            &mount,
            &role,
            &json!({
                "issuer_ref": issuer.issuer_id, "allowed_domains": [node, kind.marker()],
                "allow_bare_domains": true, "allow_localhost": false, "allow_ip_sans": false,
                "allow_wildcard_certificates": false, "enforce_hostnames": true,
                "allow_any_name": false, "allow_glob_domains": false, "allow_subdomains": false,
                "use_csr_common_name": false, "use_csr_sans": false, "require_cn": true,
                "allowed_serial_numbers": [self.id], "allowed_user_ids": [instance],
                "ou": [kind.component()], "key_type": "ec", "key_bits": 256,
                "key_usage": ["DigitalSignature"], "ttl": LEAF_TTL, "max_ttl": LEAF_TTL,
            }),
        )
        .await?;
        self.claim_active(bao, node).await
    }

    pub async fn provision(
        &self,
        bao: &PkiAdmin,
        node: &str,
        instance: Uuid,
        kind: Kind,
    ) -> Result<String, Error> {
        let name = self.claim_enrollment(bao, node, instance, kind).await?;
        let mount = self.mount(kind);
        let role = self.role(kind);
        let issuer_ref = bao
            .signing_role_issuer_ref(&mount, &role)
            .await?
            .ok_or_else(|| Error::MissingSigningRole(role.clone()))?;
        if !cv_iam::resource::valid_uuid(&issuer_ref) {
            return Err(Error::UnpinnedSigningRole(role));
        }
        let issuer = checked_issuer_by_id(bao, &mount, &issuer_ref).await?;
        let approle = self.approle_mount();
        let cert = self.cert_mount();
        let component = kind.component();
        bao.ensure_auth_mount(&approle, AuthMount::AppRole).await?;
        bao.ensure_auth_mount(&cert, AuthMount::Cert).await?;

        let policies = format!("{},{name}", self.policy());
        bao.write_auth_role(
            &approle,
            AuthMount::AppRole,
            &role,
            &json!({
                "token_policies": policies, "token_no_default_policy": true,
                "bind_secret_id": true, "secret_id_num_uses": 1, "secret_id_ttl": "10m",
                "token_ttl": "5m", "token_explicit_max_ttl": "5m",
            }),
        )
        .await?;
        bao.write_auth_role(&cert, AuthMount::Cert, &role, &json!({
            "token_policies": policies, "token_no_default_policy": true, "certificate": issuer.certificate,
            "allowed_common_names": [node], "allowed_dns_sans": [node],
            "allowed_organizational_units": [component], "token_ttl": "1h", "token_max_ttl": "8h",
        })).await?;
        self.claim_active(bao, node).await?;
        Ok(issuer.certificate)
    }

    pub async fn wrap(
        &self,
        bao: &PkiAdmin,
        node: &str,
        kind: Kind,
    ) -> Result<WrappedSecretId, Error> {
        if !cv_fabric::valid_node_id(node) {
            return Err(Error::InvalidIdentity);
        }
        self.claim_active(bao, node).await?;
        let wrapped = bao
            .wrap_secret_id(&self.approle_mount(), &self.role(kind))
            .await?;
        self.claim_active(bao, node).await?;
        Ok(wrapped)
    }

    pub async fn retire(&self, bao: &PkiAdmin) -> Result<(), Error> {
        let name = self.policy();
        let policy = self.retired_policy();
        let current = bao.acl_policy(&name).await?;
        if current
            .as_ref()
            .is_none_or(|current| !current.cas_required || current.policy != policy)
        {
            bao.write_acl_policy(
                &name,
                &policy,
                current.map_or(-1, |current| current.version),
            )
            .await?;
        }
        for kind in Kind::ALL {
            let role = self.role(kind);
            bao.delete_auth_role(&self.approle_mount(), AuthMount::AppRole, &role)
                .await?;
            bao.delete_auth_role(&self.cert_mount(), AuthMount::Cert, &role)
                .await?;
            bao.delete_signing_role(&self.mount(kind), &role).await?;
        }
        Ok(())
    }

    async fn claim_active(&self, bao: &PkiAdmin, node: &str) -> Result<(), Error> {
        claim_policy(
            bao,
            &self.policy(),
            &active_policy(node),
            Error::AssignmentConflict,
        )
        .await
    }

    async fn claim_enrollment(
        &self,
        bao: &PkiAdmin,
        node: &str,
        instance: Uuid,
        kind: Kind,
    ) -> Result<String, Error> {
        let acl = self.signing_acl(node, instance, kind)?;
        self.claim_active(bao, node).await?;
        let name = self.signing_policy(kind);
        claim_policy(bao, &name, &acl, Error::InstanceConflict).await?;
        Ok(name)
    }

    fn signing_acl(&self, node: &str, instance: Uuid, kind: Kind) -> Result<String, Error> {
        if !cv_fabric::valid_node_id(node) || instance.is_nil() {
            return Err(Error::InvalidIdentity);
        }
        Ok(signing_acl(
            &self.signing_path(kind),
            node,
            &format!("{},{node}", kind.marker()),
            &self.id.to_string(),
            &instance.to_string(),
        ))
    }
}

async fn checked_issuer_by_id(bao: &PkiAdmin, mount: &str, id: &str) -> Result<Issuer, Error> {
    checked_issuer(bao, mount, |issuer| issuer.issuer.issuer_id == id)
        .await?
        .ok_or_else(|| Error::MissingIssuer {
            mount: mount.into(),
            issuer_id: id.into(),
        })
}

async fn checked_issuer(
    bao: &PkiAdmin,
    requested_mount: &str,
    matches: impl Fn(&NamedIssuer) -> bool,
) -> Result<Option<Issuer>, Error> {
    let mut keys = BTreeMap::new();
    let mut selected = None;
    for mount in bao
        .pki_mounts()
        .await?
        .into_iter()
        .filter(|mount| is_credential_mount(mount))
    {
        for named in bao.issuers(&mount).await? {
            let source = format!("{mount}/issuer/{}", named.issuer.issuer_id);
            let invalid = || Error::InvalidIssuer(source.clone());
            let cert = CertificateDer::from_pem_slice(named.issuer.certificate.as_bytes())
                .map_err(|_| invalid())?;
            let (remaining, cert) =
                x509_parser::parse_x509_certificate(cert.as_ref()).map_err(|_| invalid())?;
            if !remaining.is_empty() || !cert.is_ca() {
                return Err(invalid());
            }
            let key = cert.public_key().subject_public_key.data.to_vec();
            let (first_mount, first_source) = keys
                .entry(key)
                .or_insert_with(|| (mount.clone(), source.clone()));
            if first_mount != &mount {
                return Err(Error::SharedIssuerKey {
                    first: first_source.clone(),
                    second: source,
                });
            }
            if mount == requested_mount && matches(&named) {
                selected = Some(named.issuer);
            }
        }
    }
    Ok(selected)
}

fn is_credential_mount(mount: &str) -> bool {
    mount.strip_prefix("cv-").is_some_and(|mount| {
        Kind::ALL.into_iter().any(|kind| {
            mount
                .strip_suffix(kind.name())
                .and_then(|region| region.strip_suffix('-'))
                .is_some_and(cv_iam::resource::valid_id)
        })
    })
}

fn active_policy(node: &str) -> String {
    format!("# cloudverve node {node}\n{}", deny("auth/token/create"))
}

async fn claim_policy(
    bao: &PkiAdmin,
    name: &str,
    expected: &str,
    conflict: Error,
) -> Result<(), Error> {
    match bao.acl_policy(name).await? {
        Some(current) if current.cas_required && current.policy == expected => Ok(()),
        Some(_) => Err(conflict),
        None => {
            // A concurrent retirement uses the same create-only compare.
            bao.write_acl_policy(name, expected, -1).await?;
            Ok(())
        }
    }
}

fn deny(path: &str) -> String {
    format!("path \"{path}\" {{ capabilities = [\"deny\"] }}\n")
}

fn signing_acl(path: &str, node: &str, sans: &str, assignment: &str, instance: &str) -> String {
    format!(
        r#"path "{path}" {{
  capabilities = ["update"]
  required_parameters = ["csr", "common_name", "alt_names", "serial_number", "user_ids", "ttl"]
  allowed_parameters = {{
    csr = []
    common_name = ["{node}"]
    alt_names = ["{sans}"]
    serial_number = ["{assignment}"]
    user_ids = ["{instance}"]
    ttl = ["{LEAF_TTL}"]
  }}
}}
path "auth/token/renew-self" {{ capabilities = ["update"] }}
"#
    )
}
