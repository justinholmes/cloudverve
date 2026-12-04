use std::{
    any::Any,
    collections::BTreeSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, OnceLock, Weak,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cv_fabric::{
    service::{
        AssignmentAuthorizer, AuthorizedService, IamServiceAuthorizer, IssuerKeys,
        RotatingServiceTokens, RpcTarget,
        ServiceAuthError::{self, Denied, InvalidCredentials, Unavailable},
        ServiceCaller, ServiceGrant, ServiceMethod, ServiceTokenManager, ServiceTrust,
        ServiceVerifier, VerifiedMetaDelegation,
    },
    CredentialKind,
};
use cv_iam::{
    ComponentKind, IamError, IamRepo, InstanceIdentity, Member, MetaAction, MetaGrant, Provenance,
    ServiceResource,
};
use cv_token::{MetaDelegation, RequestOrigin, SigningKeyProvider};
use sha2::{Digest, Sha256};
use tokio::time::Instant;
use tonic::Request;

use crate::{command::LeaseScope, epoch_millis, Compare, LeaseId, MetaStore, Op};

use super::{admin::AdminRequest, cluster_identity::ClusterDigest, Command};

#[derive(Default)]
pub(crate) struct ServiceSlot {
    required: bool,
    identity: OnceLock<Weak<MetaServiceIdentity>>,
    enabled: AtomicBool,
}

impl ServiceSlot {
    pub(crate) fn new(required: bool) -> Self {
        Self {
            required,
            ..Self::default()
        }
    }

    pub(crate) fn requires_service(&self) -> bool {
        self.required || self.configured()
    }

    pub(crate) fn set(&self, identity: &Arc<MetaServiceIdentity>) -> Result<(), ServiceAuthError> {
        self.identity
            .set(Arc::downgrade(identity))
            .map_err(|_| Unavailable)?;
        self.enabled.store(true, Ordering::Release);
        Ok(())
    }

    pub(crate) fn close(&self) {
        self.enabled.store(false, Ordering::Release);
    }

    pub(crate) fn configured(&self) -> bool {
        self.identity.get().is_some()
    }

    pub(crate) fn get(&self) -> Result<Arc<MetaServiceIdentity>, ServiceAuthError> {
        if !self.enabled.load(Ordering::Acquire) {
            return Err(Unavailable);
        }
        self.identity
            .get()
            .and_then(Weak::upgrade)
            .ok_or(Unavailable)
    }
}

/// Keeps verified MetaStore service routes and the distinct client identity enabled.
pub struct MetaServiceIdentity {
    verifier: ServiceVerifier,
    authority: Arc<MetaAuthority>,
    issuer: Arc<IssuerKeys>,
    pub(super) client: RotatingServiceTokens,
    signer: OnceLock<Arc<dyn SigningKeyProvider>>,
}

enum Action {
    Forward(Command),
    ReadIndex,
    Admin(AdminRequest),
}

pub(crate) struct MetaCall {
    pub(super) sender: u64,
    action: Action,
    delegation: Option<VerifiedMetaDelegation>,
}

impl MetaCall {
    pub(super) fn forward(
        sender: u64,
        command: Command,
        delegation: Option<VerifiedMetaDelegation>,
    ) -> Self {
        Self {
            sender,
            action: Action::Forward(command),
            delegation,
        }
    }

    pub(crate) fn read_index(sender: u64) -> Self {
        Self {
            sender,
            action: Action::ReadIndex,
            delegation: None,
        }
    }

    pub(super) fn admin(sender: u64, request: AdminRequest) -> Self {
        Self {
            sender,
            action: Action::Admin(request),
            delegation: None,
        }
    }

    pub(super) fn into_admin(self) -> Option<AdminRequest> {
        match self.action {
            Action::Admin(admin) => Some(admin),
            _ => None,
        }
    }

    fn action(&self) -> (MetaAction, &'static str) {
        match &self.action {
            Action::Forward(_) => (MetaAction::Forward, "Forward"),
            Action::ReadIndex => (MetaAction::ReadIndex, "ReadIndex"),
            Action::Admin(request) => request.action(),
        }
    }
}

struct MetaAuthority {
    store: Arc<dyn MetaStore>,
    iam: IamRepo<dyn MetaStore>,
    cluster: ClusterDigest,
    recipient: String,
    region: String,
}

impl MetaAuthority {
    async fn registration_grant(
        &self,
        identity: &InstanceIdentity,
        call: &MetaCall,
        sender: u64,
        relay: bool,
    ) -> Result<(MetaGrant, ForwardScope), ServiceAuthError> {
        if identity.trust.component == ComponentKind::Registry
            && identity.trust.region != self.region
        {
            return Err(Denied);
        }
        let registration = self
            .iam
            .system_assignment(&identity.assignment_id)
            .await
            .map_err(|error| {
                if matches!(error, IamError::Unauthenticated) {
                    InvalidCredentials
                } else {
                    Unavailable
                }
            })?;
        let action = call.action().0;
        for grant in registration.instance.meta_grants {
            if grant.cluster != self.cluster
                || grant.sender != sender
                || grant.relay != relay
                || grant.action != action
            {
                continue;
            }
            let mut scope = ForwardScope::default();
            match &call.action {
                Action::Admin(request) if !request.covered_by(&grant.members) => continue,
                Action::Forward(command) if !scope.check(command, &grant, identity) => continue,
                _ => {}
            }
            return Ok((grant, scope));
        }
        Err(Denied)
    }
    async fn active_assignment(
        &self,
        identity: &InstanceIdentity,
    ) -> Result<Compare, ServiceAuthError> {
        let retired = format!(
            "node-assignments-retired/{}/{}",
            identity.trust.region, identity.assignment_id
        )
        .into_bytes();
        if self
            .store
            .get(&retired)
            .await
            .map_err(|_| Unavailable)?
            .is_some()
        {
            return Err(InvalidCredentials);
        }
        Ok(Compare::Missing(retired))
    }

    async fn origin(
        &self,
        caller: &ServiceCaller,
        call: &MetaCall,
        proof: &VerifiedMetaDelegation,
        verifier: &ServiceVerifier,
    ) -> Result<OriginAuthority, ServiceAuthError> {
        let claims = proof.claims();
        let Action::Forward(command) = &call.action else {
            return Err(Denied);
        };
        let digest: [u8; 32] =
            Sha256::digest(postcard::to_stdvec(command).map_err(|_| Denied)?).into();
        if claims.forwarding_assignment != caller.instance().assignment_id
            || claims.recipient_assignment != self.recipient
            || claims.command_sha256 != digest
            || claims.cluster != self.cluster
        {
            return Err(Denied);
        }
        if claims.request_origin.is_some() {
            if claims.origin_sender != call.sender
                || claims.origin_assignment != caller.instance().assignment_id
            {
                return Err(Denied);
            }
            let mut compares = verifier.authorize_meta_origin(proof).await?;
            let principal = claims.origin_principal().ok_or(Denied)?;
            let scope = super::origin_scope::authorize(
                self.store.as_ref(),
                claims.request_origin.as_ref().ok_or(Denied)?,
                &principal,
                command,
                &mut compares,
                &self.region,
            )
            .await?;
            return Ok(OriginAuthority {
                grant: None,
                registry: false,
                compares,
                lease_keys: Some(scope),
                member: None,
                owner: format!(
                    "principal/{:x}",
                    Sha256::digest(claims.origin_principal().ok_or(Denied)?.stable_identity())
                ),
            });
        }
        let origin = self
            .iam
            .system_assignment(&claims.origin_assignment)
            .await
            .map_err(iam_error)?;
        let identity = &origin.instance.identity;
        let direct = MetaCall::forward(claims.origin_sender, command.clone(), None);
        let (grant, scope) = self
            .registration_grant(identity, &direct, claims.origin_sender, false)
            .await?;
        let mut method = ServiceMethod {
            rpc: "Forward",
            component: identity.trust.component,
            credential: CredentialKind::Node,
            audience: ServiceResource::Meta,
            grant: ServiceGrant::MetaRegistration,
        };
        let mut compares = verifier
            .authorize_meta_component(
                proof,
                identity,
                method,
                RpcTarget::MetaCluster(&self.cluster),
                &direct,
            )
            .await?;
        if identity.trust.component == ComponentKind::Registry {
            for permission in scope.registry_permissions() {
                method.grant = ServiceGrant::Iam(permission.parse().expect("registry grant"));
                compares.extend(
                    verifier
                        .authorize_meta_component(
                            proof,
                            identity,
                            method,
                            RpcTarget::system(None),
                            &direct,
                        )
                        .await?,
                );
            }
        }
        Ok(OriginAuthority {
            grant: Some(grant),
            lease_keys: None,
            registry: identity.trust.component == ComponentKind::Registry,
            compares,
            member: Some((claims.origin_sender, identity.node_id.clone())),
            owner: claims.origin_assignment.clone(),
        })
    }
}

struct OriginAuthority {
    grant: Option<MetaGrant>,
    lease_keys: Option<Vec<Vec<u8>>>,
    compares: Vec<Compare>,
    member: Option<(u64, String)>,
    owner: String,
    registry: bool,
}

#[async_trait::async_trait]
impl AssignmentAuthorizer for MetaAuthority {
    async fn authorize(
        &self,
        caller: &ServiceCaller,
        _: ServiceMethod,
        _: RpcTarget<'_>,
        decoded: &(dyn Any + Sync),
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        let call = (decoded as &dyn Any)
            .downcast_ref::<MetaCall>()
            .ok_or(Denied)?;
        self.registration_grant(
            caller.instance(),
            call,
            call.sender,
            call.delegation.is_some(),
        )
        .await?;
        Ok(vec![self.active_assignment(caller.instance()).await?])
    }
}

fn iam_error(error: IamError) -> ServiceAuthError {
    match error {
        IamError::Unauthenticated | IamError::InvalidArgument(_) => Denied,
        _ => Unavailable,
    }
}

impl MetaServiceIdentity {
    pub(crate) fn new(
        store: Arc<dyn MetaStore>,
        cluster: ClusterDigest,
        recipient: String,
        region: String,
        trust: Arc<ServiceTrust>,
        issuer: Arc<IssuerKeys>,
        client: Arc<ServiceTokenManager>,
    ) -> Self {
        let authority = Arc::new(MetaAuthority {
            iam: IamRepo::from_shared(store.clone()),
            store,
            cluster,
            recipient,
            region,
        });
        let verifier = ServiceVerifier::new(
            trust,
            issuer.clone(),
            Arc::new(IamServiceAuthorizer::new(
                authority.iam.clone(),
                authority.clone(),
            )),
        );
        Self {
            verifier,
            authority,
            issuer,
            client: RotatingServiceTokens::new(client),
            signer: OnceLock::new(),
        }
    }

    pub(crate) fn verify_destination(
        &self,
        cluster: ClusterDigest,
        assignment: &str,
    ) -> Result<(), ServiceAuthError> {
        if self.authority.cluster == cluster && self.authority.recipient == assignment {
            Ok(())
        } else {
            Err(Denied)
        }
    }

    pub(crate) fn with_client(
        &self,
        client: Arc<ServiceTokenManager>,
    ) -> Result<Self, ServiceAuthError> {
        let identity = Self {
            verifier: self.verifier.clone(),
            authority: self.authority.clone(),
            issuer: self.issuer.clone(),
            client: RotatingServiceTokens::new(client),
            signer: OnceLock::new(),
        };
        if let Some(signer) = self.signer.get() {
            identity.configure_delegation_signer(signer.clone())?;
        }
        Ok(identity)
    }

    pub fn configure_delegation_signer(
        &self,
        keys: Arc<dyn SigningKeyProvider>,
    ) -> Result<(), ServiceAuthError> {
        self.signer.set(keys).map_err(|_| Unavailable)
    }

    pub(super) async fn sign_forward(
        &self,
        sender: u64,
        recipient_assignment: String,
        command: &Command,
        tokens: &ServiceTokenManager,
        local: bool,
    ) -> Result<Option<String>, ServiceAuthError> {
        let Some(signer) = self.signer.get() else {
            return Ok(None);
        };
        let request = cv_iam::forward_origin();
        if local && request.is_none() {
            return Ok(None);
        }
        let instance = self
            .verifier
            .identify_credential(tokens.credential(), CredentialKind::Node)?;
        let claims = tokens.verified_claims(ServiceResource::Meta).await?;
        let (principal, uid, credential_epoch, request_origin) = if let Some(origin) = request {
            if origin.grants.is_empty() {
                return Err(Denied);
            }
            let (principal, uid) = match origin.principal.member() {
                Member::ServiceAccount {
                    account,
                    uid: Some(uid),
                } => (format!("sa:{account}"), uid.clone()),
                member => (member.to_string(), String::new()),
            };
            let federated_issuer = match origin.principal.provenance() {
                Provenance::Native => None,
                Provenance::Federated { issuer } => Some(issuer.clone()),
            };
            (
                principal,
                uid,
                origin.principal.credential_epoch(),
                Some(RequestOrigin {
                    groups: origin.principal.groups().to_vec(),
                    federated_issuer,
                    grants: origin.grants,
                    services: origin.services,
                }),
            )
        } else {
            (
                claims.sub,
                claims.cv_uid.ok_or(InvalidCredentials)?,
                claims.cv_epoch.ok_or(InvalidCredentials)?,
                None,
            )
        };
        let issued_at = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Unavailable)?
                .as_secs(),
        )
        .map_err(|_| Unavailable)?;
        let proof = MetaDelegation {
            issuer: self.issuer.issuer().into(),
            principal,
            uid,
            credential_epoch,
            request_origin,
            origin_assignment: instance.assignment_id.clone(),
            origin_sender: sender,
            forwarding_assignment: instance.assignment_id,
            recipient_assignment,
            cluster: self.authority.cluster,
            command_sha256: Sha256::digest(postcard::to_stdvec(command).map_err(|_| Denied)?)
                .into(),
            issued_at,
            expires_at: (issued_at + 30).min(claims.exp),
        };
        proof
            .mint(signer.as_ref())
            .map(Some)
            .map_err(|_| Unavailable)
    }

    pub fn watch_client_files(
        &self,
        cert: std::path::PathBuf,
        key: std::path::PathBuf,
    ) -> Result<(), ServiceAuthError> {
        self.client.watch_files(cert, key)
    }

    pub(super) async fn check_credentials<T>(
        &self,
        request: &Request<T>,
    ) -> Result<(), ServiceAuthError> {
        self.verifier
            .verify_credentials(request, CredentialKind::Node, ServiceResource::Meta)
            .await
    }

    pub(super) async fn delegation<T>(
        &self,
        request: &Request<T>,
    ) -> Result<Option<VerifiedMetaDelegation>, ServiceAuthError> {
        let mut values = request.metadata().get_all("cv-delegation").into_iter();
        let Some(token) = values.next() else {
            return Ok(None);
        };
        if values.next().is_some() {
            return Err(InvalidCredentials);
        }
        Ok(Some(
            self.verifier
                .verify_meta_delegation(token.to_str().map_err(|_| InvalidCredentials)?)
                .await?,
        ))
    }

    pub(super) async fn authorize(
        &self,
        request: &Request<MetaCall>,
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let component = self
            .verifier
            .identify_peer(request, CredentialKind::Node)?
            .trust
            .component;
        let (_, rpc) = request.get_ref().action();
        let mut method = ServiceMethod {
            rpc,
            component,
            credential: CredentialKind::Node,
            audience: ServiceResource::Meta,
            grant: ServiceGrant::MetaRegistration,
        };
        let mut evidence = self
            .verifier
            .authorize(
                request,
                method,
                RpcTarget::MetaCluster(&self.authority.cluster),
            )
            .await?;
        if component == ComponentKind::Registry {
            let call = request.get_ref();
            let (_, scope) = self
                .authority
                .registration_grant(
                    evidence.caller().instance(),
                    call,
                    call.sender,
                    call.delegation.is_some(),
                )
                .await?;
            for permission in scope.registry_permissions() {
                method.grant =
                    ServiceGrant::Iam(permission.parse().expect("registered registry permission"));
                let policy = self
                    .verifier
                    .authorize(request, method, RpcTarget::system(None))
                    .await?;
                evidence.intersect(policy);
            }
        }
        Ok(evidence)
    }

    pub(super) async fn local_forward_call(
        &self,
        sender: u64,
        command: Command,
    ) -> Result<MetaCall, ServiceAuthError> {
        let tokens = self.client.current().await?;
        let proof = self
            .sign_forward(
                sender,
                self.authority.recipient.clone(),
                &command,
                &tokens,
                true,
            )
            .await?;
        let delegation = match proof {
            Some(token) => Some(self.verifier.verify_meta_delegation(&token).await?),
            None => None,
        };
        Ok(MetaCall::forward(sender, command, delegation))
    }

    pub(crate) async fn authorize_local(
        &self,
        call: &MetaCall,
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let tokens = self.client.current().await?;
        let instance = self
            .verifier
            .identify_credential(tokens.credential(), CredentialKind::Node)?;
        let (_, rpc) = call.action();
        let mut method = ServiceMethod {
            rpc,
            component: instance.trust.component,
            credential: CredentialKind::Node,
            audience: ServiceResource::Meta,
            grant: ServiceGrant::MetaRegistration,
        };
        let mut evidence = self
            .verifier
            .authorize_in_process(
                &tokens,
                method,
                RpcTarget::MetaCluster(&self.authority.cluster),
                call,
            )
            .await?;
        if instance.trust.component == ComponentKind::Registry {
            let (_, scope) = self
                .authority
                .registration_grant(&instance, call, call.sender, call.delegation.is_some())
                .await?;
            for permission in scope.registry_permissions() {
                method.grant =
                    ServiceGrant::Iam(permission.parse().expect("registered registry permission"));
                let policy = self
                    .verifier
                    .authorize_in_process(&tokens, method, RpcTarget::system(None), call)
                    .await?;
                evidence.intersect(policy);
            }
        }
        Ok(evidence)
    }

    pub(super) async fn fence_forward(
        &self,
        evidence: &AuthorizedService,
        request: MetaCall,
    ) -> Result<Command, ForwardError> {
        let identity = evidence.caller().instance();
        let (grant, scope) = self
            .authority
            .registration_grant(
                identity,
                &request,
                request.sender,
                request.delegation.is_some(),
            )
            .await?;
        let remaining = evidence
            .valid_until()
            .checked_duration_since(Instant::now())
            .ok_or(Unavailable)?;
        let mut expires_ms = epoch_millis(SystemTime::now() + remaining);
        let mut compares = evidence.compares().to_vec();
        let mut policies = vec![grant];
        let mut members = vec![(request.sender, identity.node_id.clone())];
        let mut registry = identity.trust.component == ComponentKind::Registry;
        let mut origin_lease_keys = None;
        let owner_id = if let Some(delegation) = &request.delegation {
            let origin = self
                .authority
                .origin(evidence.caller(), &request, delegation, &self.verifier)
                .await?;
            registry |= origin.registry;
            compares.extend(origin.compares);
            members.extend(origin.member);
            policies.extend(origin.grant);
            origin_lease_keys = origin.lease_keys;
            let expiry_s =
                u64::try_from(delegation.claims().expires_at).map_err(|_| InvalidCredentials)?;
            expires_ms = expires_ms.min(epoch_millis(UNIX_EPOCH + Duration::from_secs(expiry_s)));
            origin.owner
        } else {
            identity.assignment_id.clone()
        };
        // Each replica of the same regional Registry manages live sessions.
        // The session row and its revision fence the bound lease operations.
        let regional_owner;
        let owner_id = if registry {
            regional_owner = format!("registry/{}", self.authority.region);
            &regional_owner
        } else {
            &owner_id
        };
        let Action::Forward(mut command) = request.action else {
            return Err(Denied.into());
        };
        let unbound = if registry {
            let fences = super::registry_scope::fences(
                self.authority.store.as_ref(),
                &self.authority.region,
                &mut command,
            )
            .await?;
            compares.extend(fences.compares);
            fences.unbound
        } else {
            compares.extend(
                super::registry_scope::protect_registration(
                    self.authority.store.as_ref(),
                    &command,
                )
                .await?,
            );
            false
        };
        let owner = |lease| lease_owner(owner_id, lease);
        let tenant_keys = origin_lease_keys.map(|mut keys| {
            keys.retain(|key| {
                policies.iter().all(|grant| {
                    grant
                        .key_prefixes
                        .iter()
                        .any(|prefix| key.starts_with(prefix.as_bytes()))
                })
            });
            keys
        });
        let mut lease_scopes = Vec::new();
        for id in scope.leases {
            let key = owner(id);
            if let Some(keys) = &tenant_keys {
                lease_scopes.push(LeaseScope {
                    id,
                    owner: key,
                    prefixes: keys.clone(),
                });
            } else {
                for grant in &policies {
                    let prefixes = if unbound {
                        Vec::new()
                    } else {
                        grant
                            .key_prefixes
                            .iter()
                            .map(|prefix| prefix.as_bytes().to_vec())
                            .collect()
                    };
                    lease_scopes.push(LeaseScope {
                        id,
                        owner: key.clone(),
                        prefixes,
                    });
                }
            }
        }
        let lease_owner = scope.grant_lease.map(|id| (id, owner(id)));
        Ok(Command::Authorized {
            command: Box::new(command),
            compares,
            members,
            expires_ms,
            as_of_ms: 0,
            lease_scopes,
            lease_owner,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum ForwardError {
    Authorization(ServiceAuthError),
    ReRegistrationRequired,
}

impl From<ServiceAuthError> for ForwardError {
    fn from(error: ServiceAuthError) -> Self {
        Self::Authorization(error)
    }
}

pub(super) fn lease_owner(assignment: &str, id: LeaseId) -> Vec<u8> {
    format!("/meta/lease-owners/{assignment}/{id}").into_bytes()
}

#[derive(Default)]
struct ForwardScope {
    writes: bool,
    leases: BTreeSet<LeaseId>,
    grant_lease: Option<LeaseId>,
}

impl ForwardScope {
    fn registry_permissions(&self) -> Vec<&'static str> {
        let mut permissions = Vec::new();
        if self.writes {
            permissions.push("system:registries.write");
        }
        if !self.leases.is_empty() || self.grant_lease.is_some() {
            permissions.push("system:registries.manage-leases");
        }
        permissions
    }

    fn check(&mut self, command: &Command, grant: &MetaGrant, identity: &InstanceIdentity) -> bool {
        let key = |key: &[u8]| {
            // Lease ownership is assigned only by the state machine.
            !key.starts_with(b"/meta/")
                && grant
                    .key_prefixes
                    .iter()
                    .any(|prefix| key.starts_with(prefix.as_bytes()))
        };
        let comparison = |compare: &Compare| {
            compare_in_scope(compare, &key)
                || (identity.trust.component == ComponentKind::Registry
                    && registry_precondition(compare, &key))
        };
        let allowed = match command {
            Command::Put {
                key: target, lease, ..
            } => {
                self.writes = true;
                self.leases.extend(lease);
                key(target)
            }
            Command::Delete { key: target } => {
                self.writes = true;
                key(target)
            }
            Command::Txn {
                compares,
                success,
                failure,
            }
            | Command::TimedTxn {
                compares,
                success,
                failure,
                ..
            } => {
                self.writes = true;
                compares.iter().all(comparison)
                    && success.iter().chain(failure).all(|op| match op {
                        Op::Put {
                            key: target, lease, ..
                        } => {
                            self.leases.extend(lease);
                            key(target)
                        }
                        Op::Delete { key: target } => key(target),
                        Op::DeletePrefix { prefix } => {
                            !b"/meta/".starts_with(prefix) && key(prefix)
                        }
                    })
            }
            Command::LeaseGrant { id, .. } => {
                self.grant_lease = Some(*id);
                true
            }
            Command::LeaseKeepalive { id, .. } | Command::LeaseRevoke { id } => {
                self.leases.insert(*id);
                true
            }
            Command::LeaseKeepaliveIf { id, compare, .. } => {
                self.leases.insert(*id);
                comparison(compare)
            }
            _ => false,
        };
        allowed
            && (grant.manage_leases || (self.leases.is_empty() && self.grant_lease.is_none()))
            && (identity.trust.component != ComponentKind::Registry
                || valid_registry_forward_grant(grant, &identity.trust.region))
    }
}

/// Checks the Registry namespace limits used by Forward and service cutover.
pub fn valid_registry_forward_grant(grant: &MetaGrant, region: &str) -> bool {
    let retired = format!("node-assignments-retired/{region}/");
    grant.key_prefixes.iter().all(|prefix| {
        prefix.starts_with("nodes/")
            || prefix.starts_with("node-registrations/")
            || prefix.starts_with(&retired)
    })
}

fn compare_in_scope(compare: &Compare, key: &impl Fn(&[u8]) -> bool) -> bool {
    match compare {
        Compare::BeforeDeadline(_) => true,
        Compare::Exists(target)
        | Compare::Missing(target)
        | Compare::ModRevision(target, _)
        | Compare::Value(target, _) => key(target),
        Compare::All(compares) => compares
            .iter()
            .all(|compare| !matches!(compare, Compare::All(_)) && compare_in_scope(compare, key)),
    }
}

fn registry_precondition(compare: &Compare, scoped: &impl Fn(&[u8]) -> bool) -> bool {
    match compare {
        Compare::Value(key, value) => key == b"/iam/epoch" && value.len() == 8,
        Compare::Missing(key) | Compare::ModRevision(key, _) => {
            [b"/iam/".as_slice(), b"pki/node-revocations/"]
                .iter()
                .any(|prefix| key.starts_with(prefix))
        }
        Compare::All(compares) => compares.iter().all(|compare| {
            !matches!(compare, Compare::All(_))
                && (compare_in_scope(compare, scoped) || registry_precondition(compare, scoped))
        }),
        _ => false,
    }
}
