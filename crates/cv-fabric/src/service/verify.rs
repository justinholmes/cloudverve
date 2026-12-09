use std::{any::Any, collections::HashMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use cv_iam::{
    AuthorizationContext, ComponentKind, IamError, IamRepo, InstanceIdentity, Member, Permission,
    Principal, Provenance, ResourceKind, ResourceName, ServiceResource, SYSTEM_PROJECT,
};
use cv_meta_core::{Compare, MetaStore, Revision, WatchStream};
use futures::{FutureExt, StreamExt};
use tokio::{sync::Mutex, time::Instant};
use tonic::Request;

use super::{
    IssuerKeys,
    ServiceAuthError::{self, Denied, InvalidCredentials, Unavailable},
    ServiceTrust,
};
use crate::{peer_certificates, CredentialKind};

const POLICY_MAX_AGE: Duration = Duration::from_secs(30);
const MAX_POLICY_ENTRIES: usize = 1024;
const MAX_POLICY_READ_ATTEMPTS: usize = 3;

/// The source of the grant required by a decoded action.
#[derive(Clone, Copy, Debug)]
pub enum ServiceGrant {
    Iam(Permission),
    /// The explicit registration grant for the decoded MetaStore action and cluster.
    MetaRegistration,
}

/// The credential and grant required by one decoded RPC or action.
#[derive(Clone, Copy, Debug)]
pub struct ServiceMethod {
    /// The exact application RPC or decoded action supplied by the handler.
    pub rpc: &'static str,
    pub audience: ServiceResource,
    pub credential: CredentialKind,
    pub component: ComponentKind,
    pub grant: ServiceGrant,
}

impl ServiceMethod {
    fn requires_command_decision(self) -> bool {
        self.audience == ServiceResource::NodeAgent
            || self.credential == CredentialKind::Command
            || matches!(self.grant, ServiceGrant::Iam(permission) if matches!(
                permission.as_str(), "system:commands.ping" | "system:commands.describe"
            ))
    }
}

fn own_node(permission: Permission) -> bool {
    matches!(
        permission.as_str(),
        "system:nodes.register"
            | "system:nodes.renew"
            | "system:nodes.publish-inventory"
            | "system:nodes.report-event"
            | "system:commands.authorize"
    )
}

/// A region-qualified node and its current assignment.
#[derive(Clone, Copy, Debug)]
pub struct NodeTarget<'a> {
    pub region: &'a str,
    pub node_id: &'a str,
    pub assignment_id: &'a str,
}

/// The authorization target supplied by the handler after decoding.
#[derive(Clone, Copy, Debug)]
pub enum RpcTarget<'a> {
    Iam {
        resource: ResourceName<'a>,
        node: Option<NodeTarget<'a>>,
    },
    MetaCluster(&'a [u8; 32]),
}

impl<'a> RpcTarget<'a> {
    pub fn system(node: Option<NodeTarget<'a>>) -> Self {
        Self::Iam {
            resource: ResourceName::parse("projects/cv-system").expect("valid system project"),
            node,
        }
    }

    fn check(
        self,
        method: ServiceMethod,
        instance: &InstanceIdentity,
    ) -> Result<(), ServiceAuthError> {
        if method.rpc.is_empty() {
            return Err(Denied);
        }
        let (permission, resource, node) = match (method.grant, self) {
            (ServiceGrant::Iam(permission), Self::Iam { resource, node }) => {
                (permission, resource, node)
            }
            (ServiceGrant::MetaRegistration, Self::MetaCluster(_))
                if method.audience == ServiceResource::Meta
                    && (instance.trust.component == ComponentKind::MetaClient
                        || (instance.trust.component == ComponentKind::Registry
                            && matches!(method.rpc, "Forward" | "ReadIndex"))) =>
            {
                return Ok(());
            }
            _ => return Err(Denied),
        };
        if permission.as_str().starts_with("system:")
            && (resource.kind() != ResourceKind::Project
                || resource.project() != Some(SYSTEM_PROJECT))
        {
            return Err(Denied);
        }
        if method.audience == ServiceResource::Control
            && !matches!(
                (instance.trust.component, method.rpc, permission.as_str()),
                (
                    ComponentKind::Control | ComponentKind::Kms | ComponentKind::Secrets,
                    "AuthorizeIam",
                    "system:permissions.authorize"
                ) | (
                    ComponentKind::StorageWorker,
                    "FenceForRecovery" | "StopAttachment",
                    "system:commands.execute-storage"
                ) | (
                    ComponentKind::Secrets,
                    "CheckCmek",
                    "system:envelopes.check-cmek"
                ) | (ComponentKind::Secrets, "NewDek", "system:envelopes.new-dek")
                    | (ComponentKind::Secrets, "Unwrap", "system:envelopes.unwrap")
            )
        {
            return Err(Denied);
        }
        if method.requires_command_decision()
            && (node.is_none()
                || method.audience != ServiceResource::NodeAgent
                || method.credential != CredentialKind::Command
                || !matches!(
                    instance.trust.component,
                    ComponentKind::Control | ComponentKind::StorageWorker
                ))
        {
            return Err(Denied);
        }
        if method.audience == ServiceResource::NodeAgent
            && !matches!(
                (method.rpc, permission.as_str()),
                ("Ping" | "PingStream", "system:commands.ping")
                    | ("Describe", "system:commands.describe")
            )
            && (matches!(method.rpc, "Ping" | "PingStream" | "Describe")
                || matches!(
                    permission.as_str(),
                    "system:commands.ping" | "system:commands.describe"
                ))
        {
            return Err(Denied);
        }
        if own_node(permission)
            && !node.is_some_and(|target| {
                instance.trust.component == ComponentKind::NodeAgent
                    && instance.trust.region == target.region
                    && instance.node_id == target.node_id
                    && instance.assignment_id == target.assignment_id
            })
        {
            return Err(Denied);
        }
        Ok(())
    }
}

/// Signature- and TLS-verified claims submitted to an authoritative state provider.
#[derive(Clone, Debug)]
pub struct ServiceCaller {
    instance: InstanceIdentity,
    principal: Principal,
    issuer: String,
}

impl ServiceCaller {
    pub fn instance(&self) -> &InstanceIdentity {
        &self.instance
    }

    pub fn principal(&self) -> &Principal {
        &self.principal
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }
}

/// Identity and scope of one registry command authorization query.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommandQuery {
    pub caller_assignment: String,
    pub principal: String,
    pub uid: String,
    pub credential_epoch: u64,
    pub method: &'static str,
    pub target_region: String,
    pub target_node: String,
    pub target_assignment: String,
}

impl CommandQuery {
    /// Derive the registry query from a verified caller and decoded scope.
    pub fn for_call(
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
    ) -> Result<Option<Self>, ServiceAuthError> {
        if !method.requires_command_decision() {
            return Ok(None);
        }
        let RpcTarget::Iam {
            node: Some(node), ..
        } = target
        else {
            return Err(Denied);
        };
        let Member::ServiceAccount {
            account,
            uid: Some(uid),
        } = caller.principal.member()
        else {
            return Err(InvalidCredentials);
        };
        Ok(Some(Self {
            caller_assignment: caller.instance.assignment_id.clone(),
            principal: format!("sa:{account}"),
            uid: uid.clone(),
            credential_epoch: caller.principal.credential_epoch(),
            method: method.rpc,
            target_region: node.region.into(),
            target_node: node.node_id.into(),
            target_assignment: node.assignment_id.into(),
        }))
    }
}

/// A registry response bound to the original query, observation deadline and revision.
#[derive(Clone)]
pub struct RegistryCommandDecision {
    pub query: CommandQuery,
    pub allowed: bool,
    pub valid_until: Instant,
    pub revision: Revision,
    pub compares: Vec<Compare>,
}

/// Supplies the registry's decision for the exact command query. The provider
/// checks the control role and the receiving agent's live eligibility, and
/// preserves the authoritative deadline and revision when reusing a decision.
#[async_trait]
pub trait RegistryCommandAuthorizer: Send + Sync {
    async fn authorize_command(
        &self,
        query: &CommandQuery,
    ) -> Result<RegistryCommandDecision, ServiceAuthError>;
}

/// Authorizes the exact decoded action against current authoritative state.
/// Verify registration, assignment, account UID and epoch, and the requested
/// grant and target. Return the authorization and assignment commit comparisons.
/// Attach the registry decision for agent commands with `with_registry_command`.
#[async_trait]
pub trait ServiceAuthorizer: Send + Sync {
    /// Re-evaluates a verified request origin against current IAM state.
    async fn authorize_meta_origin(
        &self,
        _: &VerifiedMetaDelegation,
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        Err(Denied)
    }

    async fn authorize(
        &self,
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        decoded: &(dyn Any + Sync),
    ) -> Result<AuthorizationDecision, ServiceAuthError>;
}

/// Checks the caller's active assignment and method-specific target conditions
/// (for example the current registration generation or regional registry scope).
/// Check the explicit cluster/action grant when the method uses
/// `ServiceGrant::MetaRegistration`. The decoded body carries its affected targets.
/// Always called for RPCs using the IAM policy cache. Return the assignment
/// comparisons required to fence mutations at commit.
#[async_trait]
pub trait AssignmentAuthorizer: Send + Sync {
    async fn authorize(
        &self,
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        decoded: &(dyn Any + Sync),
    ) -> Result<Vec<Compare>, ServiceAuthError>;
}

#[derive(Eq, Hash, PartialEq)]
struct PolicyKey {
    assignment: String,
    principal: String,
    credential_epoch: u64,
    permission: Permission,
    rpc: &'static str,
    audience: &'static str,
    target: String,
}

#[derive(Clone)]
struct PolicyDecision {
    observed: Instant,
    granted: bool,
    fences: Vec<Compare>,
}

#[derive(Default)]
struct PolicyCache {
    epoch: Option<Compare>,
    generation: u64,
    watch: Option<WatchStream>,
    entries: HashMap<PolicyKey, PolicyDecision>,
}

impl PolicyCache {
    fn invalidate(&mut self) {
        self.entries.clear();
        self.generation = self.generation.wrapping_add(1);
    }

    fn poll_watch(&mut self) {
        // Watch failure or closure discards all decisions even at the same IAM epoch.
        while let Some(event) = self
            .watch
            .as_mut()
            .and_then(|watch| watch.next().now_or_never())
        {
            self.invalidate();
            if !matches!(event, Some(Ok(_))) {
                self.watch = None;
            }
        }
    }
}

/// IAM-backed authorization for services with local authoritative state.
/// Supply leader-local IAM state where the RPC itself participates in quorum
/// reads. Registration and account (including the credential epoch) are read
/// on every RPC, independently of cached IAM policy.
pub struct IamServiceAuthorizer<S: MetaStore + ?Sized> {
    iam: IamRepo<S>,
    assignments: Arc<dyn AssignmentAuthorizer>,
    commands: Option<Arc<dyn RegistryCommandAuthorizer>>,
    policy: Mutex<PolicyCache>,
}

impl<S: MetaStore + ?Sized> IamServiceAuthorizer<S> {
    pub fn new(iam: IamRepo<S>, assignments: Arc<dyn AssignmentAuthorizer>) -> Self {
        Self {
            iam,
            assignments,
            commands: None,
            policy: Mutex::default(),
        }
    }

    pub fn with_registry_commands(mut self, commands: Arc<dyn RegistryCommandAuthorizer>) -> Self {
        self.commands = Some(commands);
        self
    }

    async fn check_policy(
        &self,
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        epoch: &Compare,
    ) -> Result<PolicyDecision, ServiceAuthError> {
        let (ServiceGrant::Iam(permission), RpcTarget::Iam { resource, node }) =
            (method.grant, target)
        else {
            return Err(Denied);
        };
        let key = PolicyKey {
            assignment: caller.instance.assignment_id.clone(),
            principal: caller.principal.stable_identity(),
            credential_epoch: caller.principal.credential_epoch(),
            permission,
            rpc: method.rpc,
            audience: method.audience.audience(),
            target: resource.as_str().into(),
        };
        let context = if permission.as_str() == "system:commands.authorize" {
            let target = node.ok_or(Denied)?;
            AuthorizationContext::AuthorizeCommand {
                caller: &caller.instance,
                target_region: target.region,
                target_node: target.node_id,
                target_assignment_id: target.assignment_id,
            }
        } else {
            AuthorizationContext::None
        };
        for _ in 0..MAX_POLICY_READ_ATTEMPTS {
            let generation = {
                let mut cache = self.policy.lock().await;
                if cache.epoch.as_ref() != Some(epoch) {
                    cache.invalidate();
                    cache.epoch = Some(epoch.clone());
                }
                cache.poll_watch();
                if cache.watch.is_none() {
                    // A fresh policy read can still serve this call without a watch.
                    cache.watch = self.iam.watch_authorization().await.ok();
                }
                if let Some(decision) = cache
                    .entries
                    .get(&key)
                    .filter(|entry| entry.observed.elapsed() < POLICY_MAX_AGE)
                {
                    return Ok(decision.clone());
                }
                cache.generation
            };
            let observed = Instant::now();
            let (grants, fences) = self
                .iam
                .authorize(&caller.principal, resource, &[permission.as_str()], context)
                .await
                .map_err(iam_error)?;
            if !fences.contains(epoch) {
                return Err(Unavailable);
            }
            let decision = PolicyDecision {
                observed,
                granted: grants.contains(permission.as_str()),
                fences,
            };
            let mut cache = self.policy.lock().await;
            cache.poll_watch();
            if cache.generation != generation {
                continue;
            }
            if cache.watch.is_some() {
                if cache.entries.len() >= MAX_POLICY_ENTRIES {
                    cache
                        .entries
                        .retain(|_, entry| entry.observed.elapsed() < POLICY_MAX_AGE);
                    if cache.entries.len() >= MAX_POLICY_ENTRIES {
                        cache.entries.clear();
                    }
                }
                cache.entries.insert(key, decision.clone());
            }
            return Ok(decision);
        }
        Err(Unavailable)
    }
}

#[async_trait]
impl<S: MetaStore + ?Sized> ServiceAuthorizer for IamServiceAuthorizer<S> {
    async fn authorize_meta_origin(
        &self,
        proof: &VerifiedMetaDelegation,
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        let claims = proof.claims();
        let request = claims.request_origin.as_ref().ok_or(Denied)?;
        let principal = claims.origin_principal().ok_or(Denied)?;
        let epoch = self
            .iam
            .authorization_precondition()
            .await
            .map_err(iam_error)?;
        let mut compares = vec![epoch.clone()];
        for grant in &request.grants {
            if grant.iam_epoch != epoch {
                return Err(Denied);
            }
            let target = ResourceName::parse(&grant.resource).map_err(|_| Denied)?;
            let (allowed, fences) = if let Some(role) = &grant.direct_role {
                if !grant.permissions.is_empty() {
                    return Err(Denied);
                }
                self.iam
                    .authorize_direct_role(&principal, target, role)
                    .await
                    .map_err(iam_error)?
            } else {
                let wanted = grant
                    .permissions
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                let (granted, fences) = self
                    .iam
                    .authorize(&principal, target, &wanted, AuthorizationContext::None)
                    .await
                    .map_err(iam_error)?;
                (
                    !wanted.is_empty()
                        && wanted
                            .iter()
                            .all(|permission| granted.contains(*permission)),
                    fences,
                )
            };
            if !allowed || !fences.contains(&epoch) {
                return Err(Denied);
            }
            for fence in fences {
                if !compares.contains(&fence) {
                    compares.push(fence);
                }
            }
        }
        for service in &request.services {
            let (rpc, permission) = match (service.rpc.as_str(), service.permission.as_str()) {
                ("AuthorizeIam", "system:permissions.authorize") => {
                    ("AuthorizeIam", "system:permissions.authorize")
                }
                ("CheckCmek", "system:envelopes.check-cmek") => {
                    ("CheckCmek", "system:envelopes.check-cmek")
                }
                ("NewDek", "system:envelopes.new-dek") => ("NewDek", "system:envelopes.new-dek"),
                ("Unwrap", "system:envelopes.unwrap") => ("Unwrap", "system:envelopes.unwrap"),
                _ => return Err(Denied),
            };
            let method = ServiceMethod {
                rpc,
                component: service.instance.trust.component,
                credential: CredentialKind::Node,
                audience: ServiceResource::Control,
                grant: ServiceGrant::Iam(permission.parse().map_err(|_| Denied)?),
            };
            let target = RpcTarget::system(None);
            target.check(method, &service.instance)?;
            let (principal, mut fences) = self
                .iam
                .authenticate_system_assignment(
                    &service.instance,
                    ServiceResource::Control,
                    &claims.issuer,
                )
                .await
                .map_err(iam_error)?;
            let (grants, policy) = self
                .iam
                .authorize(
                    &principal,
                    ResourceName::parse("projects/cv-system").expect("valid system project"),
                    &[permission],
                    AuthorizationContext::None,
                )
                .await
                .map_err(iam_error)?;
            if !grants.contains(permission) || !fences.contains(&epoch) || !policy.contains(&epoch)
            {
                return Err(Denied);
            }
            let envelope_permission = match rpc {
                "CheckCmek" => Some("secrets:secrets.create"),
                "NewDek" => Some("secrets:versions.add"),
                "Unwrap" => Some("secrets:versions.access"),
                _ => None,
            };
            match (&service.envelope, envelope_permission) {
                (Some((resource, key)), Some(required)) => {
                    let resource = ResourceName::parse(resource).map_err(|_| Denied)?;
                    let project = resource.project().ok_or(Denied)?;
                    if !matches!(
                        resource.kind(),
                        ResourceKind::Secret | ResourceKind::SecretVersion
                    ) || !request.grants.iter().any(|grant| {
                        grant
                            .permissions
                            .iter()
                            .any(|permission| permission == required)
                            && (resource.as_str() == grant.resource
                                || resource
                                    .as_str()
                                    .strip_prefix(&grant.resource)
                                    .is_some_and(|suffix| suffix.starts_with('/')))
                    }) {
                        return Err(Denied);
                    }
                    let target = ResourceName::parse(key).ok().filter(|key| {
                        matches!(key.kind(), ResourceKind::Key | ResourceKind::KeyVersion)
                    });
                    if let Some(target) = target {
                        let key = if target.kind() == ResourceKind::KeyVersion {
                            target.as_str().rsplit_once("/versions/").ok_or(Denied)?.0
                        } else {
                            target.as_str()
                        };
                        let key = ResourceName::parse(key).map_err(|_| Denied)?;
                        let platform = format!("projects/{project}/regions/global/kms/key-rings/platform-managed/keys/envelope");
                        if key.as_str() != platform {
                            let agent = Principal::new(
                                Member::ServiceAgent {
                                    project: project.into(),
                                    service: "secrets".into(),
                                },
                                vec![],
                                Provenance::Native,
                            )
                            .map_err(|_| Denied)?;
                            let (allowed, key_fences) = self
                                .iam
                                .authorize_direct_role(&agent, key, "kms.key-user")
                                .await
                                .map_err(iam_error)?;
                            if !allowed || !key_fences.contains(&epoch) {
                                return Err(Denied);
                            }
                            fences.extend(key_fences);
                        }
                    } else if rpc != "NewDek" || key != project {
                        return Err(Denied);
                    }
                }
                (None, None) => {}
                _ => return Err(Denied),
            }
            fences.extend(policy);
            fences.push(Compare::Missing(
                format!(
                    "node-assignments-retired/{}/{}",
                    service.instance.trust.region, service.instance.assignment_id
                )
                .into_bytes(),
            ));
            for fence in fences {
                if !compares.contains(&fence) {
                    compares.push(fence);
                }
            }
        }
        Ok(compares)
    }

    async fn authorize(
        &self,
        caller: &ServiceCaller,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        decoded: &(dyn Any + Sync),
    ) -> Result<AuthorizationDecision, ServiceAuthError> {
        target.check(method, caller.instance())?;
        let observed = Instant::now();
        let epoch = self
            .iam
            .authorization_precondition()
            .await
            .map_err(iam_error)?;
        let (principal, mut fences) = self
            .iam
            .authenticate_system_assignment(&caller.instance, method.audience, caller.issuer())
            .await
            .map_err(iam_error)?;
        if principal.member() != caller.principal.member()
            || principal.credential_epoch() != caller.principal.credential_epoch()
        {
            return Err(InvalidCredentials);
        }
        if !fences.contains(&epoch) {
            return Err(Unavailable);
        }
        fences.extend(
            self.assignments
                .authorize(caller, method, target, decoded)
                .await?,
        );
        let mut valid_until = observed + POLICY_MAX_AGE;
        if matches!(method.grant, ServiceGrant::Iam(_)) {
            let policy = self.check_policy(caller, method, target, &epoch).await?;
            valid_until = valid_until.min(policy.observed + POLICY_MAX_AGE);
            if !policy.granted {
                return Err(Denied);
            }
            for fence in policy.fences {
                if !fences.contains(&fence) {
                    fences.push(fence);
                }
            }
        }
        if self
            .iam
            .authorization_precondition()
            .await
            .map_err(iam_error)?
            != epoch
        {
            return Err(Unavailable);
        }
        let mut decision = AuthorizationDecision::allow_until(valid_until, fences)?;
        if let Some(query) = CommandQuery::for_call(caller, method, target)? {
            let registry = self.commands.as_ref().ok_or(Unavailable)?;
            decision = decision.with_registry_command(registry.authorize_command(&query).await?);
            decision.valid_until = decision.command_deadline(Some(&query))?;
            // The registry call may have overlapped a local IAM revision change.
            if self
                .iam
                .authorization_precondition()
                .await
                .map_err(iam_error)?
                != epoch
            {
                return Err(Unavailable);
            }
        }
        Ok(decision)
    }
}

fn iam_error(error: IamError) -> ServiceAuthError {
    match error {
        IamError::Unauthenticated | IamError::InvalidArgument(_) => InvalidCredentials,
        _ => Unavailable,
    }
}

/// A decision from authoritative state. Set the deadline from the authoritative
/// observation (or the expiry carried by a registry command decision).
pub struct AuthorizationDecision {
    valid_until: Instant,
    compares: Vec<Compare>,
    command: Option<RegistryCommandDecision>,
}

impl AuthorizationDecision {
    pub fn allow_until(
        valid_until: Instant,
        compares: Vec<Compare>,
    ) -> Result<Self, ServiceAuthError> {
        let remaining = valid_until.saturating_duration_since(Instant::now());
        if remaining.is_zero() || remaining > POLICY_MAX_AGE {
            return Err(Unavailable);
        }
        Ok(Self {
            valid_until,
            compares,
            command: None,
        })
    }
    pub fn with_registry_command(mut self, command: RegistryCommandDecision) -> Self {
        self.command = Some(command);
        self
    }

    fn command_deadline(&self, query: Option<&CommandQuery>) -> Result<Instant, ServiceAuthError> {
        let Some(query) = query else {
            return Ok(self.valid_until);
        };
        let command = self.command.as_ref().ok_or(Unavailable)?;
        if !command.allowed || command.query != *query {
            return Err(Denied);
        }
        let remaining = command
            .valid_until
            .saturating_duration_since(Instant::now());
        if remaining.is_zero() || remaining > POLICY_MAX_AGE {
            return Err(Unavailable);
        }
        Ok(self.valid_until.min(command.valid_until))
    }
}

/// Evidence for the authorized call. Commit mutations with every comparison
/// supplied here. If a comparison changes, repeat authorization before retrying.
#[derive(Clone, Debug)]
pub struct AuthorizedService {
    caller: ServiceCaller,
    valid_until: Instant,
    compares: Vec<Compare>,
    command_revision: Option<Revision>,
}

impl AuthorizedService {
    pub fn intersect(&mut self, other: Self) {
        self.valid_until = self.valid_until.min(other.valid_until);
        for compare in other.compares {
            if !self.compares.contains(&compare) {
                self.compares.push(compare);
            }
        }
    }

    pub fn caller(&self) -> &ServiceCaller {
        &self.caller
    }

    pub fn valid_until(&self) -> Instant {
        self.valid_until
    }

    pub fn command_revision(&self) -> Option<Revision> {
        self.command_revision
    }

    pub fn compares(&self) -> &[Compare] {
        &self.compares
    }

    /// Fence an in-process mutation against the expiry of its service evidence.
    pub fn commit_fences(&self) -> Result<Vec<Compare>, ServiceAuthError> {
        let remaining = self
            .valid_until
            .checked_duration_since(Instant::now())
            .ok_or(Unavailable)?;
        let mut fences = self.compares.clone();
        fences.push(Compare::BeforeDeadline(cv_meta_core::epoch_millis(
            std::time::SystemTime::now() + remaining,
        )));
        Ok(fences)
    }
}

/// An issuer-authenticated Forward delegation. The recipient must check the
/// caller assignment, recipient, cluster and decoded command digest.
pub struct VerifiedMetaDelegation(cv_token::MetaDelegation);

impl VerifiedMetaDelegation {
    pub fn claims(&self) -> &cv_token::MetaDelegation {
        &self.0
    }
}

/// Per-call middleware for decoded tonic requests. A method or stream message
/// supplies its explicit target after decoding and before performing any work.
#[derive(Clone)]
pub struct ServiceVerifier {
    trust: Arc<ServiceTrust>,
    issuer: Arc<IssuerKeys>,
    authorizer: Arc<dyn ServiceAuthorizer>,
}

impl ServiceVerifier {
    pub fn new(
        trust: Arc<ServiceTrust>,
        issuer: Arc<IssuerKeys>,
        authorizer: Arc<dyn ServiceAuthorizer>,
    ) -> Self {
        Self {
            trust,
            issuer,
            authorizer,
        }
    }

    pub async fn verify_meta_delegation(
        &self,
        token: &str,
    ) -> Result<VerifiedMetaDelegation, ServiceAuthError> {
        self.issuer
            .verify_meta_delegation(token)
            .await
            .map(VerifiedMetaDelegation)
    }

    pub async fn authorize_meta_origin(
        &self,
        proof: &VerifiedMetaDelegation,
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        if proof.claims().issuer != self.issuer.issuer() {
            return Err(InvalidCredentials);
        }
        self.authorizer.authorize_meta_origin(proof).await
    }

    pub async fn authorize_meta_component<T: Any + Sync>(
        &self,
        proof: &VerifiedMetaDelegation,
        instance: &InstanceIdentity,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        decoded: &T,
    ) -> Result<Vec<Compare>, ServiceAuthError> {
        let claims = proof.claims();
        if claims.request_origin.is_some()
            || claims.origin_assignment != instance.assignment_id
            || claims.issuer != self.issuer.issuer()
            || method.component != instance.trust.component
            || method.audience != ServiceResource::Meta
            || method.rpc != "Forward"
        {
            return Err(Denied);
        }
        let caller = ServiceCaller {
            instance: instance.clone(),
            principal: claims.origin_principal().ok_or(Denied)?,
            issuer: claims.issuer.clone(),
        };
        target.check(method, instance)?;
        let decision = self
            .authorizer
            .authorize(&caller, method, target, decoded)
            .await?;
        if decision.valid_until <= Instant::now() {
            return Err(Unavailable);
        }
        Ok(decision.compares)
    }

    pub fn identify_credential(
        &self,
        credential: &super::ServiceCredential,
        kind: CredentialKind,
    ) -> Result<InstanceIdentity, ServiceAuthError> {
        self.trust
            .identify(credential.leaf(), kind)
            .ok_or(InvalidCredentials)
    }

    pub fn identify_peer<T>(
        &self,
        request: &Request<T>,
        kind: CredentialKind,
    ) -> Result<InstanceIdentity, ServiceAuthError> {
        let chain = peer_certificates(request).ok_or(InvalidCredentials)?;
        self.trust
            .identify(chain.first().ok_or(InvalidCredentials)?, kind)
            .ok_or(InvalidCredentials)
    }

    /// Verify the transport identity and access token before decoding an application payload.
    pub async fn verify_credentials<T>(
        &self,
        request: &Request<T>,
        kind: CredentialKind,
        audience: ServiceResource,
    ) -> Result<(), ServiceAuthError> {
        let chain = peer_certificates(request).ok_or(InvalidCredentials)?;
        let leaf = chain.first().ok_or(InvalidCredentials)?;
        let instance = self.trust.identify(leaf, kind).ok_or(InvalidCredentials)?;
        self.issuer
            .verify(bearer(request)?, audience, &instance.node_id, leaf)
            .await?;
        Ok(())
    }

    pub async fn authorize<T: Any + Sync>(
        &self,
        request: &Request<T>,
        method: ServiceMethod,
        target: RpcTarget<'_>,
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let chain = peer_certificates(request).ok_or(InvalidCredentials)?;
        let leaf = chain.first().ok_or(InvalidCredentials)?;
        self.authorize_leaf(leaf, bearer(request)?, method, target, request.get_ref())
            .await
    }

    /// Authorize a call whose transport evidence was retained from a tonic request.
    pub async fn authorize_bound(
        &self,
        peer: &crate::transport::BoundPeer,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        decoded: &(dyn Any + Sync),
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let leaf = peer.chain().first().ok_or(InvalidCredentials)?;
        let token = peer
            .bearer_token()
            .filter(|token| valid_bearer_token(token))
            .ok_or(InvalidCredentials)?;
        self.authorize_leaf(leaf, token, method, target, decoded)
            .await
    }

    /// Authorize an in-process call using the same pinned key and token as a
    /// fabric client. A request cannot supply its own local credential context.
    pub async fn authorize_in_process<T: Any + Sync>(
        &self,
        tokens: &super::ServiceTokenManager,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        decoded: &T,
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let (credential, value) = tokens.local_credentials(method.audience).await?;
        let token = value
            .to_str()
            .map_err(|_| InvalidCredentials)?
            .strip_prefix("Bearer ")
            .ok_or(InvalidCredentials)?;
        self.authorize_leaf(credential.leaf(), token, method, target, decoded)
            .await
    }

    async fn authorize_leaf(
        &self,
        leaf: &rustls::pki_types::CertificateDer<'_>,
        token: &str,
        method: ServiceMethod,
        target: RpcTarget<'_>,
        decoded: &(dyn Any + Sync),
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let instance = self
            .trust
            .identify(leaf, method.credential)
            .ok_or(InvalidCredentials)?;
        let command_component = |component| {
            matches!(
                component,
                ComponentKind::Control | ComponentKind::StorageWorker
            )
        };
        let component_mismatch = instance.trust.component != method.component;
        if component_mismatch
            && !(method.credential == CredentialKind::Command
                && command_component(instance.trust.component)
                && command_component(method.component))
        {
            return Err(InvalidCredentials);
        }
        let claims = self
            .issuer
            .verify(token, method.audience, &instance.node_id, leaf)
            .await?;
        if component_mismatch {
            return Err(Denied);
        }
        let principal = Principal::new(
            claims.access_member().ok_or(InvalidCredentials)?,
            vec![],
            Provenance::Native,
        )
        .map_err(|_| InvalidCredentials)?
        .with_credential_epoch(claims.cv_epoch.ok_or(InvalidCredentials)?);
        let caller = ServiceCaller {
            instance,
            principal,
            issuer: self.issuer.issuer().into(),
        };
        target.check(method, caller.instance())?;
        let mut decision = self
            .authorizer
            .authorize(&caller, method, target, decoded)
            .await?;
        // Async state reads may outlive the credentials. Recheck both wall-clock
        // validity and signing-key freshness before passing the call onward.
        self.issuer
            .verify(token, method.audience, &caller.instance.node_id, leaf)
            .await?;
        let (_, cert) =
            x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|_| InvalidCredentials)?;
        if !cert.validity().is_valid() {
            return Err(InvalidCredentials);
        }
        let query = CommandQuery::for_call(&caller, method, target)?;
        let valid_until = decision.command_deadline(query.as_ref())?;
        if Instant::now() >= valid_until {
            return Err(Unavailable);
        }
        let command_revision = if let (Some(_), Some(command)) = (query, decision.command) {
            decision.compares.extend(command.compares);
            Some(command.revision)
        } else {
            None
        };
        Ok(AuthorizedService {
            caller,
            valid_until,
            compares: decision.compares,
            command_revision,
        })
    }
}

/// The registered component identity presented to an internal control handler.
#[derive(Clone)]
pub struct InProcessClient {
    verifier: ServiceVerifier,
    tokens: std::sync::Arc<super::RotatingServiceTokens>,
    component: ComponentKind,
}

impl InProcessClient {
    pub fn new(
        verifier: ServiceVerifier,
        tokens: super::RotatingServiceTokens,
        component: ComponentKind,
    ) -> Self {
        Self {
            verifier,
            tokens: Arc::new(tokens),
            component,
        }
    }

    pub async fn authorize<T: Any + Sync>(
        &self,
        rpc: &'static str,
        permission: &'static str,
        decoded: &T,
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let tokens = self.tokens.current().await?;
        let evidence = self
            .verifier
            .authorize_in_process(
                &tokens,
                ServiceMethod {
                    rpc,
                    audience: ServiceResource::Control,
                    credential: CredentialKind::Node,
                    component: self.component,
                    grant: ServiceGrant::Iam(permission.parse().map_err(|_| Denied)?),
                },
                RpcTarget::system(None),
                decoded,
            )
            .await?;
        cv_iam::record_forward_service(cv_iam::ForwardServiceGrant {
            instance: evidence.caller().instance().clone(),
            rpc: rpc.into(),
            permission: permission.into(),
            envelope: match rpc {
                "CheckCmek" | "NewDek" | "Unwrap" => (decoded as &dyn Any)
                    .downcast_ref::<(String, String)>()
                    .cloned(),
                _ => None,
            },
        });
        Ok(evidence)
    }
}

#[async_trait]
impl cv_iam::IamAuthorization for InProcessClient {
    async fn authorize(&self, resource: &str, actions: &[&str]) -> Result<Vec<Compare>, IamError> {
        let decoded = (
            resource.to_owned(),
            actions.iter().map(ToString::to_string).collect::<Vec<_>>(),
        );
        let evidence = self
            .authorize("AuthorizeIam", "system:permissions.authorize", &decoded)
            .await
            .map_err(|error| match error {
                Unavailable => IamError::Unavailable,
                _ => IamError::PermissionDenied("Internal IAM request denied".into()),
            })?;
        evidence.commit_fences().map_err(|_| IamError::Unavailable)
    }
}

fn bearer<T>(request: &Request<T>) -> Result<&str, ServiceAuthError> {
    let mut values = request.metadata().get_all("authorization").into_iter();
    let value = values
        .next()
        .ok_or(InvalidCredentials)?
        .to_str()
        .map_err(|_| InvalidCredentials)?;
    let (scheme, token) = value.split_once(' ').ok_or(InvalidCredentials)?;
    if values.next().is_some()
        || !scheme.eq_ignore_ascii_case("bearer")
        || !valid_bearer_token(token)
    {
        return Err(InvalidCredentials);
    }
    Ok(token)
}

fn valid_bearer_token(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Tower middleware for a service over decoded tonic requests. Bind one layer
/// per method or decoded action and extract its target from the request body.
#[derive(Clone)]
pub struct ServiceAuthLayer<T> {
    verifier: ServiceVerifier,
    method: ServiceMethod,
    target: fn(&T) -> Result<RpcTarget<'_>, ServiceAuthError>,
}

impl<T> ServiceAuthLayer<T> {
    pub fn new(
        verifier: ServiceVerifier,
        method: ServiceMethod,
        target: fn(&T) -> Result<RpcTarget<'_>, ServiceAuthError>,
    ) -> Self {
        Self {
            verifier,
            method,
            target,
        }
    }
}

impl<S, T> tower::Layer<S> for ServiceAuthLayer<T> {
    type Service = ServiceAuth<S, T>;

    fn layer(&self, inner: S) -> Self::Service {
        ServiceAuth {
            inner,
            verifier: self.verifier.clone(),
            method: self.method,
            target: self.target,
        }
    }
}

/// Passes authorized requests to the inner handler with `AuthorizedService` in extensions.
#[derive(Clone)]
pub struct ServiceAuth<S, T> {
    inner: S,
    verifier: ServiceVerifier,
    method: ServiceMethod,
    target: fn(&T) -> Result<RpcTarget<'_>, ServiceAuthError>,
}

impl<S, T> tower::Service<Request<T>> for ServiceAuth<S, T>
where
    S: tower::Service<Request<T>, Error = tonic::Status> + Send + Clone + 'static,
    S::Future: Send + 'static,
    T: Send + Sync + 'static,
{
    type Response = S::Response;
    type Error = tonic::Status;
    type Future = futures::future::BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<T>) -> Self::Future {
        let replacement = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, replacement);
        let verifier = self.verifier.clone();
        let method = self.method;
        let target = self.target;
        Box::pin(async move {
            let evidence = verifier
                .authorize(&request, method, target(request.get_ref())?)
                .await?;
            request.extensions_mut().insert(evidence);
            inner.call(request).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_recovery_requires_the_storage_worker_component() {
        let worker = InstanceIdentity {
            trust: cv_iam::TrustIdentity {
                region: "region-one".into(),
                component: ComponentKind::StorageWorker,
                issuer_sha256: String::new(),
            },
            node_id: "worker-one".into(),
            instance_id: String::new(),
            assignment_id: String::new(),
        };
        let mut controller = worker.clone();
        controller.trust.component = ComponentKind::Control;
        let target = RpcTarget::system(None);
        for rpc in ["FenceForRecovery", "StopAttachment"] {
            let method = ServiceMethod {
                rpc,
                audience: ServiceResource::Control,
                credential: CredentialKind::Node,
                component: ComponentKind::StorageWorker,
                grant: ServiceGrant::Iam("system:commands.execute-storage".parse().unwrap()),
            };
            assert_eq!(target.check(method, &worker), Ok(()));
            assert_eq!(target.check(method, &controller), Err(Denied));
            assert_eq!(
                target.check(
                    ServiceMethod {
                        rpc: "Execute",
                        ..method
                    },
                    &worker
                ),
                Err(Denied)
            );
        }
    }

    #[test]
    fn meta_registration_grant_requires_a_meta_client_and_cluster_target() {
        let method = ServiceMethod {
            rpc: "ReadIndex",
            audience: ServiceResource::Meta,
            credential: CredentialKind::Node,
            component: ComponentKind::MetaClient,
            grant: ServiceGrant::MetaRegistration,
        };
        let mut instance = InstanceIdentity {
            trust: cv_iam::TrustIdentity {
                region: "region-one".into(),
                component: ComponentKind::MetaClient,
                issuer_sha256: String::new(),
            },
            node_id: "node-one".into(),
            instance_id: String::new(),
            assignment_id: String::new(),
        };
        let target = RpcTarget::MetaCluster(&[1; 32]);
        assert_eq!(target.check(method, &instance), Ok(()));
        assert_eq!(
            RpcTarget::system(None).check(method, &instance),
            Err(Denied)
        );
        instance.trust.component = ComponentKind::NodeAgent;
        assert_eq!(target.check(method, &instance), Err(Denied));
    }
}
