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
                    && instance.trust.component == ComponentKind::MetaClient =>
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
        if method.requires_command_decision()
            && (node.is_none()
                || method.audience != ServiceResource::NodeAgent
                || method.credential != CredentialKind::Command
                || instance.trust.component != ComponentKind::Control)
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

    pub async fn authorize<T: Any + Sync>(
        &self,
        request: &Request<T>,
        method: ServiceMethod,
        target: RpcTarget<'_>,
    ) -> Result<AuthorizedService, ServiceAuthError> {
        let chain = peer_certificates(request).ok_or(InvalidCredentials)?;
        let leaf = chain.first().ok_or(InvalidCredentials)?;
        let instance = self
            .trust
            .identify(leaf, method.credential)
            .ok_or(InvalidCredentials)?;
        if instance.trust.component != method.component {
            return Err(InvalidCredentials);
        }
        let token = bearer(request)?;
        let claims = self
            .issuer
            .verify(token, method.audience, &instance.node_id, leaf)
            .await?;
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
            .authorize(&caller, method, target, request.get_ref())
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
        || token.is_empty()
        || token
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.')))
    {
        return Err(InvalidCredentials);
    }
    Ok(token)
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
