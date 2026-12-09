//! IAM members, predefined roles, allow policy evaluation, and persistence.

pub mod eval;
mod forward;
pub mod member;
pub mod permission;
pub mod policy;
pub mod repo;
pub mod resource;
pub mod roles;

pub use eval::{
    scoped_permissions, test_permissions, AuthorizationContext, MultipartUpload, Principal,
    PrincipalError, Provenance,
};
pub use forward::{
    forward_origin, record_forward_service, with_forward_origin, ForwardGrant, ForwardOrigin,
    ForwardServiceGrant,
};
pub use member::{Member, MemberParseError};
pub use permission::{permission_registry, Permission, UnknownPermission};
pub use policy::{Binding, ImportPair, Policy, PolicyError};
pub use repo::{
    system_bootstrap_applied, system_seed_applied, AccessKeyMetadata, BucketNamespace,
    BucketOwnership, ComponentKind, IamAuthorization, IamEpochRetries, IamError, IamMutation,
    IamRepo, InstanceIdentity, InstanceRegistration, InstanceSpec, MetaAction, MetaGrant,
    PreparedAccessKey, Project, ServiceAccount, ServiceResource, SystemBootstrap,
    SystemControlSeed, TrustIdentity, UploadAction, UploadRecord, ORGANIZATION_ADMIN,
    ORGANIZATION_ROOT, PROJECT_CREATOR, SYSTEM_PROJECT, SYSTEM_PROJECT_RESOURCE,
};
pub use resource::{ResourceKind, ResourceName};
pub use roles::{predefined_roles, role, Role, Scope};

#[cfg(test)]
mod tests;
