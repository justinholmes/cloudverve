//! IAM members, predefined roles, allow policy evaluation, and persistence.

pub mod eval;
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
pub use member::{Member, MemberParseError};
pub use permission::{permission_registry, Permission, UnknownPermission};
pub use policy::{Binding, ImportPair, Policy, PolicyError};
pub use repo::{
    AccessKeyMetadata, BucketNamespace, BucketOwnership, IamError, IamMutation, IamRepo,
    PolicySnapshot, Project, RepoError, ServiceAccount, UploadAction, UploadRecord,
    ORGANIZATION_ADMIN, ORGANIZATION_ROOT, PROJECT_CREATOR,
};
pub use resource::{ResourceKind, ResourceName};
pub use roles::{predefined_roles, role, Role, Scope};

#[cfg(test)]
mod tests;
