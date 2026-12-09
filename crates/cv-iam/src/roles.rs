use std::{collections::BTreeMap, sync::LazyLock};

use crate::{ResourceKind, ResourceName, SYSTEM_PROJECT_RESOURCE};
use serde::Serialize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Org,
    Project,
    SystemProject,
    ServiceAccount,
    Vm,
    Disk,
    Bucket,
    KeyRing,
    Key,
    Secret,
    ImportPair,
}

impl Scope {
    pub(crate) fn matches(self, scope: ResourceName<'_>, has_pair: bool) -> bool {
        if self == Self::SystemProject {
            return !has_pair && scope.as_str() == SYSTEM_PROJECT_RESOURCE;
        }
        matches!(
            (self, scope.kind(), has_pair),
            (Self::ImportPair, ResourceKind::Project, true)
                | (Self::Org, ResourceKind::Org, false)
                | (Self::Project, ResourceKind::Project, false)
                | (Self::ServiceAccount, ResourceKind::ServiceAccount, false)
                | (Self::Vm, ResourceKind::Vm, false)
                | (Self::Disk, ResourceKind::Disk, false)
                | (Self::Bucket, ResourceKind::Bucket, false)
                | (Self::KeyRing, ResourceKind::KeyRing, false)
                | (Self::Key, ResourceKind::Key, false)
                | (Self::Secret, ResourceKind::Secret, false)
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) enum Condition {
    Any,
    OrgOperation,
    OwnCreation,
    ProjectOperation,
    OwnFirewallOperation,
    OwnUpload,
    OwnNode,
    ImportJob,
    ImportKey,
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub(crate) struct RoleGrant {
    pub permission: &'static str,
    pub condition: Condition,
}

#[derive(Debug)]
pub struct Role {
    pub name: &'static str,
    pub scopes: &'static [Scope],
    pub permissions: Vec<&'static str>,
    pub(crate) grants: Vec<RoleGrant>,
}

pub fn role(name: &str) -> Option<&'static Role> {
    ROLES.get(name)
}

pub fn predefined_roles() -> impl Iterator<Item = &'static Role> {
    ROLES.values()
}

enum Rule {
    Include(&'static str),
    Grant(&'static str),
    Allow(&'static str, Condition),
}

use Condition::*;
use Rule::*;

const DEFINITIONS: &[(&str, &[Scope], &[Rule])] = &[
    (
        "org.admin",
        &[Scope::Org],
        &[
            Grant("org:policies.get"),
            Grant("org:policies.set"),
            Grant("projects:projects.create"),
            Grant("projects:projects.delete"),
            Grant("iam:service-accounts.disable"),
            Grant("iam:service-accounts.enable"),
            Grant("iam:service-accounts.delete"),
            Grant("iam:service-accounts.set-policy"),
            Grant("iam:service-account-keys.create"),
            Grant("iam:service-account-keys.delete"),
            Grant("iam:service-account-keys.disable"),
            Grant("iam:service-account-keys.enable"),
            Grant("iam:service-account-keys.get"),
            Grant("iam:service-account-keys.list"),
            Allow("operations:operations.get", OrgOperation),
        ],
    ),
    (
        "org.project-creator",
        &[Scope::Org],
        &[
            Grant("projects:projects.create"),
            Allow("operations:operations.get", OwnCreation),
        ],
    ),
    (
        "org.node-viewer",
        &[Scope::Org],
        &[Grant("org:nodes.get"), Grant("org:nodes.list")],
    ),
    (
        "org.node-admin",
        &[Scope::Org],
        &[
            Grant("org:nodes.get"),
            Grant("org:nodes.list"),
            Grant("org:nodes.cordon"),
            Grant("org:nodes.drain"),
            Grant("org:nodes.delete"),
        ],
    ),
    (
        "system.node-agent",
        &[Scope::SystemProject, Scope::Org],
        &[
            Grant("system:nodes.register"),
            Grant("system:nodes.renew"),
            Grant("system:nodes.publish-inventory"),
            Grant("system:nodes.report-event"),
            Allow("system:commands.authorize", OwnNode),
            Grant("system:storage-keys.release"),
        ],
    ),
    (
        "system.control",
        &[Scope::SystemProject, Scope::Org],
        &[
            Grant("system:commands.ping"),
            Grant("system:commands.describe"),
            Grant("system:commands.ensure-project-network"),
            Grant("system:commands.attach-vm-network"),
            Grant("system:commands.detach-vm-network"),
            Grant("system:commands.apply-project-firewall"),
            Grant("system:commands.remove-project-network"),
            Grant("system:commands.describe-project-network"),
        ],
    ),
    (
        "system.storage-worker",
        &[Scope::SystemProject, Scope::Org],
        &[
            Grant("system:commands.execute-storage"),
            Grant("system:commands.validate-drbd"),
        ],
    ),
    (
        "system.compute",
        &[Scope::SystemProject, Scope::Org],
        &[Grant("system:workload-identities.mint")],
    ),
    (
        "system.registry",
        &[Scope::SystemProject, Scope::Org],
        &[
            Grant("system:registries.write"),
            Grant("system:registries.manage-leases"),
        ],
    ),
    (
        "system.iam-client",
        &[Scope::SystemProject, Scope::Org],
        &[Grant("system:permissions.authorize")],
    ),
    (
        "system.secrets-envelope",
        &[Scope::SystemProject, Scope::Org],
        &[
            Grant("system:envelopes.check-cmek"),
            Grant("system:envelopes.new-dek"),
            Grant("system:envelopes.unwrap"),
        ],
    ),
    (
        "project.owner",
        &[Scope::Project],
        &[
            Include("project.editor"),
            Grant("projects:projects.delete"),
            Grant("projects:projects.update"),
            Include("iam.policy-admin"),
            Include("iam.sa-admin"),
            Include("iam.sa-policy-admin"),
            Include("iam.sa-user"),
            Include("iam.sa-key-admin"),
            Include("iam.sa-token-creator"),
            Include("compute.admin"),
            Include("compute.tunnel-user"),
            Include("storage.admin"),
            Include("kms.admin"),
            Include("kms.key-user"),
            Include("kms.signer"),
            Include("kms.public-key-reader"),
            Include("secrets.admin"),
            Include("secrets.policy-admin"),
        ],
    ),
    (
        "project.editor",
        &[Scope::Project],
        &[
            Include("project.viewer"),
            Grant("compute:disks.create"),
            Grant("compute:disks.delete"),
            Grant("compute:disks.update"),
            Grant("compute:disks.use"),
            Grant("compute:firewalls.create"),
            Grant("compute:firewalls.delete"),
            Grant("compute:firewalls.update"),
            Grant("compute:networks.create"),
            Grant("compute:networks.delete"),
            Grant("compute:networks.update"),
            Grant("compute:networks.use"),
            Grant("compute:vms.create"),
            Grant("compute:vms.delete"),
            Grant("compute:vms.update"),
            Grant("storage:buckets.create"),
            Grant("storage:buckets.delete"),
            Grant("storage:buckets.update"),
            Include("storage.object-writer"),
            Grant("storage:objects.delete"),
            Grant("storage:objects.update"),
            Grant("kms:key-rings.create"),
            Grant("kms:keys.create"),
            Grant("kms:keys.update"),
            Grant("secrets:secrets.create"),
            Grant("secrets:secrets.delete"),
            Grant("secrets:secrets.update"),
        ],
    ),
    (
        "project.viewer",
        &[Scope::Project],
        &[
            Grant("projects:projects.get"),
            Grant("projects:projects.list"),
            Grant("iam:policies.get"),
            Grant("iam:roles.get"),
            Grant("iam:roles.list"),
            Grant("iam:service-accounts.get"),
            Grant("iam:service-accounts.list"),
            Grant("iam:service-account-keys.get"),
            Grant("iam:service-account-keys.list"),
            Include("compute.viewer"),
            Grant("storage:buckets.get"),
            Grant("storage:buckets.list"),
            Include("storage.object-reader"),
            Include("kms.viewer"),
            Include("secrets.viewer"),
            Allow("operations:operations.get", ProjectOperation),
        ],
    ),
    (
        "iam.policy-admin",
        &[Scope::Project],
        &[
            Grant("projects:projects.get"),
            Grant("iam:policies.get"),
            Grant("iam:policies.set"),
        ],
    ),
    (
        "iam.sa-admin",
        &[Scope::Project, Scope::ServiceAccount],
        &[
            Grant("iam:service-accounts.create"),
            Grant("iam:service-accounts.delete"),
            Grant("iam:service-accounts.disable"),
            Grant("iam:service-accounts.enable"),
            Grant("iam:service-accounts.get"),
            Grant("iam:service-accounts.get-policy"),
            Grant("iam:service-accounts.list"),
            Grant("iam:service-accounts.update"),
        ],
    ),
    (
        "iam.sa-policy-admin",
        &[Scope::Project, Scope::ServiceAccount],
        &[
            Grant("iam:service-accounts.get-policy"),
            Grant("iam:service-accounts.set-policy"),
        ],
    ),
    (
        "iam.sa-user",
        &[Scope::Project, Scope::ServiceAccount],
        &[Grant("iam:service-accounts.act-as")],
    ),
    (
        "iam.sa-key-admin",
        &[Scope::Project, Scope::ServiceAccount],
        &[
            Grant("iam:service-account-keys.create"),
            Grant("iam:service-account-keys.delete"),
            Grant("iam:service-account-keys.disable"),
            Grant("iam:service-account-keys.enable"),
            Grant("iam:service-account-keys.get"),
            Grant("iam:service-account-keys.list"),
        ],
    ),
    (
        "iam.sa-token-creator",
        &[Scope::Project, Scope::ServiceAccount],
        &[
            Grant("iam:service-accounts.mint-access-token"),
            Grant("iam:service-accounts.mint-id-token"),
            Grant("iam:service-accounts.sign-blob"),
            Grant("iam:service-accounts.sign-jwt"),
        ],
    ),
    (
        "compute.admin",
        &[Scope::Project, Scope::Vm, Scope::Disk],
        &[
            Include("compute.vm-admin"),
            Include("compute.disk-admin"),
            Grant("compute:firewalls.create"),
            Grant("compute:firewalls.delete"),
            Grant("compute:firewalls.get"),
            Grant("compute:firewalls.list"),
            Grant("compute:firewalls.update"),
            Grant("compute:networks.create"),
            Grant("compute:networks.delete"),
            Grant("compute:networks.update"),
            Grant("compute:vms.set-policy"),
        ],
    ),
    (
        "compute.vm-admin",
        &[Scope::Project, Scope::Vm],
        &[
            Grant("compute:disks.create"),
            Grant("compute:disks.delete"),
            Grant("compute:disks.get"),
            Grant("compute:disks.list"),
            Grant("compute:disks.update"),
            Grant("compute:disks.use"),
            Grant("compute:networks.get"),
            Grant("compute:networks.list"),
            Grant("compute:networks.use"),
            Grant("compute:vms.create"),
            Grant("compute:vms.delete"),
            Grant("compute:vms.get"),
            Grant("compute:vms.get-policy"),
            Grant("compute:vms.list"),
            Grant("compute:vms.reset"),
            Grant("compute:vms.serial"),
            Grant("compute:vms.start"),
            Grant("compute:vms.stop"),
            Grant("compute:vms.update"),
            Grant("compute:zones.get"),
            Grant("compute:zones.list"),
        ],
    ),
    (
        "compute.viewer",
        &[Scope::Project, Scope::Vm, Scope::Disk],
        &[
            Include("compute.disk-viewer"),
            Grant("compute:firewalls.get"),
            Grant("compute:firewalls.list"),
            Grant("compute:networks.get"),
            Grant("compute:networks.list"),
            Grant("compute:vms.get"),
            Grant("compute:vms.list"),
            Grant("compute:zones.get"),
            Grant("compute:zones.list"),
        ],
    ),
    (
        "compute.disk-admin",
        &[Scope::Project, Scope::Disk],
        &[
            Include("compute.disk-viewer"),
            Include("compute.disk-user"),
            Grant("compute:disks.create"),
            Grant("compute:disks.delete"),
            Grant("compute:disks.update"),
            Grant("compute:disks.create-snapshot"),
            Grant("compute:disks.delete-snapshot"),
            Grant("compute:disks.use-snapshot"),
        ],
    ),
    (
        "compute.disk-viewer",
        &[Scope::Project, Scope::Disk],
        &[
            Grant("compute:disks.get"),
            Grant("compute:disks.list"),
            Grant("compute:disks.get-snapshot"),
            Grant("compute:disks.list-snapshots"),
        ],
    ),
    (
        "compute.disk-user",
        &[Scope::Project, Scope::Disk],
        &[Grant("compute:disks.use")],
    ),
    (
        "compute.tunnel-user",
        &[Scope::Project, Scope::Vm],
        &[Grant("compute:vms.tunnel")],
    ),
    (
        "compute.network-admin",
        &[Scope::Project],
        &[
            Include("compute.network-viewer"),
            Grant("compute:networks.create"),
            Grant("compute:networks.delete"),
            Grant("compute:networks.update"),
            Grant("compute:networks.use"),
            Grant("compute:firewalls.create"),
            Grant("compute:firewalls.delete"),
            Grant("compute:firewalls.update"),
            Allow("operations:operations.get", OwnFirewallOperation),
        ],
    ),
    (
        "compute.network-viewer",
        &[Scope::Project],
        &[
            Grant("compute:networks.get"),
            Grant("compute:networks.list"),
            Grant("compute:firewalls.get"),
            Grant("compute:firewalls.list"),
        ],
    ),
    (
        "storage.admin",
        &[Scope::Project, Scope::Bucket],
        &[
            Grant("storage:buckets.create"),
            Grant("storage:buckets.delete"),
            Grant("storage:buckets.get"),
            Grant("storage:buckets.get-policy"),
            Grant("storage:buckets.list"),
            Grant("storage:buckets.set-policy"),
            Grant("storage:buckets.update"),
            Grant("storage:multipart-uploads.abort"),
            Grant("storage:multipart-uploads.complete"),
            Grant("storage:multipart-uploads.create"),
            Grant("storage:multipart-uploads.list"),
            Grant("storage:multipart-uploads.list-parts"),
            Grant("storage:multipart-uploads.upload-part"),
            Include("storage.object-admin"),
        ],
    ),
    (
        "storage.object-admin",
        &[Scope::Project, Scope::Bucket],
        &[
            Include("storage.object-writer"),
            Grant("storage:objects.delete"),
            Grant("storage:objects.get"),
            Grant("storage:objects.list"),
            Grant("storage:objects.update"),
            Grant("storage:object-versions.delete"),
            Grant("storage:object-versions.get"),
            Grant("storage:object-versions.list"),
            Grant("storage:multipart-uploads.abort"),
            Grant("storage:multipart-uploads.list"),
        ],
    ),
    (
        "storage.object-reader",
        &[Scope::Project, Scope::Bucket],
        &[
            Grant("storage:objects.get"),
            Grant("storage:objects.list"),
            Grant("storage:object-versions.get"),
            Grant("storage:object-versions.list"),
        ],
    ),
    (
        "storage.object-writer",
        &[Scope::Project, Scope::Bucket],
        &[
            Grant("storage:objects.create"),
            Grant("storage:multipart-uploads.create"),
            Allow("storage:multipart-uploads.abort", OwnUpload),
            Allow("storage:multipart-uploads.complete", OwnUpload),
            Allow("storage:multipart-uploads.list-parts", OwnUpload),
            Allow("storage:multipart-uploads.upload-part", OwnUpload),
        ],
    ),
    (
        "kms.admin",
        &[Scope::Project, Scope::KeyRing, Scope::Key],
        &[
            Include("kms.viewer"),
            Grant("kms:key-rings.create"),
            Grant("kms:key-rings.get-policy"),
            Grant("kms:key-rings.set-policy"),
            Grant("kms:keys.create"),
            Grant("kms:keys.get-policy"),
            Grant("kms:keys.set-policy"),
            Grant("kms:keys.update"),
            Grant("kms:versions.create"),
            Grant("kms:versions.destroy"),
            Grant("kms:versions.restore"),
            Grant("kms:versions.update"),
        ],
    ),
    (
        "kms.importer",
        &[Scope::ImportPair],
        &[
            Allow("kms:import-jobs.create", ImportJob),
            Allow("kms:import-jobs.get", ImportJob),
            Allow("kms:keys.import", ImportKey),
        ],
    ),
    (
        "kms.key-user",
        &[Scope::Project, Scope::KeyRing, Scope::Key],
        &[Grant("kms:keys.decrypt"), Grant("kms:keys.encrypt")],
    ),
    (
        "kms.signer",
        &[Scope::Project, Scope::KeyRing, Scope::Key],
        &[
            Grant("kms:keys.generate-mac"),
            Grant("kms:keys.sign"),
            Grant("kms:keys.verify-mac"),
        ],
    ),
    (
        "kms.public-key-reader",
        &[Scope::Project, Scope::KeyRing, Scope::Key],
        &[Grant("kms:versions.get-public-key")],
    ),
    (
        "kms.viewer",
        &[Scope::Project, Scope::KeyRing, Scope::Key],
        &[
            Grant("kms:key-rings.get"),
            Grant("kms:key-rings.list"),
            Grant("kms:keys.get"),
            Grant("kms:keys.list"),
            Grant("kms:versions.get"),
            Grant("kms:versions.list"),
        ],
    ),
    (
        "secrets.admin",
        &[Scope::Project, Scope::Secret],
        &[
            Include("secrets.viewer"),
            Include("secrets.version-adder"),
            Grant("secrets:secrets.create"),
            Grant("secrets:secrets.delete"),
            Grant("secrets:secrets.update"),
            Grant("secrets:versions.destroy"),
            Grant("secrets:versions.disable"),
            Grant("secrets:versions.enable"),
        ],
    ),
    (
        "secrets.accessor",
        &[Scope::Project, Scope::Secret],
        &[Grant("secrets:versions.access")],
    ),
    (
        "secrets.policy-admin",
        &[Scope::Project, Scope::Secret],
        &[
            Grant("secrets:secrets.get-policy"),
            Grant("secrets:secrets.set-policy"),
        ],
    ),
    (
        "secrets.version-adder",
        &[Scope::Project, Scope::Secret],
        &[Grant("secrets:versions.add")],
    ),
    (
        "secrets.viewer",
        &[Scope::Project, Scope::Secret],
        &[
            Grant("secrets:secrets.get"),
            Grant("secrets:secrets.list"),
            Grant("secrets:versions.get"),
            Grant("secrets:versions.list"),
        ],
    ),
];

fn grants(name: &str) -> Vec<RoleGrant> {
    let (_, _, rules) = DEFINITIONS
        .iter()
        .find(|definition| definition.0 == name)
        .expect("included predefined role must exist");
    rules
        .iter()
        .flat_map(|rule| match rule {
            Include(role) => grants(role),
            Grant(permission) => vec![RoleGrant {
                permission,
                condition: Any,
            }],
            Allow(permission, condition) => vec![RoleGrant {
                permission,
                condition: *condition,
            }],
        })
        .collect()
}

static ROLES: LazyLock<BTreeMap<&str, Role>> = LazyLock::new(|| {
    DEFINITIONS
        .iter()
        .map(|(name, scopes, _)| {
            let mut grants = grants(name);
            grants.sort_unstable();
            grants.dedup();
            let mut permissions: Vec<_> = grants.iter().map(|grant| grant.permission).collect();
            permissions.dedup();
            (
                *name,
                Role {
                    name,
                    scopes,
                    permissions,
                    grants,
                },
            )
        })
        .collect()
});
