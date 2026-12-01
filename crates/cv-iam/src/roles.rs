use std::{borrow::Cow, sync::LazyLock};

use crate::permission_registry;

/// A role from the v1 predefined catalogue.
#[derive(Debug)]
pub struct Role {
    pub name: &'static str,
    pub title: &'static str,
    pub permissions: &'static [&'static str],
}

pub fn role(name: &str) -> Option<&'static Role> {
    CATALOGUE.iter().find(|role| role.name == name)
}

struct RoleDefinition {
    name: &'static str,
    title: &'static str,
    permissions: RolePermissions,
}

enum RolePermissions {
    Explicit(&'static [&'static str]),
    WithViewer(&'static [&'static str]),
    FromRegistry(fn(&str) -> bool),
}

impl RoleDefinition {
    const fn explicit(
        name: &'static str,
        title: &'static str,
        permissions: &'static [&'static str],
    ) -> Self {
        Self {
            name,
            title,
            permissions: RolePermissions::Explicit(permissions),
        }
    }

    const fn from_registry(
        name: &'static str,
        title: &'static str,
        include: fn(&str) -> bool,
    ) -> Self {
        Self {
            name,
            title,
            permissions: RolePermissions::FromRegistry(include),
        }
    }
}

static CATALOGUE: LazyLock<[Role; DEFINITIONS.len()]> = LazyLock::new(|| {
    std::array::from_fn(|index| Role {
        name: DEFINITIONS[index].name,
        title: DEFINITIONS[index].title,
        permissions: &ROLE_PERMISSIONS[index],
    })
});

static ROLE_PERMISSIONS: LazyLock<[Cow<'static, [&'static str]>; DEFINITIONS.len()]> =
    LazyLock::new(|| {
        std::array::from_fn(|index| match DEFINITIONS[index].permissions {
            RolePermissions::Explicit(permissions) => Cow::Borrowed(permissions),
            RolePermissions::WithViewer(permissions) => Cow::Owned(
                VIEWER_PERMISSIONS
                    .iter()
                    .chain(permissions)
                    .copied()
                    .collect(),
            ),
            RolePermissions::FromRegistry(include) => Cow::Owned(
                permission_registry()
                    .iter()
                    .copied()
                    .filter(|permission| include(permission))
                    .collect(),
            ),
        })
    });

fn is_read(permission: &str) -> bool {
    permission.ends_with(".get") || permission.ends_with(".list")
}

fn is_service_account_key_permission(permission: &str) -> bool {
    permission.starts_with("iam.serviceAccountKeys.")
}

const VIEWER_PERMISSIONS: &[&str] = &[
    "cloudkms.cryptoKeys.get",
    "cloudkms.cryptoKeys.list",
    "cloudkms.cryptoKeyVersions.get",
    "cloudkms.cryptoKeyVersions.list",
    "cloudkms.keyRings.get",
    "cloudkms.keyRings.list",
    "compute.disks.get",
    "compute.disks.list",
    "compute.firewalls.get",
    "compute.firewalls.list",
    "compute.instances.get",
    "compute.instances.list",
    "compute.networks.get",
    "compute.networks.list",
    "compute.zones.get",
    "compute.zones.list",
    "iam.roles.get",
    "iam.roles.list",
    "iam.serviceAccountKeys.get",
    "iam.serviceAccountKeys.list",
    "iam.serviceAccounts.get",
    "iam.serviceAccounts.list",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
    "resourcemanager.projects.list",
    "secretmanager.secrets.get",
    "secretmanager.secrets.list",
    "secretmanager.versions.get",
    "secretmanager.versions.list",
    "storage.buckets.get",
    "storage.buckets.list",
    "storage.objects.get",
    "storage.objects.list",
];

const DEFINITIONS: [RoleDefinition; 22] = [
    RoleDefinition::from_registry("roles/owner", "Owner", |permission| {
        !matches!(
            permission,
            "resourcemanager.projects.create"
                | "resourcemanager.organizations.getIamPolicy"
                | "resourcemanager.organizations.setIamPolicy"
        )
    }),
    RoleDefinition::from_registry(
        crate::ORGANIZATION_ADMIN,
        "Organization Admin",
        |permission| {
            is_service_account_key_permission(permission)
                || matches!(
                    permission,
                    "resourcemanager.organizations.getIamPolicy"
                        | "resourcemanager.organizations.setIamPolicy"
                        | "resourcemanager.projects.create"
                        | "resourcemanager.projects.delete"
                )
        },
    ),
    RoleDefinition::explicit(
        crate::PROJECT_CREATOR,
        "Project Creator",
        &["resourcemanager.projects.create"],
    ),
    // Cloudverve Editor is intentionally stricter than GCP's legacy Editor. It inherits
    // Viewer and adds resource management through an explicit allowlist. Project deletion,
    // policy writes, tunnel and serial access, secret payload reads, cryptographic use,
    // and service-account credential and impersonation permissions require separate grants.
    RoleDefinition {
        name: "roles/editor",
        title: "Editor",
        permissions: RolePermissions::WithViewer(&[
            "cloudkms.cryptoKeys.create",
            "cloudkms.cryptoKeys.delete",
            "cloudkms.cryptoKeys.update",
            "cloudkms.keyRings.create",
            "cloudkms.keyRings.delete",
            "cloudkms.keyRings.update",
            "compute.disks.create",
            "compute.disks.delete",
            "compute.disks.update",
            "compute.firewalls.create",
            "compute.firewalls.delete",
            "compute.firewalls.update",
            "compute.instances.create",
            "compute.instances.delete",
            "compute.instances.update",
            "compute.networks.create",
            "compute.networks.delete",
            "compute.networks.update",
            "secretmanager.secrets.create",
            "secretmanager.secrets.delete",
            "secretmanager.secrets.update",
            "storage.buckets.create",
            "storage.buckets.delete",
            "storage.buckets.update",
            "storage.objects.create",
            "storage.objects.delete",
            "storage.objects.update",
        ]),
    },
    RoleDefinition::explicit("roles/viewer", "Viewer", VIEWER_PERMISSIONS),
    RoleDefinition::explicit(
        "roles/resourcemanager.projectIamAdmin",
        "Project IAM Admin",
        &[
            "resourcemanager.projects.get",
            "resourcemanager.projects.getIamPolicy",
            "resourcemanager.projects.setIamPolicy",
        ],
    ),
    RoleDefinition::from_registry(
        "roles/iam.serviceAccountAdmin",
        "Service Account Admin",
        |permission| {
            permission.starts_with("iam.serviceAccounts.")
                && (is_read(permission)
                    || matches!(
                        permission,
                        "iam.serviceAccounts.create"
                            | "iam.serviceAccounts.delete"
                            | "iam.serviceAccounts.disable"
                            | "iam.serviceAccounts.enable"
                            | "iam.serviceAccounts.getIamPolicy"
                            | "iam.serviceAccounts.setIamPolicy"
                            | "iam.serviceAccounts.update"
                    ))
        },
    ),
    RoleDefinition::explicit(
        "roles/iam.serviceAccountUser",
        "Service Account User",
        &["iam.serviceAccounts.actAs"],
    ),
    RoleDefinition::from_registry(
        "roles/iam.serviceAccountKeyAdmin",
        "Service Account Key Admin",
        is_service_account_key_permission,
    ),
    RoleDefinition::explicit(
        "roles/iam.serviceAccountTokenCreator",
        "Service Account Token Creator",
        &[
            "iam.serviceAccounts.getAccessToken",
            "iam.serviceAccounts.getOpenIdToken",
            "iam.serviceAccounts.signBlob",
            "iam.serviceAccounts.signJwt",
        ],
    ),
    RoleDefinition::from_registry("roles/compute.admin", "Compute Admin", |permission| {
        permission.starts_with("compute.") && permission != "compute.vms.tunnel"
    }),
    RoleDefinition::from_registry(
        "roles/compute.instanceAdmin.v1",
        "Compute Instance Admin",
        |permission| {
            permission.starts_with("compute.instances.")
                || permission.starts_with("compute.disks.")
                || matches!(
                    permission,
                    "compute.networks.get"
                        | "compute.networks.list"
                        | "compute.networks.use"
                        | "compute.zones.get"
                        | "compute.zones.list"
                )
        },
    ),
    RoleDefinition::from_registry("roles/compute.viewer", "Compute Viewer", |permission| {
        permission.starts_with("compute.") && is_read(permission)
    }),
    RoleDefinition::explicit(
        "roles/iap.tunnelResourceAccessor",
        "IAP Tunnel Resource Accessor",
        &["compute.vms.tunnel"],
    ),
    RoleDefinition::from_registry("roles/storage.admin", "Storage Admin", |permission| {
        permission.starts_with("storage.")
    }),
    RoleDefinition::from_registry(
        "roles/storage.objectAdmin",
        "Storage Object Admin",
        |permission| permission.starts_with("storage.objects."),
    ),
    RoleDefinition::explicit(
        "roles/storage.objectViewer",
        "Storage Object Viewer",
        &["storage.objects.get", "storage.objects.list"],
    ),
    RoleDefinition::explicit(
        "roles/storage.objectCreator",
        "Storage Object Creator",
        &["storage.objects.create"],
    ),
    RoleDefinition::from_registry("roles/cloudkms.admin", "Cloud KMS Admin", |permission| {
        permission.starts_with("cloudkms.")
            && !matches!(
                permission,
                "cloudkms.cryptoKeyVersions.useToEncrypt"
                    | "cloudkms.cryptoKeyVersions.useToDecrypt"
            )
    }),
    RoleDefinition::explicit(
        "roles/cloudkms.cryptoKeyEncrypterDecrypter",
        "Cloud KMS CryptoKey Encrypter/Decrypter",
        &[
            "cloudkms.cryptoKeyVersions.useToDecrypt",
            "cloudkms.cryptoKeyVersions.useToEncrypt",
        ],
    ),
    RoleDefinition::from_registry(
        "roles/secretmanager.admin",
        "Secret Manager Admin",
        |permission| permission.starts_with("secretmanager."),
    ),
    RoleDefinition::explicit(
        "roles/secretmanager.secretAccessor",
        "Secret Manager Secret Accessor",
        &["secretmanager.versions.access"],
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Permission;

    #[test]
    fn catalogue_permissions_all_registered() {
        let names = [
            "roles/owner",
            crate::ORGANIZATION_ADMIN,
            crate::PROJECT_CREATOR,
            "roles/editor",
            "roles/viewer",
            "roles/resourcemanager.projectIamAdmin",
            "roles/iam.serviceAccountAdmin",
            "roles/iam.serviceAccountUser",
            "roles/iam.serviceAccountKeyAdmin",
            "roles/iam.serviceAccountTokenCreator",
            "roles/compute.admin",
            "roles/compute.instanceAdmin.v1",
            "roles/compute.viewer",
            "roles/iap.tunnelResourceAccessor",
            "roles/storage.admin",
            "roles/storage.objectAdmin",
            "roles/storage.objectViewer",
            "roles/storage.objectCreator",
            "roles/cloudkms.admin",
            "roles/cloudkms.cryptoKeyEncrypterDecrypter",
            "roles/secretmanager.admin",
            "roles/secretmanager.secretAccessor",
        ];
        assert_eq!(CATALOGUE.len(), names.len());
        for name in names {
            let role = role(name).unwrap();
            assert_eq!(role.name, name);
            assert!(!role.permissions.is_empty(), "{name}");
            for permission in role.permissions {
                assert!(
                    permission_registry().contains(permission),
                    "{name}: {permission}"
                );
                assert_eq!(
                    permission.parse::<Permission>().unwrap().as_str(),
                    *permission
                );
            }
        }
        assert_eq!(
            role("roles/iap.tunnelResourceAccessor")
                .unwrap()
                .permissions,
            ["compute.vms.tunnel"]
        );
        assert!(role("roles/custom").is_none());
        assert!("unknown.resource.get".parse::<Permission>().is_err());
    }
}
