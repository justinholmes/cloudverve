use thiserror::Error;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    Org,
    Project,
    ServiceAccount,
    ServiceAccountKey,
    Vm,
    Disk,
    DiskSnapshot,
    Bucket,
    KeyRing,
    Key,
    KeyVersion,
    ImportJob,
    Secret,
    SecretVersion,
    Operation,
    OrgOperation,
    Network,
    Firewall,
}

impl ResourceKind {
    /// Whether this template is the scope itself or one of its descendants.
    fn within(self, scope: Self) -> bool {
        use ResourceKind::*;
        self == scope
            || match self {
                Org => false,
                Project | OrgOperation => Org.within(scope),
                ServiceAccountKey => ServiceAccount.within(scope),
                DiskSnapshot => Disk.within(scope),
                KeyVersion => Key.within(scope),
                Key => KeyRing.within(scope),
                SecretVersion => Secret.within(scope),
                Network | Firewall => Project.within(scope),
                ServiceAccount | Vm | Disk | Bucket | KeyRing | ImportJob | Secret | Operation => {
                    Project.within(scope)
                }
            }
    }
}

/// Templates on which a permission is checked, including collection parents
/// that carry the same grants. Resources without a public template use Project.
fn permission_templates(permission: &str) -> &'static [ResourceKind] {
    use ResourceKind::*;
    let Some((resource, verb)) = permission.split_once('.') else {
        return &[];
    };
    match resource {
        "org:nodes" | "org:policies" => &[Org],
        "system:nodes" | "system:commands" | "system:registries" | "system:storage-keys" => {
            &[Project]
        }
        "projects:projects" | "iam:policies" | "iam:roles" | "compute:zones" => &[Project],
        "compute:networks" if matches!(verb, "create" | "list") => &[Project],
        "compute:firewalls" if matches!(verb, "create" | "list") => &[Project],
        "compute:networks" => &[Network],
        "compute:firewalls" => &[Firewall],
        "iam:service-accounts" => &[ServiceAccount],
        "iam:service-account-keys" => &[ServiceAccount, ServiceAccountKey],
        "compute:vms" => &[Vm],
        "compute:disks" if matches!(verb, "create" | "list") => &[Project],
        "compute:disks" => &[Disk],
        "storage:buckets"
        | "storage:objects"
        | "storage:object-versions"
        | "storage:multipart-uploads" => &[Bucket],
        "kms:key-rings" => &[KeyRing],
        "kms:keys" => &[KeyRing, Key],
        "kms:versions" => &[Key, KeyVersion],
        "kms:import-jobs" => &[ImportJob],
        "secrets:secrets" => &[Secret],
        "secrets:versions" => &[Secret, SecretVersion],
        "operations:operations" => &[Operation, OrgOperation],
        _ => &[],
    }
}

pub(crate) fn permission_in_scope(permission: &str, scope: ResourceKind) -> bool {
    permission_templates(permission)
        .iter()
        .any(|kind| kind.within(scope))
}

pub(crate) fn permission_at_target(permission: &str, target: ResourceKind) -> bool {
    if target == ResourceKind::Project
        && !permission.starts_with("compute:disks.")
        && !permission.starts_with("compute:networks.")
        && !permission.starts_with("compute:firewalls.")
    {
        permission_in_scope(permission, target)
    } else {
        permission_templates(permission).contains(&target)
    }
}

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("invalid resource name")]
pub struct InvalidResource;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceName<'a> {
    name: &'a str,
    kind: ResourceKind,
    project: Option<&'a str>,
}

impl<'a> ResourceName<'a> {
    pub fn parse(name: &'a str) -> Result<Self, InvalidResource> {
        use ResourceKind::*;
        let parts: Vec<_> = name.split('/').collect();
        let (kind, project) = match parts.as_slice() {
            ["org"] => (Org, None),
            ["org", "operations", id] if valid_uuid(id) => (OrgOperation, None),
            ["projects", project, rest @ ..] if valid_project_id(project) => {
                let kind = match rest {
                    [] => Project,
                    ["service-accounts", account] if valid_id(account) => ServiceAccount,
                    ["service-accounts", account, "keys", key]
                        if valid_id(account) && valid_id(key) =>
                    {
                        ServiceAccountKey
                    }
                    ["zones", zone, "vms", vm] if valid_id(zone) && valid_id(vm) => Vm,
                    ["zones", zone, "disks", disk] if valid_id(zone) && valid_id(disk) => Disk,
                    ["zones", zone, "disks", disk, "snapshots", snapshot]
                        if valid_id(zone) && valid_id(disk) && valid_id(snapshot) =>
                    {
                        DiskSnapshot
                    }
                    ["networks", network] if valid_id(network) => Network,
                    ["firewalls", firewall] if valid_id(firewall) => Firewall,
                    ["buckets", bucket] if valid_id(bucket) => Bucket,
                    ["regions", region, "kms", "key-rings", ring]
                        if valid_id(region) && valid_id(ring) =>
                    {
                        KeyRing
                    }
                    ["regions", region, "kms", "key-rings", ring, "keys", key]
                        if valid_id(region) && valid_id(ring) && valid_id(key) =>
                    {
                        Key
                    }
                    ["regions", region, "kms", "key-rings", ring, "keys", key, "versions", version]
                        if valid_id(region)
                            && valid_id(ring)
                            && valid_id(key)
                            && parse_version(version).is_some() =>
                    {
                        KeyVersion
                    }
                    ["regions", region, "kms", "import-jobs", job]
                        if valid_id(region) && valid_id(job) =>
                    {
                        ImportJob
                    }
                    ["secrets", secret] if valid_id(secret) => Secret,
                    ["secrets", secret, "versions", version]
                        if valid_id(secret) && parse_version(version).is_some() =>
                    {
                        SecretVersion
                    }
                    ["operations", id] if valid_uuid(id) => Operation,
                    _ => return Err(InvalidResource),
                };
                (kind, Some(*project))
            }
            _ => return Err(InvalidResource),
        };
        Ok(Self {
            name,
            kind,
            project,
        })
    }

    pub fn as_str(self) -> &'a str {
        self.name
    }
    pub fn kind(self) -> ResourceKind {
        self.kind
    }
    pub fn project(self) -> Option<&'a str> {
        self.project
    }

    pub fn parent_disk(self) -> Option<Self> {
        if self.kind != ResourceKind::DiskSnapshot {
            return None;
        }
        let (parent, _) = self.name.rsplit_once("/snapshots/")?;
        Self::parse(parent).ok()
    }

    /// The account owning this resource, in project/name form.
    pub fn account(self) -> Option<(&'a str, &'a str)> {
        if matches!(
            self.kind,
            ResourceKind::ServiceAccount | ResourceKind::ServiceAccountKey
        ) {
            let (project, rest) = self
                .name
                .strip_prefix("projects/")?
                .split_once("/service-accounts/")?;
            return Some((project, rest.split('/').next()?));
        }
        None
    }

    /// The ancestors which can carry a policy, from outermost to innermost.
    pub fn policy_ancestors(self) -> impl Iterator<Item = Self> {
        self.name.match_indices('/').filter_map(move |(end, _)| {
            let parent = Self::parse(&self.name[..end]).ok()?;
            (parent.kind != ResourceKind::Org).then_some(parent)
        })
    }
}

/// Prefix for backend keys staged by one KMS key. Its scope lets MetaStore
/// check cleanup intents without trusting a caller-supplied backend key name.
pub fn kms_staging_prefix(key: &str) -> String {
    use std::fmt::Write;
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, key.as_bytes());
    let mut prefix = String::from("cv-kms-");
    for byte in &digest.as_ref()[..16] {
        write!(prefix, "{byte:02x}").expect("writing to a string");
    }
    prefix.push('-');
    prefix
}

/// Metadata key for the live network record. Its JSON object carries the canonical `name`.
pub fn network_key(network: ResourceName<'_>) -> Result<Vec<u8>, InvalidResource> {
    if network.kind() != ResourceKind::Network {
        return Err(InvalidResource);
    }
    Ok(format!("/compute/{}", network.as_str()).into_bytes())
}

pub fn valid_id(value: &str) -> bool {
    let boundary = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    (1..=63).contains(&value.len())
        && value.as_bytes().first().is_some_and(boundary)
        && value.as_bytes().last().is_some_and(boundary)
        && value
            .as_bytes()
            .iter()
            .all(|byte| boundary(byte) || *byte == b'-')
}

/// Checks canonical node labels and reserves the fabric credential markers.
pub fn valid_node_id(id: &str) -> bool {
    valid_id(id)
        && !matches!(
            id,
            "cloudverve-fabric" | "cloudverve-meta" | "cloudverve-command"
        )
        && id.bytes().any(|byte| !byte.is_ascii_digit())
}

pub fn valid_project_id(value: &str) -> bool {
    (6..=30).contains(&value.len()) && value.as_bytes()[0].is_ascii_lowercase() && valid_id(value)
}

pub fn valid_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
}

pub fn parse_version(value: &str) -> Option<u64> {
    if value.starts_with('0') || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

/// Resolves the version selector before the caller applies version state and access checks.
pub fn resolve_secret_version(
    selector: &str,
    newest_enabled: Option<u64>,
    alias: impl FnOnce(&str) -> Option<u64>,
) -> Option<u64> {
    match selector {
        "latest" => newest_enabled,
        _ if valid_id(selector) && selector.as_bytes()[0].is_ascii_lowercase() => alias(selector),
        _ => parse_version(selector),
    }
    .filter(|version| *version != 0)
}

pub(crate) fn account_parts(value: &str) -> Option<(&str, &str)> {
    let (project, name) = value.split_once('/')?;
    (valid_project_id(project) && valid_id(name)).then_some((project, name))
}
