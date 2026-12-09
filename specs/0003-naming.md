# 0003 · Resource, identity and permission naming

- **Status** — Accepted
- **Milestone** — M2 (applies to all later milestones)

cloudverve defines its own public identifiers. This spec fixes the syntax of resource names, principals, permissions, roles and enumerated values used by the API, IAM policies, tokens and the CLI. Every crate and spec uses these forms.

## Principles

- Identifiers are lowercase ASCII unless a protocol-defined spelling is specified. Multi-word tokens use `-` (kebab case).
- Each kind of identifier has one syntax, distinct from the others, so a string can't be mistaken for another kind.
- Names are stable API. Changing one is a breaking change that needs a spec revision.

## Resource names

Match resource names against the complete templates below. Interpret `org`, `operations` and `kms` as literals only in their specified positions. Elsewhere apply the field's ID rule. For example, `projects/operations` is valid and `projects/org` fails the six-byte project ID minimum. Reject empty segments, trailing slashes and noncanonical case.

| Resource | Name |
| --- | --- |
| Organization (root) | `org` |
| Project | `projects/{project}` |
| Service account | `projects/{project}/service-accounts/{name}` |
| Service-account key | `projects/{project}/service-accounts/{name}/keys/{key-id}` |
| Virtual machine | `projects/{project}/zones/{zone}/vms/{vm}` |
| Disk | `projects/{project}/zones/{zone}/disks/{disk}` |
| Disk snapshot | `projects/{project}/zones/{zone}/disks/{disk}/snapshots/{snapshot}` |
| Network | `projects/{project}/networks/{network}` |
| Firewall rule | `projects/{project}/firewalls/{firewall}` |
| Bucket | `projects/{project}/buckets/{bucket}` |
| Key ring | `projects/{project}/regions/{region}/kms/key-rings/{key-ring}` |
| Key | `projects/{project}/regions/{region}/kms/key-rings/{key-ring}/keys/{key}` |
| Key version | `projects/{project}/regions/{region}/kms/key-rings/{key-ring}/keys/{key}/versions/{version}` |
| Import job | `projects/{project}/regions/{region}/kms/import-jobs/{job}` |
| Secret | `projects/{project}/secrets/{secret}` |
| Secret version | `projects/{project}/secrets/{secret}/versions/{version}` |
| Operation | `projects/{project}/operations/{uuid}`, or `org/operations/{uuid}` for organization-level work |

- Project IDs are 6–30 bytes and match `[a-z][a-z0-9-]*[a-z0-9]`. They are unique and never reused. Other IDs, including service-account names, are 1–63 bytes and match `[a-z0-9]([a-z0-9-]*[a-z0-9])?` unless specified otherwise.
- `{bucket}` is the complete bucket name. Atomically reserve it in the applicable namespace and bind it to its owning project. Reject collisions and names over 63 bytes after composition. Authorize from the stored ownership record. [Object storage tenancy](0001-v1-architecture.md#8-object-storage)
- Operation IDs use lowercase 36-byte hyphenated UUIDs in the form `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, where each `x` is a hexadecimal digit.
- Key and secret version IDs are canonical decimal integers in `1..18446744073709551615`, inclusive, with no leading zero. Secret version user aliases are 1–63-byte IDs starting with a letter and resolve to their assigned versions. Reserve `latest` for the newest enabled version. Resolve aliases before applying state, expiry and access checks. The resolved numeric version ID appears in the canonical name.

## Principals

Individual principals and groups are written `{kind}:{id}`. Bindings also support the selectors below.

| Kind | Form | Example |
| --- | --- | --- |
| User (from the upstream identity provider) | `user:{email}` | `user:alice@example.internal` |
| Group | `group:{email}` | `group:ops@example.internal` |
| Service account | `sa:{project}/{name}` | `sa:billing-prod/exporter` |
| Workload identity | `workload:{project}/{subject}` | `workload:billing-prod/vm-1234` |
| Service agent | `agent:{project}/{service}` | `agent:billing-prod/compute` |
| Any authenticated cloudverve principal | `authenticated` | `authenticated` |

- Split once at the kind colon. Reject non-ASCII before trimming outer ASCII whitespace from a user or group email. Accept one unquoted dot-atom local part and one DNS domain. Reject `/`, `#` and `:` in the address. Limit the local part to 64 bytes and the address to 254 bytes, then lowercase. The identity provider must map each canonical address to one identity per kind.
- Apply the resource project-ID and service-account name rules in principals. A workload subject is one 1–63-byte ID under the default ID rule. Agent services are `compute`, `storage` and `secrets`.
- Only a service-account binding member accepts one `#` followed by a lowercase 36-byte hyphenated UUID. Resolve an omitted UID atomically with the binding write and reject a supplied UID that differs from the live account's UID. Store the member as `sa:{project}/{name}#{uid}`. A binding to a deleted account renders as `deleted:sa:{project}/{name}#{uid}` and never matches.
- `authenticated` matches only principals issued by this cloudverve deployment, never externally federated identities.

## Permissions

A permission is written `{service}:{resource}.{verb}`. Services are `org`, `projects`, `iam`, `compute`, `storage`, `kms`, `secrets`, `operations` and `system`. Resources are plural nouns in kebab case. Verbs are `get`, `list`, `create`, `update`, `delete`, or an explicit action such as `encrypt` or `tunnel`.

Examples:
- `projects:projects.create`
- `iam:policies.set`
- `compute:vms.tunnel`
- `kms:keys.encrypt`
- `secrets:versions.access`

The role table defines the registered permission sets that `cv-iam` implements. Every permission in the table must be registered in `cv-iam` under its canonical spelling.

The node permission registry contains `org:nodes.get`, `org:nodes.list`, `org:nodes.cordon`, `org:nodes.drain` and `org:nodes.delete`. Evaluate every node operator request at `org` using the permission for that action. [Node registry](0004-node-agent-and-fabric.md#registry)

The M4 system permission registry contains `system:nodes.{register,renew,publish-inventory,report-event}`, `system:commands.{authorize,ping,describe}` and `system:registries.{write,manage-leases}`. Register these permissions in `cv-iam` and update its role fixture to match the exact grants and scopes below. Evaluate each system permission at `projects/cv-system` using direct grants there or inherited grants from `org`. Apply `system:commands.ping` to both `Ping` and `PingStream`. Limit `system:commands.authorize` to commands targeting the node of the authenticated agent. Limit registry writes and leases to the regional registry's records. [Internal RPC authorization](0007-service-identity.md#internal-rpc-authorization)

The tenant networking permission registry contains `compute:networks.{create,delete,get,list,update,use}` and `compute:firewalls.{create,delete,get,list,update}`. M5 adds canonical `Network` and `Firewall` resource kinds to `cv-iam`. Evaluate create and list at the project, and get, update, delete and network use at the named resource using inherited project grants. [Tenant networking IAM](0005-tenant-networking.md#iam)

The disk permission registry contains `compute:disks.{create,delete,get,list,update,use,create-snapshot,delete-snapshot,get-snapshot,list-snapshots,use-snapshot}`. Evaluate disk creation and listing only at the project, disk instance actions at the named disk, and snapshot actions only at the parent disk. A clone checks `compute:disks.use-snapshot` at the source snapshot's parent disk and `compute:disks.create` at the destination project. M6 adds the disk snapshot template to `cv-iam::ResourceName`, registers these permissions with their verb-specific targets and updates the `cv-iam` role fixture to match the table below. [Block storage IAM](0006-block-storage.md#iam)

The M6 system permission registry adds `system:commands.{execute-storage,validate-drbd}` for registered controller storage workers and `system:storage-keys.release` for the node agent assigned to the committed storage step. Evaluate these at `projects/cv-system`. [Storage RPC authorization](0007-service-identity.md#internal-rpc-authorization)

## Roles

A role is written `{service}.{name}`, with the name in kebab case. Permission service `projects` uses role prefix `project`. v1 offers only the predefined roles below.

Bind `org.admin`, `org.project-creator`, `org.node-viewer` and `org.node-admin` only at `org`. Evaluate project creation there. Project and descendant-resource bindings cannot grant organization-level authority. `org.admin` can administer the organization policy, read organization operations, delete any project and administer service-account keys across projects. At project scope, `project.owner` can delete only the bound project.

Store the initiating principal's stable identity on the creation operation `org/operations/{uuid}`. The creator can poll that operation using `operations:operations.get` from `org.project-creator`. Create the project and write the initial project policy binding that principal as the first `project.owner` in one transaction. Idempotent retries reuse the original operation and preserve the initial owner. A service-account creator is identified by its account UID.

Reserve `cv-system` atomically during bootstrap before ordinary project creation is enabled. Reject ordinary creation of `cv-system` in the project creation transaction before writing any first-owner binding. Stop an upgrade before enabling service identity if a tenant reservation or tombstone exists for that ID. [System project bootstrap](0007-service-identity.md#bootstrap-and-failover)

Project and resource grants apply at the bound resource and below it where the permission applies. Check ordinary collection requests at the collection's parent, using grants from its ancestors where applicable. Authorize project listing exclusively at each candidate project, where `project.viewer` grants `projects:projects.list`. Return only projects for which the caller holds that permission. Reject a binding whose role is invalid at the target scope.

Each row specifies the complete permission set. Braces expand to one permission per verb, so `projects:projects.{get,list}` means `projects:projects.get` and `projects:projects.list`. A role referenced in the permission column contributes exactly its listed grants, including their conditions. The binding scope always comes from the row being granted. Implement these sets as explicit grants in `cv-iam` so additions to the permission registry do not implicitly expand any role.

| Role | Valid binding scopes | Exact permission set |
| --- | --- | --- |
| `org.admin` | `org` | `org:policies.{get,set}`, `projects:projects.{create,delete}`, `iam:service-accounts.{disable,enable,delete,set-policy}` and `iam:service-account-keys.{create,delete,disable,enable,get,list}` on every service account in the organization (required for root-bound accounts), `operations:operations.get` (organization operations) |
| `org.project-creator` | `org` | `projects:projects.create`, `operations:operations.get` (the caller's own project-creation operations) |
| `org.node-viewer` | `org` | `org:nodes.{get,list}` |
| `org.node-admin` | `org` | `org:nodes.{get,list,cordon,drain,delete}` |
| `system.node-agent` | `projects/cv-system`, `org` | `system:nodes.{register,renew,publish-inventory,report-event}`, `system:commands.authorize` (commands targeting the authenticated agent's own node), `system:storage-keys.release` |
| `system.control` | `projects/cv-system`, `org` | `system:commands.{ping,describe,ensure-project-network,attach-vm-network,detach-vm-network,apply-project-firewall,remove-project-network,describe-project-network}` |
| `system.storage-worker` | `projects/cv-system`, `org` | `system:commands.{execute-storage,validate-drbd}` |
| `system.compute` | `projects/cv-system`, `org` | `system:workload-identities.mint` (live, assigned workloads only) |
| `system.registry` | `projects/cv-system`, `org` | `system:registries.{write,manage-leases}` |
| `system.iam-client` | `projects/cv-system`, `org` | `system:permissions.authorize` |
| `system.secrets-envelope` | `projects/cv-system`, `org` | `system:envelopes.{check-cmek,new-dek,unwrap}` |
| `project.owner` | Project | `project.editor`, `projects:projects.{delete,update}`, `iam.policy-admin`, `iam.sa-admin`, `iam.sa-policy-admin`, `iam.sa-user`, `iam.sa-key-admin`, `iam.sa-token-creator`, `compute.admin`, `compute.tunnel-user`, `storage.admin`, `kms.admin`, `kms.key-user`, `kms.signer`, `kms.public-key-reader`, `secrets.admin`, `secrets.policy-admin` |
| `project.editor` | Project | `project.viewer`, `compute:disks.{create,delete,update,use}`, `compute:firewalls.{create,delete,update}`, `compute:networks.{create,delete,update,use}`, `compute:vms.{create,delete,update}`, `storage:buckets.{create,delete,update}`, `storage.object-writer`, `storage:objects.{delete,update}`, `kms:key-rings.create`, `kms:keys.{create,update}`, `secrets:secrets.{create,delete,update}` |
| `project.viewer` | Project | `projects:projects.{get,list}`, `iam:policies.get`, `iam:roles.{get,list}`, `iam:service-accounts.{get,list}`, `iam:service-account-keys.{get,list}`, `compute.viewer`, `storage:buckets.{get,list}`, `storage.object-reader`, `kms.viewer`, `secrets.viewer`, `operations:operations.get` (project operations) |
| `iam.policy-admin` | Project | `projects:projects.get`, `iam:policies.{get,set}` |
| `iam.sa-admin` | Project, service account | `iam:service-accounts.{create,delete,disable,enable,get,get-policy,list,update}` |
| `iam.sa-policy-admin` | Project, service account | `iam:service-accounts.{get-policy,set-policy}` |
| `iam.sa-user` | Project, service account | `iam:service-accounts.act-as` |
| `iam.sa-key-admin` | Project, service account | `iam:service-account-keys.{create,delete,disable,enable,get,list}` |
| `iam.sa-token-creator` | Project, service account | `iam:service-accounts.{mint-access-token,mint-id-token,sign-blob,sign-jwt}` |
| `compute.admin` | Project, VM, disk | `compute.vm-admin`, `compute.disk-admin`, `compute:firewalls.{create,delete,get,list,update}`, `compute:networks.{create,delete,update}`, `compute:vms.set-policy` |
| `compute.vm-admin` | Project, VM | `compute:disks.{create,delete,get,list,update,use}`, `compute:networks.{get,list,use}`, `compute:vms.{create,delete,get,get-policy,list,reset,serial,start,stop,update}`, `compute:zones.{get,list}` |
| `compute.viewer` | Project, VM, disk | `compute.disk-viewer`, `compute:firewalls.{get,list}`, `compute:networks.{get,list}`, `compute:vms.{get,list}`, `compute:zones.{get,list}` |
| `compute.disk-admin` | Project, disk | `compute.disk-viewer`, `compute.disk-user`, `compute:disks.{create,delete,update,create-snapshot,delete-snapshot,use-snapshot}` |
| `compute.disk-viewer` | Project, disk | `compute:disks.{get,list,get-snapshot,list-snapshots}` |
| `compute.disk-user` | Project, disk | `compute:disks.use` |
| `compute.tunnel-user` | Project, VM | `compute:vms.tunnel` |
| `compute.network-admin` | Project | `compute:networks.{create,delete,get,list,update,use}`, `compute:firewalls.{create,delete,get,list,update}`, `operations:operations.get` (the caller's own firewall mutation operations in the bound project) |
| `compute.network-viewer` | Project | `compute:networks.{get,list}`, `compute:firewalls.{get,list}` |
| `storage.admin` | Project, bucket | `storage:buckets.{create,delete,get,get-policy,list,set-policy,update}`, `storage:multipart-uploads.{abort,complete,create,list,list-parts,upload-part}` (any upload in scope), `storage.object-admin` |
| `storage.object-admin` | Project, bucket | `storage.object-writer`, `storage:objects.{delete,get,list,update}`, `storage:object-versions.{delete,get,list}`, `storage:multipart-uploads.{abort,list}` (any upload in scope) |
| `storage.object-reader` | Project, bucket | `storage:objects.{get,list}`, `storage:object-versions.{get,list}` |
| `storage.object-writer` | Project, bucket | `storage:objects.create`, `storage:multipart-uploads.create`, `storage:multipart-uploads.{abort,complete,list-parts,upload-part}` (only uploads initiated by the caller) |
| `kms.admin` | Project, key ring, key | `kms.viewer`, `kms:key-rings.{create,get-policy,set-policy}`, `kms:keys.{create,get-policy,set-policy,update}`, `kms:versions.{create,destroy,restore,update}` |
| `kms.importer` | One import job and one target key, bound as a pair | `kms:import-jobs.{create,get}` (bound job), `kms:keys.import` (bound target key) |
| `kms.key-user` | Project, key ring, key | `kms:keys.{decrypt,encrypt}` |
| `kms.signer` | Project, key ring, key | `kms:keys.{generate-mac,sign,verify-mac}` |
| `kms.public-key-reader` | Project, key ring, key | `kms:versions.get-public-key` |
| `kms.viewer` | Project, key ring, key | `kms:key-rings.{get,list}`, `kms:keys.{get,list}`, `kms:versions.{get,list}` |
| `secrets.admin` | Project, secret | `secrets.viewer`, `secrets.version-adder`, `secrets:secrets.{create,delete,update}`, `secrets:versions.{destroy,disable,enable}` |
| `secrets.accessor` | Project, secret | `secrets:versions.access` |
| `secrets.policy-admin` | Project, secret | `secrets:secrets.{get-policy,set-policy}` |
| `secrets.version-adder` | Project, secret | `secrets:versions.add` |
| `secrets.viewer` | Project, secret | `secrets:secrets.{get,list}`, `secrets:versions.{get,list}` |

`project.editor` includes `project.viewer` plus the explicitly listed resource-management permissions. It grants no policy writes, project deletion, tunnel or serial access, secret payload reads, cryptographic use, service-account impersonation, token minting, signing or service-account credential management. Service-account key reads expose only metadata. New permissions require explicit inclusion.

### Delegation

No role may combine `set-policy` authority with grants that let its holder escalate past its own permissions. Reject policy edits that expand the caller's effective permissions or delegation authority, including through groups, binding selectors or principals the caller can act as. Evaluate the caller's combined grants when checking the proposed change.

Require permission to set the policy being changed. Granting authority to impersonate a service account, manage its credentials or change its policy also requires `iam:service-accounts.set-policy`. Delegating VM tunnel access or VM policy writes requires `compute:vms.set-policy`, which only `compute.admin` and `project.owner` hold. Delegating secret payload access or secret policy writes requires `secrets:secrets.set-policy`, which only `secrets.policy-admin` and `project.owner` hold. Check the corresponding permission at the scope of the grant, including for project-wide bindings and composite roles that confer those permissions. `iam.sa-admin`, `compute.vm-admin` and `secrets.admin` perform lifecycle operations within their listed grants. Payload reads require an explicit `secrets.accessor` grant, including for project owners.

Delegating a networking role requires `iam:policies.set` at the project and authority covering each delegated grant, including its scope and conditions. Account for grants reachable through assumable accounts when checking whether delegation expands the caller's authority.

A disk policy write requires `iam:policies.set` at the disk's project. Reject any disk or project policy change that lets the caller combine source `compute:disks.use-snapshot` and destination `compute:disks.create` beyond the caller's effective authority, directly or through groups, selectors or assumable accounts. Evaluate both sides with the policy revisions used to condition the write.

Only `org.admin` may delegate `org.admin`. Authorize root policy writes with `org:policies.set` at `org`, including appointment and removal of organization admins. Apply the `iam:service-accounts.set-policy` delegation rule above to project and service-account policies. Promoting a service account into any root binding atomically revokes all of its existing keys and increments its credential epoch, so every key and token issued before promotion stops working. Require root permissions for subsequent key issuance. When the appointee is a service account, the root policy write also binds that account as root-bound, so later key, impersonation and lifecycle operations on it require root permissions. Enforce the last-usable-admin invariant atomically with each root policy write. The resulting policy must leave at least one live principal able to authenticate and exercise `org.admin`.

The same invariant applies to every operation that can remove a usable organization admin: disabling or deleting a service account, disabling, deleting or revoking its keys, and changing a root-bound account's policy. These operations on a root-bound account require the matching permission at `org` (`iam:service-accounts.{disable,delete,set-policy}` or `iam:service-account-keys.{delete,disable}` for key revocation), held by `org.admin`; project-scoped roles such as `iam.sa-admin` can't perform them. Each such operation checks the invariant atomically in its own transaction and fails with `FAILED_PRECONDITION` if it would leave no usable organization admin.

Authorize management of system registrations, accounts and bindings with an explicit `org.admin` check at `org`. Grant system roles only to explicit live `sa:cv-system/{name}#{uid}` members. Reject tenant policy references to system principals. Reject system-account keys and impersonation. Apply the root-binding promotion and last-usable-admin rules to system management operations. [System registrations](0007-service-identity.md#system-project-and-client-registrations)

### Resource-specific authorization

- Disk or network attachment requires `compute:vms.create` at the parent project for a new VM or `compute:vms.update` at the existing VM, plus `compute:disks.use` or `compute:networks.use` on each stored resource. For network attachment, require the VM and network to belong to the same project even when the caller has grants in both, and compare the IAM epoch and resource ownership revisions in the allocation transaction. `project.editor` and `compute.vm-admin` grant both use permissions within their binding scopes.
- For the conditional operation grant in `compute.network-admin`, persist the operation kind, canonical firewall target and stable submitter identity. Authorize polling under that grant only for a firewall mutation in the bound project submitted by the caller. Use the account UID as part of the stable identity for service accounts.
- In M6, key disk policies in `cv-iam` by the live disk UID. Create an empty policy atomically with the disk, retire it atomically with deletion and condition policy writes on that UID. Resolve the UID from the committed disk record for authorization and policy access. [Block storage IAM](0006-block-storage.md#iam)
- Starting a multipart upload checks `storage:multipart-uploads.create` at the bucket and `storage:objects.create` on the destination. Store the initiating principal's stable identity, bucket and object key with the upload ID. The writer grants to upload a part, list parts, complete or abort apply only when the caller, bucket, object key and upload ID match the record. Completion also checks `storage:objects.create` on the destination. `storage.object-admin` may list and abort any upload within its grant scope. `storage.admin` can manage any upload within its grant scope. `storage.object-reader` can get and list object versions. Version deletion requires `storage:object-versions.delete`.
- Store a `kms.importer` binding in the project policy with one preselected import job and one existing target key in the same project and region. The binding authorizes creation of that exact job before it exists. Record the target key on job creation and require the same job and target pair on import. Permissions from different bindings cannot be combined to authorize a different pair. [Bring your own key](0002-keys-on-openbao.md#bring-your-own-key)

`kms.signer` grants asymmetric signing and MAC generation and verification. Asymmetric verification uses a separately retrieved public key. `kms.public-key-reader` grants retrieval for enabled asymmetric versions.

## Enumerated values

API enum values are kebab case.

| Field | Values |
| --- | --- |
| Key purpose | `symmetric-encrypt`, `asymmetric-sign`, `asymmetric-decrypt`, `mac` |
| Key version state | `enabled`, `disabled`, `destroy-scheduled`, `destroyed` |
| Key protection | `software` |
| Secret version state | `enabled`, `disabled`, `destroyed` |
| Secret replication | `automatic`, `user-managed` |
| Operation state | `pending`, `running`, `done` |
| Firewall direction | `ingress`, `egress` |
| Firewall action | `allow`, `deny` |
| Firewall protocol | `any`, `tcp`, `udp`, `icmp` |
| Disk type | `local`, `zonal` |
| Disk replica layout | `single`, `two-diskful`, `three-diskful` |
| Disk performance class | `standard`, `performance` |
| Disk attachment method | `nvme-tcp`, `drbd-diskless` |

The gRPC `status` field uses protocol-defined uppercase names such as `INVALID_ARGUMENT`, `PERMISSION_DENIED` and `RESOURCE_EXHAUSTED`, with the matching HTTP code. Error reasons use kebab case, such as `insufficient-capacity`.

## Tokens

The access token `sub` claim identifies a live individual principal using its canonical principal string, such as `sa:billing-prod/exporter`. Require `cv_uid` and `cv_epoch` in service-account tokens and validate both against the current account. `authenticated` and `deleted:` forms are binding selectors only.

## Verification

- `cv-iam` tests parse and render every principal kind and binding selector, reject non-ASCII input and malformed forms, and verify service-account UID binding and token checks.
- CI checks the exact registered permission sets, each predefined role's valid binding scopes, the editor exclusions and rejection of legacy spellings.
- Authorization tests cover per-project listing, atomic first-owner creation and creator-only polling under `org.project-creator`, both VM attachment checks and policy delegation through direct, project-wide and composite bindings. Test organization admin appointment, removal and preservation of the last usable admin. Exercise writer multipart ownership including part listing, object-admin listing and abort within scope, read-only version access and import-job and target-key pairing.
- Check node permissions at `org` for both node roles, reject their bindings at project and descendant scopes, and deny every node operator action to a caller whose only grant is `project.owner`.
- Check the exact system permission sets and the `cv-iam` role fixture, direct grants at `projects/cv-system` and inheritance from `org`. Reject system role bindings at other scopes or to anything except an explicit live UID-bound system account.
- Verify `system:commands.authorize` for the authenticated agent's own node and deny lookups for other nodes, including nodes with the same ID in another region.
- Check exact networking role grants and scope, inherited access to canonical targets and same-project attachment even with grants in both projects. Test that the network-admin operation grant permits polling only the caller's own firewall mutations in the bound project, including denial after service-account deletion and recreation.
- Verify that neither networking role alone permits policy writes, VM attachment, tunnel access or token minting. Deny delegation without project policy-write authority and coverage of every delegated grant. Test denial when a caller delegates `compute:networks.use` to an assumable account whose existing VM update authority in that project exceeds the caller's.
- Check expanded grants against the role table. Verify that `project.viewer` and `project.editor` can read and list snapshots and are denied snapshot mutations and `compute:disks.use-snapshot`. Deny every snapshot action to `compute.vm-admin` alone. Check disk create and list only at project scope and snapshot actions only at the parent disk. Reject disk role bindings at a VM or snapshot.
- Test that an old binding and a delayed policy write confer no access after disk deletion and recreation. Test clone delegation with either permission granted last, including through groups, selectors, assumable accounts and composite roles.
- Identifier-format tests cover complete resource templates, ID limits, version and alias resolution, enum values and the protocol spelling of `status`.

## Revisions

2026-12-02 — Accepted after review with explicit role grants and scopes, canonical resource and principal validation, and storage and key naming rules.

2026-12-02 — Clarified project bootstrap, delegation and resource-scoped authorization after re-review.

2026-12-02 — Registered node operator permissions and the organization-scoped `org.node-viewer` and `org.node-admin` roles.

2026-12-02 — Registered M5 network and firewall names, made the existing networking permissions explicit, and added project-scoped networking roles and firewall enum values.

2026-12-02 — Specified M5 network attachment authorization and delegation checks and scoped firewall operation polling to the network administrator's own submissions.

2026-12-02 — Registered M6 disk snapshot names and permissions, disk roles and disk enum values.

2026-12-02 — Specified disk policy UID binding, clone delegation and verb-specific authorization targets for M6.

2026-12-02 — Reserved `cv-system` at bootstrap and registered M4 system permissions, roles and binding rules for service identity.

2026-12-02 — Granted `system:commands.authorize` to `system.node-agent` for command decisions targeting the authenticated agent's own node.

2026-12-02 — Clarified that both `Ping` and `PingStream` use `system:commands.ping`.
