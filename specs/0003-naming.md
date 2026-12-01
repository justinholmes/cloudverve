# 0003 · Resource, identity and permission naming

- **Status** — Draft
- **Milestone** — M2 (applies to all later milestones)

cloudverve defines its own public identifiers. This spec fixes the syntax of resource names, principals, permissions, roles and enumerated values used by the API, IAM policies, tokens and the CLI. Every crate and spec uses these forms.

## Principles

- Identifiers are lowercase ASCII. Multi-word tokens use `-` (kebab case).
- Each kind of identifier has one syntax, distinct from the others, so a string can't be mistaken for another kind.
- Names are stable API. Changing one is a breaking change that needs a spec revision.

## Resource names

A resource name is a `/`-separated path of `collection/id` pairs. Collections are plural nouns. IDs follow the rules of their collection.

| Resource | Name |
| --- | --- |
| Organization (root) | `org` |
| Project | `projects/{project}` |
| Service account | `projects/{project}/service-accounts/{name}` |
| Service-account key | `projects/{project}/service-accounts/{name}/keys/{key-id}` |
| Virtual machine | `projects/{project}/zones/{zone}/vms/{vm}` |
| Disk | `projects/{project}/zones/{zone}/disks/{disk}` |
| Bucket | `projects/{project}/buckets/{bucket}` |
| Key ring | `projects/{project}/regions/{region}/kms/key-rings/{key-ring}` |
| Key | `…/key-rings/{key-ring}/keys/{key}` |
| Key version | `…/keys/{key}/versions/{version}` |
| Secret | `projects/{project}/secrets/{secret}` |
| Secret version | `projects/{project}/secrets/{secret}/versions/{version}` |
| Operation | `projects/{project}/operations/{uuid}`, or `org/operations/{uuid}` for organization-level work |

Project IDs: 6–30 characters, `[a-z][a-z0-9-]*[a-z0-9]`, unique and never reused. Other IDs: 1–63 characters, `[a-z0-9]([a-z0-9-]*[a-z0-9])?`, unless the collection states otherwise. Key versions and secret versions are positive integers.

## Principals

A principal is written `{kind}:{id}`.

| Kind | Form | Example |
| --- | --- | --- |
| User (from the upstream identity provider) | `user:{email}` | `user:alice@example.internal` |
| Group | `group:{email}` | `group:ops@example.internal` |
| Service account | `sa:{project}/{name}` | `sa:billing-prod/exporter` |
| Workload identity | `workload:{project}/{subject}` | `workload:billing-prod/vm-1234` |
| Service agent | `agent:{project}/{service}` | `agent:billing-prod/compute` |
| Any authenticated cloudverve principal | `authenticated` | `authenticated` |

- Principals are ASCII only. Emails are lowercased and trimmed.
- In stored bindings, a service-account principal is bound to the account's UID, written `sa:{project}/{name}#{uid}`. Clients may omit `#{uid}` on write; the server resolves it. A binding to a deleted account renders as `deleted:sa:{project}/{name}#{uid}` and never matches.
- `authenticated` matches only principals issued by this cloudverve deployment, never externally federated identities.

## Permissions

A permission is written `{service}:{resource}.{verb}`. Services are `org`, `projects`, `iam`, `compute`, `storage`, `kms`, `secrets` and `operations`. Resources are plural nouns in kebab case. Verbs are `get`, `list`, `create`, `update`, `delete`, or an explicit action such as `encrypt` or `tunnel`.

Examples:
- `projects:projects.create`
- `iam:policies.set`
- `compute:vms.tunnel`
- `kms:keys.encrypt`
- `secrets:versions.access`

The full registry lives in `cv-iam` and is the authority; tests assert that every role refers only to registered permissions.

## Roles

A role is written `{service}.{name}`, with the name in kebab case. v1 roles are predefined; custom roles are not offered.

| Role | Grants |
| --- | --- |
| `org.admin` | Organization policy, project create and delete, root-level service-account key administration |
| `org.project-creator` | `projects:projects.create` |
| `project.owner` | All permissions within the project |
| `project.editor` | Create, update and delete on project resources. Excludes: policy changes, project deletion, VM tunnelling and serial console, secret payload access, KMS cryptographic use, service-account impersonation and key creation |
| `project.viewer` | `get` and `list` on project resources. Excludes secret payloads and cryptographic use |
| `iam.policy-admin` | Read and set the project IAM policy |
| `iam.sa-admin`, `iam.sa-user`, `iam.sa-key-admin`, `iam.sa-token-creator` | Manage, act as, manage keys for, and mint tokens for service accounts |
| `compute.admin`, `compute.vm-admin`, `compute.viewer`, `compute.tunnel-user` | Compute administration, VM lifecycle, read-only access, and tunnel access |
| `storage.admin`, `storage.object-admin`, `storage.object-reader`, `storage.object-writer` | Bucket and object access |
| `kms.admin`, `kms.key-user`, `kms.signer`, `kms.public-key-reader`, `kms.viewer` | Key administration, encrypt and decrypt, sign and verify, public-key retrieval, read-only access |
| `secrets.admin`, `secrets.accessor`, `secrets.version-adder`, `secrets.viewer` | Secret administration, payload access, adding versions, read-only access |

## Enumerated values

API enum values are kebab case.

| Field | Values |
| --- | --- |
| Key purpose | `symmetric-encrypt`, `asymmetric-sign`, `asymmetric-decrypt`, `mac` |
| Key version state | `enabled`, `disabled`, `destroy-scheduled`, `destroyed` |
| Key protection | `software` |
| Secret version state | `enabled`, `disabled`, `destroyed` |
| Operation state | `pending`, `running`, `done` |

Error responses use gRPC status names (for example `INVALID_ARGUMENT` and `PERMISSION_DENIED`) as their `status` field, with the matching HTTP code.

## Tokens

The access token `sub` claim is the canonical principal string, for example `sa:billing-prod/exporter`. Service-account tokens also carry `cv_uid` and `cv_epoch`.

## Verification

- `cv-iam` tests parse and render every principal kind, reject non-ASCII input and malformed forms, and assert the role catalogue's permission references.
- An identifier-format test fails CI if a role, permission or enum value doesn't match the syntax above.
