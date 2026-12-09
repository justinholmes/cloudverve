# Cloudverve control plane

Start with `cargo run -p cv-control -- --config control.toml`. The API supports
HTTP/1.1 and HTTP/2. External TCP listeners serve TLS 1.3 with
X25519MLKEM768 preferred. For a co-located HTTPS ingress, use a loopback TCP
listener or an owner-only Unix socket such as `unix:/run/cloudverve/control.sock`.
Put the socket in a directory owned by the API user or root with group and other
writes disabled. Configure the issuer as an HTTPS origin, optionally followed
by a trailing slash. Issuer path prefixes are rejected until issuer-derived
discovery routing is available.

## Configuration

```toml
profile = "evaluation"
listen = "192.0.2.10:8443"
issuer = "https://control.example.internal/"
audience = "control.example.internal"
signing_key_dir = "/etc/cloudverve/signing"
token_ttl_secs = 900

[tls]
cert = "/etc/cloudverve/tls/control-chain.pem"
key = "/etc/cloudverve/tls/control-key.pem"

[meta]
mode = "memory"
```

Set `CV_CONTROL__LISTEN`, `CV_CONTROL__ISSUER`, or other `CV_CONTROL__*`
variables to override settings in the file. A double underscore separates
nested keys. The listen address, issuer, audience, and signing key directory
are required. The token lifetime defaults to 900 seconds and accepts 1–3600
seconds. Use owner-only DER PKCS#8 Ed25519 `*.pk8` files in the signing directory.
Restart the server after key rotation. The newest key signs, and all loaded
keys appear in the JWKS and verify tokens.

The TLS certificate file contains the server certificate followed by any
intermediates. The PEM private key must be a regular, owner-only file owned by
the API user or root. `CV_CONTROL__TLS__CERT` and `CV_CONTROL__TLS__KEY` override
these paths. Omit the `tls` section for a plaintext loopback or Unix backend
behind the HTTPS ingress.

The default profile is `production` and the default metadata mode is `raft`.
Memory mode requires the `evaluation` profile and lasts for the life of the
process. For Raft, use `meta.mode = "raft"` and configure `MetaConfig` under
`meta.raft`. For example, the following metadata section configures a
single-node cluster with the listed TLS files.

```toml
[meta]
mode = "raft"

[meta.raft]
node_id = 1
listen = "192.0.2.10:7443"
data_dir = "/var/lib/cloudverve/meta"
cluster_token = "region-a-meta"
peer_identities = ["meta-a"]
service_client_ca = "/etc/cloudverve/raft-client/ca.pem"

[meta.raft.peer_assignments]
meta-a = "9d289dc1-589f-4497-9d9c-1b1042b76796"

[meta.raft.initial_members]
1 = "meta-a"

[meta.raft.peers.1]
addr = "meta.example.internal:7443"
node_id = "meta-a"

[meta.raft.tls]
ca = "/etc/cloudverve/raft/ca.pem"
cert = "/etc/cloudverve/raft/node.pem"
key = "/etc/cloudverve/raft/node.key"
```

Configure all MetaStore nodes with the same `cluster_token` and `initial_members`.
Set the same initial voter addresses and identities in `peers` on every
initial voter. Each initializes its local Raft log on first startup, and a
majority can elect a leader and commit the initial membership. Subsequent
starts use the persisted Raft membership. For example,
`CV_CONTROL__META__RAFT__DATA_DIR` overrides the metadata directory.

## Bootstrap and token exchange

For a cold regional deployment, follow the [first-control bootstrap order](BOOTSTRAP.md).

Start with `--init-admin --secret-file /run/cloudverve/admin-credential`.
Bootstrap creates `org`, `projects/first-project`, and
`projects/first-project/service-accounts/admin` in one transaction. The account
receives `org.admin` at the root and `project.owner` on the first project.
The credential file contains one line with the key ID and one-time secret. The
server exclusively creates the file with mode `0600`, syncs the file and its
parent directory before committing, and removes the file after a definitive
failed commit. Use `--stdout` instead of `--secret-file` to explicitly print
the generated credential before commit.

An existing bootstrap rejects initialization unless `--force-new-key` is
given with an output destination. Rotation revokes all existing keys for the
original enabled administrator in the same transaction. Pass
`--keep-existing-keys` to retain them. Every forced rotation advances the
credential epoch and invalidates previously issued tokens.

Send `POST /v1/token` with an `application/x-www-form-urlencoded` body and
`grant_type=client_credentials`. Supply the key ID and secret as the HTTP Basic
username and password, or send them in the `client_id` and `client_secret` form
fields. Use the returned `access_token` as a bearer token. A saturated hashing
queue returns HTTP 429 with a `Retry-After` header in seconds. Admission is
acquired before any metadata lookup and covers lookup, Argon2id verification,
and the successful credential's liveness checks. Failed credential hits and
misses perform the same Argon2id work. End-to-end timing can still vary due
to metadata lookup, state size, caching, and Raft load. The public
metadata endpoints are `/.well-known/openid-configuration`,
`/.well-known/oauth-authorization-server`, and `/v1/jwks`.

## Service identity

The controller reserves `cv-system` at startup before it serves project creation.
An existing tenant project or tombstone for that ID prevents startup.

Enable service token issuance with the `service_identity` settings. Bind this
listener on a dedicated TCP endpoint that terminates mTLS at the controller.
The advertised HTTPS URL must have the path `/v1/token`. All replicas use the
same issuer, issuing CA identities, and initial control registrations. Direct
exchange traffic to the Raft leader in the certificate's region. Set
`registry_region` to the region served by the controller's MetaStore. The
issuer checks the signed assignment UUID against that region's registry.
A replica that cannot obtain fresh authoritative state returns HTTP 503.

```toml
[service_identity]
listen = "192.0.2.10:8444"
endpoint = "https://services.example.internal:8444/v1/token"
registry_region = "region-one"

[service_identity.tls]
cert = "/etc/cloudverve/tls/services-chain.pem"
key = "/etc/cloudverve/tls/services-key.pem"

[service_identity.meta_client]
client_id = "meta-a-client"
issuer_ca = "/etc/cloudverve/tls/issuer-ca.pem"
token_endpoint = "https://services.example.internal:8444/v1/token"
token_server = { component = "issuer", assignment_id = "b56779e7-65d3-47c5-ba11-3b2046fb6c81" }

[service_identity.meta_client.identity]
cert = "/etc/cloudverve/raft-client/node.pem"
key = "/etc/cloudverve/raft-client/node.key"

[[service_identity.issuing_cas]]
region = "region-one"
component = "meta-client"
cert = "/etc/cloudverve/raft-client/ca.pem"

[[service_identity.issuing_cas]]
region = "region-one"
component = "control"
cert = "/etc/cloudverve/pki/region-one-control-ca.pem"

[[service_identity.controls]]
account = "controller"

[service_identity.controls.instance]
client_id = "control-one"
tls_client_auth_san_dns = "control-one"
resources = ["urn:cloudverve:node-agent"]

[service_identity.controls.instance.identity]
node_id = "control-one"
instance_id = "9d289dc1-589f-4497-9d9c-1b1042b76795"
assignment_id = "d2db141e-95c2-42ba-9bc2-aca90970166b"

[service_identity.controls.instance.identity.trust]
region = "region-one"
component = "control"
issuer_sha256 = "<base64url SHA-256 of the issuing CA certificate DER, without padding>"
```

Seed `meta-a-client` in `[[service_identity.components]]` with the same
account and instance fields as the control seed and resource
`urn:cloudverve:meta`. For each cluster member's client, grant direct and relay
`forward`, `read-index`, and `status` for its cluster digest and Raft sender.
Specify separate membership mutation grants for operator clients. Set
`[service_identity.local_clients.registry]` to the Registry instance's own
MetaStore client settings and seed it with direct and relay `forward` and
`read-index` grants. Grant only the regional node, registration result, and
retirement prefixes that Registry uses. Set `[service_identity.local_clients.control]`
and, when enabled, the corresponding `.kms` and `.secrets` sections to their
respective service client settings. Seed those instances with
`urn:cloudverve:control`. Use the same client settings fields as the
MetaStore client, including the token server's certificate-bound component
and assignment. Configure the exchange URL to reach the elected leader.
The service endpoint opens after the required seed is committed and checked.
For Probe callers that have yet to join, set `meta.raft.probe_members` to the
Raft ID and node ID pairs and include their certificate assignments in
`meta.raft.peer_assignments` and node IDs in `meta.raft.peer_identities`.

Provision each instance's key and leaf under the configured issuing CA for its
region and component. Use the credential kind's CN and DNS SAN profile, TLS client
authentication, and CA-signed subject attributes `organizationalUnitName`
for the component, `uid` (OID `0.9.2342.19200300.100.1.1`) for the instance
UUID, and `serialNumber` for the assignment UUID. Use separate issuing keys
for different trust domains and component kinds. Keep instance keys and
their issuance and renewal credentials isolated. The supported component
kinds are `control`, `node-agent`, `registry`, `meta-client`, `kms`, and `secrets`.

For service token exchange, present the registered leaf and send exactly
one `client_id` and `resource` with `grant_type=client_credentials`. The endpoint
uses TLS client authentication and rejects secrets and forwarded certificate
headers. The metadata alias identifies this endpoint. A controller can also
exchange its credential using the in-process `ServiceTokens::issue_in_process`
API. Both paths enforce the account UID and credential epoch, assignment,
issuing CA, and registration's resource allowlist.

| Resource URI | Access-token audience |
| --- | --- |
| `urn:cloudverve:registry` | `cv:registry` |
| `urn:cloudverve:node-agent` | `cv:node-agent` |
| `urn:cloudverve:meta` | `cv:meta` |
| `urn:cloudverve:control` | `cv:control` |

For storage commands, provision the controller's worker with a separate
`storage-worker` issuing CA and command credential. Give the worker its own
keyless system account, client ID, instance UUID and regional registry
assignment with the Control role. Seed the worker in
`[[service_identity.components]]` with the
`urn:cloudverve:node-agent` resource. Bootstrap binds `system.storage-worker`
to that account. Keep the worker's private key and renewal access scoped to
the worker.

For `StorageRecovery/FenceForRecovery` and `StorageRecovery/StopAttachment`,
use a `storage-worker` node credential and grant its registration the
`urn:cloudverve:control` resource. An existing deployment can register a
separate recovery instance on the dedicated storage-worker account.

An organization administrator creates system accounts and grants roles using
the IAM routes. To register an instance, POST to
`/v1/projects/cv-system/instance-registrations` with the same `instance`
fields shown above, the `account` in `cv-system/name` form, and `account_uid`.
DELETE `/v1/projects/cv-system/assignments/{assignment}` retires an assignment.
Use a fresh client ID, instance UUID, and assignment UUID for each replacement.
Bootstrap applies the initial registrations and grants once. It preserves
matching accounts and existing policy grants and stops on conflicts such as
a disabled seed account or a stale UID in its `system.control` binding.

For the configured region, `GET /v1/org/nodes` and `GET /v1/org/nodes/{node}`
return each node's UUID in `record.assignment.assignment_id`. Use that UUID
in `DELETE /v1/org/nodes/{node}?assignment_id={uuid}`. Node reads and deletion
require the matching `org:nodes.*` permission at `org`. A successful delete
can be replayed with the same UUID after the node name is reused. An
unretired UUID that differs from the current assignment returns
`FAILED_PRECONDITION`. Operator node routes can run on any healthy Raft
replica. Followers use the leader's read barrier and forward writes.

Run `cargo test --offline -p cv-control --bin cv-control node_routes_work_on_follower -- --ignored`
on the controller or another host with TCP loopback access. The test starts
a two-node Raft cluster to exercise actual follower reads and writes.

## IAM requests

Mutation request IDs are UUIDs. POST and PATCH accept `request_id` in the
JSON body. DELETE accepts it in the query string. Replays within 24 hours
return the original result. Key creation returns the original `key_id` on
replay and only the issuing response contains the one-time secret.

| Request | Behavior |
| --- | --- |
| `POST /v1/projects` | Accepts `project_id` and `request_id`. Creation requires `projects:projects.create` on `org`. The worker revalidates the original creator and commits the project and initial `project.owner` binding together. |
| `GET /v1/projects` | Lists projects with `projects:projects.list` checked on each project. |
| `GET /v1/org/operations/{id}` | Returns the creation operation to an organization admin or to its submitter with `org.project-creator`. |
| `POST /v1/org:get-policy` or `:set-policy` | Reads or updates the protected organization policy. An update must retain an active Organization Admin. |
| `GET` or `DELETE /v1/projects/{project}` | Reads or deletes a project. Deleted IDs remain reserved. |
| `POST /v1/projects/{project}:get-policy` | Returns the policy and its current etag. |
| `POST /v1/projects/{project}:set-policy` | Accepts `policy` with the current etag and `request_id`. An added role requires the caller to hold every permission in it at the binding scope, including inherited grants and the applicable service-specific policy permissions. |
| `POST /v1/projects/{project}:test-permissions` | Accepts a `permissions` array and returns the granted subset. Requires project read permission. |
| `GET` or `POST /v1/projects/{project}/service-accounts` | Lists service accounts or creates one using `account_id` and `request_id`. |
| `GET`, `PATCH`, or `DELETE /v1/projects/{project}/service-accounts/{account}` | Reads, changes `disabled` with the matching enable or disable permission, or deletes the account. |
| `GET` or `POST /v1/projects/{project}/service-accounts/{account}/keys` | Lists key metadata or creates an access key using `request_id`. |
| `GET /v1/projects/{project}/service-accounts/{account}/keys/{key_id}` | Reads metadata for an access key. |
| `POST /v1/projects/{project}/service-accounts/{account}/keys/{key_id}:disable` or `:enable` | Changes whether the key can be used to exchange tokens. |
| `DELETE /v1/projects/{project}/service-accounts/{account}/keys/{key_id}` | Revokes the named access key for this account using the `request_id` query parameter. |

Bind `org.admin` and `org.project-creator` at `org`. For a service account
appointed to a root role, key management, impersonation, policy writes and
lifecycle operations require root authority. Each appointment advances its
credential epoch and revokes its keys in the policy transaction. Issue a
fresh key afterward.

The organization must retain a live, enabled service account with a
UID-matching `org.admin` binding and at least one active key. Upstream users
and groups cannot satisfy this invariant because the control plane cannot
verify their ability to authenticate. Group bindings are inert in v1 while
the control plane has no group provider. Group integration is part of the
M8 console and identity-provider work. Wildcard selectors cannot authorize
root actions or privileged service-account operations. The token verifier
uses the configured issuer's signature and issuer check. A signed
`cv_federated_issuer` claim identifies an upstream issuer and excludes
that identity from the `authenticated` selector.

Service-account subjects use `sa:{project}/{account}` and access tokens
carry `cv_uid` and `cv_epoch`. Policy members store the account UID after
`#`. Removing or disabling a key prevents further token exchanges for
that key. Issued tokens are checked against their expiration, current
credential epoch and account liveness.

Write transactions compare the policy revisions and caller liveness used
for authorization.
A concurrent change to that state returns `409 ABORTED`. Project creation
workers report `pending_age_seconds` and warn when work remains pending for
at least 60 seconds.

The IAM policy methods also apply to service account resources and require the
matching service account permissions. A caller without the required permission
receives the same 403 for existing and missing resources. When the caller has
the required permission through an existing parent policy, a lookup for a
missing child returns 404. A caller can replay its own successful deletion
after the deleted resource and its policy become inaccessible.

## Key management

Configure the optional `kms` section to enable the KMS routes and the
lease-protected lifecycle worker. Configure two OpenBao certificate-auth
identities on a dedicated Transit mount for KMS backing keys.

```toml
[kms]
addr = "https://openbao.example.internal:8200"
ca_pem = "/etc/cloudverve/kms/ca.pem"
auth_mount = "cert"
transit_mount = "kms-transit"
clock_skew_allowance = 60

[kms.kms_crypto]
cert = "/etc/cloudverve/kms/crypto-chain.pem"
key = "/etc/cloudverve/kms/crypto-key.pem"

[kms.kms_lifecycle]
cert = "/etc/cloudverve/kms/lifecycle-chain.pem"
key = "/etc/cloudverve/kms/lifecycle-key.pem"
```

Bind the `kms_crypto` certificate role to this policy. The `update` grant on
encrypt permits use of existing keys.

```hcl
path "kms-transit/encrypt/cv-kms-*" { capabilities = ["update"] }
path "kms-transit/decrypt/cv-kms-*" { capabilities = ["update"] }
path "kms-transit/encrypt/cv-pm-*"  { capabilities = ["update"] }
path "kms-transit/decrypt/cv-pm-*"  { capabilities = ["update"] }
path "kms-transit/sign/cv-kms-*"    { capabilities = ["update"] }
path "kms-transit/hmac/cv-kms-*"    { capabilities = ["update"] }
path "kms-transit/verify/cv-kms-*"  { capabilities = ["update"] }
path "auth/token/renew-self"       { capabilities = ["update"] }
```

Bind the `kms_lifecycle` certificate role to this policy. Key reads return
public metadata, including public keys. The worker uses deletion only for
abandoned provisioning records. It uses trim for destroyed versions.

```hcl
path "kms-transit/keys/+"        { capabilities = ["create", "update", "read", "delete"] }
path "kms-transit/keys/+/import" { capabilities = ["create", "update"] }
path "kms-transit/keys/+/rotate" { capabilities = ["update"] }
path "kms-transit/keys/+/trim"   { capabilities = ["update"] }
path "kms-transit/wrapping_key"  { capabilities = ["read"] }
path "auth/token/renew-self"    { capabilities = ["update"] }

path "kms-transit/keys/+/config" {
  capabilities = ["update"]
  allowed_parameters = {
    "min_decryption_version" = []
    "min_encryption_version" = []
    "deletion_allowed"       = [true]
  }
}
```

Use a dedicated mount because the lifecycle policy uses `+` to match a
single key name on each route. Both policies omit export, backup, system
administration, and token creation. See [spec 0002](../../specs/0002-keys-on-openbao.md#openbao-policies).

All KMS requests require a bearer token. The base path is
`/v1/projects/{project}/regions/{region}/kms`.

| Relative path | Methods and request fields |
| --- | --- |
| `/key-rings` | GET lists rings. POST accepts `key-ring-id` and optional `labels`. |
| `/key-rings/{ring}` | GET reads a ring. POST to `:get-policy` or `:set-policy` reads or replaces its IAM policy. |
| `/key-rings/{ring}/keys` | GET lists keys. POST accepts `key-id`, `purpose`, `algorithm`, and optional `labels`, `protection`, `destroy-schedule-days` and `rotation-interval`. |
| `/key-rings/{ring}/keys/{key}` | GET reads a key. PATCH updates `labels` or `rotation-interval`. POST to `:update-primary-version` with a canonical `version` name. POST to `:get-policy` or `:set-policy` for IAM. |
| `/key-rings/{ring}/keys/{key}/versions` | GET lists versions. POST creates a version. |
| `/key-rings/{ring}/keys/{key}/versions/{version}` | GET reads a version. PATCH sets `state` to `enabled` or `disabled`. POST to `:destroy` or `:restore`. |
| `/import-jobs` | POST creates a job using `import-job-id` and canonical `target-key`. GET on `/import-jobs/{job}` reads its public wrapping key. |

A policy replacement takes `request_id` and `policy`, including the current
etag. Rotation intervals are in seconds. Set `rotation-interval` to null to
clear the schedule. The timestamps `rotate-at` and `restore-until` are Unix
seconds. The destruction window defaults to 30 days and accepts 1–120 days
at key creation.

While the destruction record is pending, GET and LIST derive `destroyed` only
when the replica's clock is strictly past `restore-until` plus
`kms.clock_skew_allowance`. The allowance defaults to 60 seconds and should
cover the maximum expected clock skew between control-plane replicas.
Restores use the exclusive `restore-until` deadline evaluated in the metadata
transaction using the Raft leader's clock. After that deadline, a version may
still read as `destroy-scheduled`, and restore returns `FAILED_PRECONDITION`
with the message `restore deadline passed`.

POST to `:encrypt` or `:decrypt` on a symmetric key with `plaintext` or
`ciphertext` and optional `additional-authenticated-data`. Use standard base64
for plaintext and AAD. Pass the returned ciphertext as an opaque string.
POST to `:decrypt` on an explicit asymmetric decryption version with a base64
RSA-OAEP SHA-256 `ciphertext`. POST to `:sign`, `:generate-mac`, or
`:verify-mac` on an explicit version with base64 `message`. Verification
also takes the opaque `mac` returned by generation. GET
`:get-public-key` on an asymmetric version for local verification or
asymmetric encryption. For BYOK, POST to `:import` on the bound key with
canonical `import-job`, `purpose`, `algorithm`, and base64 `wrapped-key`
in the OpenBao RSA-OAEP SHA-256 and AES-KWP format.


Add a `kms.importer` binding to the project policy with an `import_pair`
containing the canonical `job` and `key` names. The caller needs project
policy write access. A `kms.admin` grant on the enclosing key ring or project
authorizes delegation of a pair in that scope. `project.owner` supplies both
authorities. Creating and using the job still requires a matching importer
binding.

## Secrets

Configure an OpenBao KV v2 mount, a service certificate and the KMS Transit
backend to enable the authenticated Secrets routes. The client logs in on demand using the
configured cert auth mount. Set the KV mount's automatic version deletion
interval to zero and grant the service identity create, read, and update access to
`data/cloudverve/secrets/*` plus update access to
`destroy/cloudverve/secrets/*` within that mount. Preserve KV metadata for
destroyed paths so an in-flight write cannot recreate a destroyed payload.
[OpenBao KV v2 documentation](https://openbao.org/docs/secrets/kv/kv-v2/)

```toml
[secrets]
address = "https://openbao.example.internal"
ca = "/etc/cloudverve/secrets/ca.pem"
cert = "/etc/cloudverve/secrets/client.pem"
key = "/etc/cloudverve/secrets/client.key"
auth_mount = "cert"
kv_mount = "secret-kv"
timeout_secs = 3
```

| Request | Body or behavior |
| --- | --- |
| `GET /v1/projects/{project}/secrets` | Lists metadata in the project. |
| `POST /v1/projects/{project}/secrets` | Accepts `secret_id` and a `secret` settings object. |
| `GET`, `PATCH`, or `DELETE /v1/projects/{project}/secrets/{secret}` | Reads, updates, or deletes secret metadata. Delete destroys the payloads. PATCH accepts the settings fields directly. |
| `POST /v1/projects/{project}/secrets/{secret}:get-policy` or `:set-policy` | Reads the policy or replaces it using a `policy` object with its current etag. |
| `GET` or `POST /v1/projects/{project}/secrets/{secret}/versions` | Lists version metadata or adds a version with `{"data":"<base64>"}`. The decoded payload limit is 64 KiB. |
| `GET /v1/projects/{project}/secrets/{secret}/versions/{version}` | Returns metadata with the canonical numeric version name. |
| `POST /v1/projects/{project}/secrets/{secret}/versions/{version}:access` | Returns the canonical name and `payload.data`. Requires an explicit `secrets.accessor` grant. |
| `POST /v1/projects/{project}/secrets/{secret}/versions/{version}:enable`, `:disable`, or `:destroy` | Changes version state. Destroy permanently removes the payload and requires a JSON `request_id` UUID when the selector is an alias. |

The settings object accepts `labels`, `annotations`, `expire_time` as RFC 3339
or `ttl` in seconds, and `version_aliases` as a map from user alias to decimal
version ID string. The reserved alias `latest` selects the newest enabled
version. To retry an alias-based destroy, send the same selector and
`{"request_id":"<uuid>"}` body. The request ID binds to the version selected
by the first committed attempt, including when OpenBao returns HTTP 503.
`replication` accepts a `type` of `automatic` or `user-managed`.
For `user-managed`, supply `locations`. These settings record placement
intent for M13. Set `cmek` to the canonical name of a
`symmetric-encrypt` KMS key. Grant `kms.key-user` on that key to
`agent:{project}/secrets`, where `project` is the secret's project. Each
version records the exact wrapping key version selected when it was added.
Changing the selection applies to future secret versions. Omitting `cmek`
on create selects the platform-managed key for the project. The KMS lifecycle
identity creates that key on the first version write.

Set `rotation` to an object with `next_rotation_time` as RFC 3339 and
`rotation_period` in seconds, or set it to null to clear the schedule.
The default sink emits only a tracing event. A future sink can deliver the
event to a consumer that adds a new version. After downtime, the scheduler
emits one overdue event and advances to the next future interval. A retried
event carries the same secret name and scheduled time.
