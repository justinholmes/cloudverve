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

[meta.raft.peers]
1 = "meta.example.internal:7443"

[meta.raft.tls]
ca = "/etc/cloudverve/raft/ca.pem"
cert = "/etc/cloudverve/raft/node.pem"
key = "/etc/cloudverve/raft/node.key"
```

Initialize a new voter set once by passing `--init-raft` to one configured
node. Subsequent starts use the persisted Raft membership. For example,
`CV_CONTROL__META__RAFT__DATA_DIR` overrides the metadata directory.

## Bootstrap and token exchange

Start with `--init-admin --secret-file /run/cloudverve/admin-credential`.
Bootstrap creates `organizations/root`, `projects/first-project`, and
`admin@first-project.iam.cloudverve.internal` in one transaction. The account
receives Organization Admin and Service Account Key Admin at the root,
which lets it provision keys for newly promoted accounts. It receives Owner
on the first project. The credential file contains one line with the key ID and one-time secret. The
server exclusively creates the file with mode `0600`, syncs the file and its
parent directory before committing, and removes the file after a definitive
failed commit. Use `--stdout` instead of `--secret-file` to explicitly print
the generated credential before commit.

An existing bootstrap rejects initialization unless `--force-new-key` is
given with an output destination. Rotation revokes all existing keys for the
original enabled administrator in the same transaction. Pass
`--keep-existing-keys` to retain them. Every forced rotation advances the
credential epoch and invalidates previously issued tokens. For a Raft
cluster initialized before organization policies, the first rotation
installs the root grant when the original bootstrap identity is still an
enabled project owner. That promotion revokes every existing key and
requires omitting `--keep-existing-keys`.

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

## IAM requests

Mutation request IDs are UUIDs. POST and PATCH accept `requestId` in the
JSON body. DELETE accepts it in the query string. Replays within 24 hours
return the original result. Key creation returns the original `keyId` on
replay and only the issuing response contains the one-time secret.

| Request | Behavior |
| --- | --- |
| `POST /v1/projects` | Accepts `projectId` and `requestId`. Creation requires `resourcemanager.projects.create` on `organizations/root`. The caller becomes an owner of the new project. |
| `GET /v1/organizations/root/operations/{id}` | Returns the creation operation to its submitter or a caller holding project creation permission at the root. |
| `POST /v1/organizations/root:getIamPolicy` or `:setIamPolicy` | Reads or updates the protected organization policy. An update must retain an active Organization Admin. |
| `GET` or `DELETE /v1/projects/{project}` | Reads or deletes a project. Deleted IDs remain reserved. |
| `POST /v1/projects/{project}:getIamPolicy` | Returns the policy and its current etag. |
| `POST /v1/projects/{project}:setIamPolicy` | Accepts `policy` with the current etag and `requestId`. Service account members require read permission on the referenced accounts. |
| `POST /v1/projects/{project}:testIamPermissions` | Accepts a `permissions` array and returns the granted subset. Requires project read permission. |
| `GET` or `POST /v1/projects/{project}/serviceAccounts` | Lists service accounts or creates one using `accountId` and `requestId`. |
| `GET`, `PATCH`, or `DELETE /v1/projects/{project}/serviceAccounts/{email}` | Reads, changes `disabled` with the matching enable or disable permission, or deletes the account. |
| `POST /v1/projects/{project}/serviceAccounts/{email}/keys` | Creates an access key using `requestId`. |
| `DELETE /v1/projects/{project}/serviceAccounts/{email}/keys/{keyId}` | Revokes the named access key for this account using the `requestId` query parameter. |

Organization policies are inherited by projects and their resources.
`roles/resourcemanager.organizationAdmin` grants root policy management and
project creation and deletion. `roles/resourcemanager.projectCreator` grants
project creation. Bind both roles at `organizations/root`. For a service
account in a root binding, managing keys, impersonating the account, and
enabling, disabling or deleting it require the corresponding root permission.
Adding an account to another root role advances its credential epoch and
revokes its keys in the policy transaction. Issue a fresh key afterward.
Root policy updates reject new `allAuthenticatedUsers` bindings.
Group membership is unresolved by the control plane. The organization must
retain a usable administrator, either a user or an enabled service account
with an active key. Removing an individual key stops exchanges for that key.
Tokens already issued for that key remain subject to the credential epoch,
token TTL and account liveness checks.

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
