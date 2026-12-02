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
