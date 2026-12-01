# Cloudverve control plane

Start with `cargo run -p cv-control -- --config control.toml`. The API supports
HTTP/1.1 and HTTP/2. Terminate HTTPS at the ingress for the configured issuer URL
and forward requests to the API listener. With an issuer path prefix, the ingress
maps the advertised token and JWKS URLs to the corresponding `/v1` routes.

## Configuration

```toml
profile = "evaluation"
listen = "192.0.2.10:8080"
issuer = "https://control.example.internal/"
audience = "control.example.internal"
signing_key_dir = "/etc/cloudverve/signing"
token_ttl_secs = 900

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

Start with `--init-admin` to atomically create the `control-admin` project,
its owner `admin@control-admin.iam.cloudverve.internal`, and an access key.
The server prints one line containing the key ID and secret to stdout, then
serves the API. An existing bootstrap rejects another `--init-admin` invocation.
Use `--init-admin --force-new-key` to issue an additional key for the original,
enabled owner. Existing access keys remain active.

Send `POST /v1/token` with an `application/x-www-form-urlencoded` body and
`grant_type=client_credentials`. Supply the key ID and secret as the HTTP Basic
username and password, or send them in the `client_id` and `client_secret` form
fields. Use the returned `access_token` as a bearer token. A saturated hashing
queue returns HTTP 429 with a `Retry-After` header in seconds. The public
metadata endpoints are `/.well-known/openid-configuration`,
`/.well-known/oauth-authorization-server`, and `/v1/jwks`.

## IAM requests

Mutation request IDs are UUIDs. POST and PATCH accept `requestId` in the
JSON body. DELETE accepts it in the query string. Replays within 24 hours
return the original result. Key creation returns the original `keyId` on
replay and only the issuing response contains the one-time secret.

| Request | Behavior |
| --- | --- |
| `POST /v1/projects` | Accepts `projectId` and `requestId`. Creation requires `resourcemanager.projects.create` on `projects/control-admin`, and the caller becomes an owner of the new project. Poll `GET /v1/{operation.name}` for completion. |
| `GET` or `DELETE /v1/projects/{project}` | Reads or deletes a project. Deleted IDs remain reserved. |
| `POST /v1/projects/{project}:getIamPolicy` | Returns the policy and its current etag. |
| `POST /v1/projects/{project}:setIamPolicy` | Accepts `policy` with the current etag and `requestId`. Service account members require read permission on the referenced accounts. |
| `POST /v1/projects/{project}:testIamPermissions` | Accepts a `permissions` array and returns the granted subset. Requires project read permission. |
| `GET` or `POST /v1/projects/{project}/serviceAccounts` | Lists service accounts or creates one using `accountId` and `requestId`. |
| `GET`, `PATCH`, or `DELETE /v1/projects/{project}/serviceAccounts/{email}` | Reads, changes `disabled` with the matching enable or disable permission, or deletes the account. |
| `POST /v1/projects/{project}/serviceAccounts/{email}/keys` | Creates an access key using `requestId`. |

The IAM policy methods also apply to service account resources and require the
matching service account permissions. A caller without the required permission
receives the same 403 for existing and missing resources. When the caller has
the required permission through an existing parent policy, a lookup for a
missing child returns 404. A caller can replay its own successful deletion
after the deleted resource and its policy become inaccessible.
