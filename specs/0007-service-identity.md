# 0007 · Service identity: mTLS and OIDC service-account tokens

- **Status** — Draft
- **Milestone** — M4 (applies to every later milestone)

Every cloudverve component authenticates to every other component twice: with its mutually authenticated TLS certificate, and with a short-lived OIDC JWT for its own service account, bound to that certificate. Authorization uses cloudverve IAM roles granted to the service account. No component trusts another because of its network location, its host or a role recorded outside IAM.

## Principles

- **Two factors on every call.** The transport proves *which host and credential* is calling (mTLS, specs 0002 and 0004). The token proves *which service account* is calling, and IAM decides *what it may do*.
- **One identity system.** Component identities are cloudverve service accounts (spec 0003 principal `sa:{project}/{name}`) in the IAM model that also serves tenants. Revocation, disabling and credential epochs work the same way.
- **Tokens are useless without the key.** Every service token is bound to the TLS client certificate it was issued for. A token presented over a connection with a different certificate is rejected.
- **No ambient authority.** A certificate alone authorizes nothing beyond requesting a token and the exceptions listed below.

## Service accounts

- Component service accounts live in the reserved system project `cv-system` [design]. Tenants can't create, modify, bind or impersonate principals in `cv-system`. Only `org.admin` can manage its policy.
- Each component kind has one service account. Instances of a component on different hosts share the account, and each instance's tokens are bound to its own host certificate.

| Component | Service account | Typical roles |
| --- | --- | --- |
| Control plane (API, controllers, schedulers) | `sa:cv-system/control` | per controller, as defined by each milestone |
| Node agent | `sa:cv-system/node-agent` | report its own node's facts to the registry |
| Registry service | `sa:cv-system/registry` | write the node registry |
| KMS and Secrets services | `sa:cv-system/kms`, `sa:cv-system/secrets` | use their OpenBao identities (spec 0002) |
| Storage agent functions | `sa:cv-system/storage-agent` | storage commands on its own node |
| Network agent functions | `sa:cv-system/network-agent` | network commands on its own node |

- Component roles are predefined in spec 0003's role table under the `system.` prefix (for example `system.node-agent`) and are bindable only in `cv-system` or at `org`. Each role's permissions are the minimum its component needs, defined by the milestone that introduces the calls.

## Token issuance

- The issuer is cloudverve's token service (`cv-token` in the control plane), with the issuer URL, discovery and JWKS of spec 0002/M2. The control plane signs its own service tokens in process.
- A component obtains a token with the OAuth 2.0 client-credentials grant over mTLS (RFC 8705 `tls_client_auth`): the client authenticates with its certificate only. No shared secrets exist for components.
- The token endpoint maps the certificate to the component's service account. The mapping is operator-controlled: a certificate's credential kind (spec 0004: node, meta-peer, command) and node ID select the service account and must match an enabled binding in `cv-system`.
- Tokens:
  - `typ` = `at+jwt`, `iss` = the cloudverve issuer, `sub` = the service-account principal, plus `cv_uid` and `cv_epoch` as for every service account (spec 0003);
  - `aud` = the target component's audience (`cv:control`, `cv:node-agent`, `cv:registry`, …); one audience per token;
  - `cnf` = `{ "x5t#S256": <base64url SHA-256 of the client certificate DER> }`;
  - `cv_node` = the node ID from the certificate;
  - lifetime 10 minutes [design]; clients refresh at 2/3 of the lifetime.
- The issuer refuses tokens for disabled, deleted or epoch-mismatched accounts and for retired nodes.

## Verification on every call

A server accepts a call only if all of these hold:

1. The TLS connection is mutually authenticated against the configured trust roots, with the credential kind required by the service (spec 0004).
2. The request carries exactly one bearer token, which verifies under the issuer's current JWKS: signature, `typ`, `iss`, `aud` = this service, `exp`/`nbf` with 60 s leeway, and `cnf.x5t#S256` = the thumbprint of the client certificate on this connection.
3. `cv_node` equals the node ID in the client certificate.
4. The service account is live (`cv_uid` and `cv_epoch` match the current record, and the account is enabled). Servers may cache this check for at most 30 seconds [design], and must invalidate on the IAM epoch change.
5. IAM authorizes the method's permission for the service account on the target resource, including any per-node scoping rule the method defines (for example, an agent may report only for its own node).

Failures return `UNAUTHENTICATED` (1–4) or `PERMISSION_DENIED` (5), with generic messages.

## Exceptions

- **Raft replication** (AppendEntries, Vote, PreVote, InstallSnapshot) between MetaStore peers uses mTLS with meta-peer credentials and the peer allowlist only (spec 0004), so consensus never depends on the token service. MetaStore `Forward`, admin and every other MetaStore client call require a token.
- **Token acquisition** itself is authenticated by the client certificate only.
- **Bootstrap:** before the first control node has an issuer, operator tooling acts in process on that node (spec 0004 bootstrap order). No network service accepts certificate-only calls beyond these exceptions.

## Relationship to existing rules

- The spec 0004 command-authorization rule "the caller's node holds the `control` role" becomes "the caller presents a valid `sa:cv-system/control` token and IAM grants the command permission". The registry role assignment remains for placement and eligibility, not for authorization.
- Tenant-facing APIs are unchanged: tenants keep using user and tenant service-account tokens (spec M2). Components calling tenant-facing APIs on behalf of a tenant carry the tenant's authority as defined by the calling milestone, never their own system role.

## Verification

- A call with a valid certificate and no token, an expired token, a token for another audience, a token issued for a different certificate (`cnf` mismatch), a token whose `cv_node` differs from the certificate, or a token for a disabled account is rejected, for every RPC family.
- A valid token without the IAM permission is denied; granting the permission allows the call; revoking it takes effect within the cache bound.
- Tenants can't bind, impersonate or create principals in `cv-system`.
- Raft replication continues while the token service is unavailable; every other call fails closed.
- Token refresh happens before expiry under load, with no failed calls in a 1-hour soak.
