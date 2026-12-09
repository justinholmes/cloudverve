# 0007 · Service identity: mTLS and OIDC service-account tokens

- **Status** — Accepted
- **Milestone** — M4 (applies to every later milestone)

Authenticate every internal cloudverve call with mTLS and a short-lived OIDC access JWT for the calling service account, bound to the TLS client leaf. Authorize the call through cloudverve IAM and the method's target and assignment checks. The meta-peer exception covers Raft replication and the side-effect-free `Probe`. The token exchange itself authenticates the client by mTLS.

## System project and client registrations

- Atomically reserve `cv-system` for service identity during bootstrap, before enabling ordinary project creation and its first-owner grant. Stop an upgrade before enabling service identity if a tenant reservation or tombstone already exists for that name.
- Require `org.admin` to manage system registrations, accounts and bindings. Reject tenant policy references to system principals. Reject key issuance and impersonation for system accounts. Grant system roles only to explicit live UID-bound system accounts. Apply 0003's root-promotion credential epoch and last-usable-admin checks to system account and binding changes. [System role scopes and delegation](0003-naming.md#roles)
- Register each component instance with a unique OAuth `client_id`, its regional trust domain, exact node DNS SAN, component-specific issuing CA, service-account UID and operator-assigned instance record. Bind the leaf to that registration and assignment with CA-signed instance and assignment identifiers. Use fresh identifiers for a replacement assignment even when it reuses a node ID. Isolate each instance's private key and issuance and renewal credentials from co-located services. Reject ambiguous registrations.
- Give controllers with different grants distinct accounts. Keep per-instance registrations and assignments even where instances share an account. Reserve meta-peer credentials for the MetaStore exception below. Use distinct credentials for token-protected MetaStore clients.
- Seed the per-control-instance IAM registrations and grants before cutover. At cutover require both credentials on every enabled service route.

## Token exchange

Use the configured cloudverve issuer and its M2 discovery and JWKS. Publish `tls_client_auth` in `token_endpoint_auth_methods_supported`. Set `tls_client_certificate_bound_access_tokens` to `true`. Advertise the mTLS token endpoint as `mtls_endpoint_aliases.token_endpoint`. [cloudverve issuer](0001-v1-architecture.md#9-identity-iam-and-keys) · [RFC 8705 §§2–3 and §5](https://www.rfc-editor.org/rfc/rfc8705.html#section-2)

- Require `grant_type=client_credentials`, the registered `client_id` and exactly one allowlisted `resource` URI that maps to the requested internal audience. Restrict each client registration to its allowed resources.
- Authenticate the client against its registration using the verified TLS leaf and chain. Use `tls_client_auth_san_dns` for the registered node DNS SAN. Reject forwarded certificate headers and secret-based authentication for system clients.
- Issue only for a live registration and assignment and an enabled account with the registered UID and current credential epoch. Apply the same client registration, resource and liveness checks to in-process issuance using the caller's actual certificate and proof of possession of its private key.
- Set `cnf.x5t#S256` to the unpadded base64url encoding of SHA-256 over the authenticated TLS leaf's DER bytes. Set `cv_node` to the node ID derived from that leaf. [RFC 8705 §3.1](https://www.rfc-editor.org/rfc/rfc8705.html#section-3.1)

## Verification on every call

1. Verify mTLS with the configured trust roots and the credential kind required by the method. Derive region and node from the verified trust domain and node DNS SAN. Require the leaf to be time-valid and resolve to one live instance registration.
2. Require exactly one access token in the `Authorization: Bearer` header or gRPC metadata. Verify its EdDSA signature with the configured cloudverve issuer's JWKS and require `typ=at+jwt` and an exact issuer match.
3. Require one JSON string `aud` equal to the endpoint's configured internal audience. Reject audience arrays, including a one-element array. Reserve internal audiences independently of the tenant API audience. Reject system tokens on bearer-only routes.
4. Require `iat`, `nbf` and `exp` as integer timestamps with `0 < exp − iat ≤ 600 s` and `nbf < exp`. With at most 60 seconds of clock skew, reject a future `iat` or `nbf` and enforce `exp`.
5. Require a canonical `sa:cv-system/…` subject with `cv_uid` and `cv_epoch` and no `cv_federated_issuer` claim. Match the subject and UID to the TLS registration and the current enabled account, and match the epoch to the live account's credential epoch.
6. Match `cv_node` to the node derived from TLS and `cnf.x5t#S256` to the presented client leaf.
7. Authorize the decoded method using the caller's IAM grants and the current target and assignment conditions. Require an explicit caller, audience, permission, target and condition before enabling any RPC.

Check assignment retirement and credential registration withdrawal on every token-protected RPC, including on established connections. Use the registry's `AuthorizeCommand` decision for control-plane commands to agents and authoritative state for other calls. Match the decision to the verified assignment, principal, UID, credential epoch, method and target on each command. Fence a withdrawn control assignment once its decision is invalidated or expires, including when other instances share the account. The maximum revocation latency for agent command authorization is 30 s [design]. Cache account and policy decisions for at most 30 seconds from authoritative observation. Invalidate those decisions on relevant revisions and discard them on an IAM watch gap. Obtain fresh state after a gap or expiry. Check the credential epoch independently of the IAM policy revision. Compare both authorization and assignment revisions at mutation commit and reauthorize before retrying if either revision changed. [Command authorization](0004-node-agent-and-fabric.md#command-authorization)

A TLS handshake failure ends the connection. Return gRPC `UNAUTHENTICATED` or HTTP 401 for invalid credentials, `PERMISSION_DENIED` or 403 for insufficient grants, and `UNAVAILABLE` or 503 when the required authoritative state is unavailable. Use generic error messages on service routes. Use the OAuth `invalid_client` error for rejected client authentication at the mTLS token endpoint. [RFC 8705 §2](https://www.rfc-editor.org/rfc/rfc8705.html#section-2)

## Internal RPC authorization

| Caller | Audience | RPC and required permission | Target and conditions |
| --- | --- | --- | --- |
| Registered node agent | `cv:registry` | Observe (`system:nodes.register`), Register (`system:nodes.register`), renew (`system:nodes.renew`), publish inventory (`system:nodes.publish-inventory`) and report event (`system:nodes.report-event`) | Evaluate at `projects/cv-system`. Match the admitted region and node from TLS and require the current registration generation wherever 0004 requires it. |
| Registered node agent | `cv:registry` | `AuthorizeCommand` (`system:commands.authorize`) | Evaluate at `projects/cv-system`. Limit the query to commands targeting the admitted agent's own region and node from TLS. |
| Registered control instance | `cv:node-agent` | `Ping` and `PingStream` (`system:commands.ping`), and `Describe` (`system:commands.describe`) | Evaluate at `projects/cv-system`. Require the method-specific command credential and a valid `AuthorizeCommand` decision for the verified caller identity, method and receiving node. Recheck the credentials and the exact `PingStream` decision on every stream message. |
| Registered controller storage worker | `cv:node-agent` | `NodeStorage/Execute` (`system:commands.execute-storage`), `NodeStorage/ValidateDrbd` (`system:commands.validate-drbd`) | Bind `system.storage-worker` to the worker's dedicated service account and evaluate it at `projects/cv-system`. Use a distinct `storage-worker` command credential and service-token subject. Require a current command decision before parsing the storage payload. Execution additionally requires the committed step, recipient boot and tenant delegation. Validation is read-only before admission. |
| Registered controller storage worker | `cv:control` | `StorageRecovery/FenceForRecovery` and `StorageRecovery/StopAttachment` (`system:commands.execute-storage`) | Use a `storage-worker` node credential with an explicit control audience grant. Evaluate `system.storage-worker` at `projects/cv-system` and compare the authorization and assignment state at recovery admission. |
| Registered node agent | `cv:control` | `StorageKeys/Release` (`system:storage-keys.release`) | Evaluate at `projects/cv-system`. Require tenant delegation and the exact committed recipient assignment, disk context, purpose and wrapping envelope. |
| Registered control instance | `cv:node-agent` | Ensure, attach, detach, apply firewall, remove and describe project network. Require the corresponding `system:commands.{ensure-project-network,attach-vm-network,detach-vm-network,apply-project-firewall,remove-project-network,describe-project-network}` permission. | Evaluate at `projects/cv-system`. Require an exact command decision, a live compute target session and the applicable topology, policy and attachment revision fences. |
| Registered regional registry instance | `cv:meta` | Forward registry writes (`system:registries.write`) and registry lease operations (`system:registries.manage-leases`) | Evaluate at `projects/cv-system`. Restrict keys, ranges and leases to that regional registry's records and enforce applicable assignment and generation checks. |
| Registered control, KMS or Secrets instance | `cv:control` | IAM `AuthorizeIam` (`system:permissions.authorize`) | Verify the calling component and its system-project grant. Evaluate the initiating principal's authorization on the decoded IAM resource. |
| Registered Secrets instance | `cv:control` | KMS `CheckCmek` (`system:envelopes.check-cmek`), `NewDek` (`system:envelopes.new-dek`), and `Unwrap` (`system:envelopes.unwrap`) | Verify the Secrets instance and its system-project grant. Apply the envelope resource and key conditions. |

Apply the role binding scopes in 0003, including inheritance from `org`. Keep `org:nodes.*` operator permission checks at `org`. [Permissions and roles](0003-naming.md#permissions) · [Fabric and registry](0004-node-agent-and-fabric.md#fabric)

### MetaStore

- Apply the meta-peer exception only to `AppendEntries`, `Vote`, `PreVote`, `InstallSnapshot` and `Probe`. The four replication RPCs use meta-peer mTLS, the peer allowlist and 0004's sender, recipient and membership checks. Require the separate client credential and `cv:meta` token for `Forward`, `ReadIndex` and `Admin`. Preserve their sender, recipient and membership checks by binding the client credential to its Raft member identity.
- Allow any allowlisted meta-peer to `Probe` any MetaStore member or learner. This includes the learner check in `add_learner` and the endpoint check in `update_address` for an existing voter. Use only meta-peer mTLS, the peer allowlist and sender and recipient checks against the configured certificate-bound identities. A `Probe` implementation must not mutate state. Return only the responder's certificate-bound node ID, Raft member ID, credential kind and assignment ID.
- Scope MetaStore client grants in the IAM registration by cluster, RPC action and allowed target. Require `ReadIndex` callers to be committed members of the target cluster and hold an explicit grant for that cluster. Keep ordinary agents out of raw MetaStore access.
- Authorize each decoded `Admin` action against the client's explicit grant for that action on the cluster or affected members. Check `Status` independently of `AddLearner`, `Promote`, `Remove` and `UpdateAddress`. Keep the operator authorization requirement for membership mutations and deny any unlisted action or target.
- Authorize `Forward` after decoding the command. Verify that both the forwarding registration and the originating authority cover the operation, every key and complete key range, every comparison, both transaction branches and each lease and its attached keys. For relay calls, verify an issuer-signed delegation of the originating authority scoped to the exact command and receiving MetaStore. Limit lease grants, attachments, renewals and revocations to the authorized scope. Reject client forwarding of Raft-internal commands. Recheck the origin's authorization and assignment revisions at commit.

## Bootstrap and failover

1. Unseal OpenBao, provision trust and distinct instance credentials, and initialize the configured voters with the operator's membership configuration using Raft replication. At the elected leader, idempotently seed the `cv-system` reservation, issuer trust, control assignments, system accounts, instance registrations and initial grants through the local state machine.
2. Have the leader obtain a current-term quorum read barrier through Raft replication and wait until the barrier's committed revision is locally applied. Use that locally committed state for first issuance and for each authoritative liveness check on network `ReadIndex`, `Forward` and `Admin`. On leadership change, reacquire the barrier before issuing tokens or serving those RPCs. Route leader-bound clients to the elected leader. Never use token-protected RPCs to establish the issuer's or MetaStore's own authorization state.
3. Provision a fresh learner with its meta-peer identity, regional trust roots, peer allowlist and operator-configured certificate bindings so it can answer `Probe` before its first committed membership.
4. Open service traffic only after the reservation, trust, registrations and grants are committed and the required authorization state is verifiable. Fail closed on loss of the freshness guarantee. Raft replication and `Probe` can continue during issuer outage.

## Tenant delegation

- Present the caller's own certificate-bound service token for the recipient at each downstream hop. For tenant work, also carry a separate cloudverve-issuer-signed delegation in `cv-delegation` request metadata.
- Issue delegation only after checking that the initiating principal's authorized operation on the committed resource UID permits the downstream action. Identify a service-account initiator by its UID and credential epoch. For asynchronous work, verify the initiating principal and scope from the authorized committed operation.
- Bind the signed delegation to the initiating principal, exact downstream action, resource UID, calling client registration and exact recipient instance or assignment. Give it an expiry within the authorization's lifetime. At every hop verify the service token and independently verify the delegation signature, expiry, scope and originating authority against current state. Reject missing delegation and principal, action, resource, caller or recipient substitution.
- Preserve 0005's compute-role, registry-session and live attachment checks and 0006's project service-agent KMS grants and recipient-assignment checks. OpenBao retains its separate 0002 backend credentials and policies. [Workload identity](0005-tenant-networking.md#metadata-and-dns) · [Block storage keys](0006-block-storage.md#snapshots-clones-and-encryption) · [OpenBao policies](0002-keys-on-openbao.md#openbao-policies)

## Rotation and outages

- Cache service tokens in memory by issuer, client ID, audience and leaf thumbprint. Coalesce refreshes near two-thirds of the token lifetime with jitter and bounded backoff.
- On leaf renewal, exchange against the new leaf and switch the token and channel together.
- Publish new signing keys on all issuer replicas before signing with them. Retain retiring keys through the longest outstanding token lifetime plus clock skew. Bound JWKS cache age with a configured maximum. Rate-limit JWKS refresh per issuer on unknown `kid`. Reject an unknown signing key after refresh and fail closed when cached keys expire and current keys are unavailable.
- During issuer outage, accept an existing token only while every verification and freshness check still passes.

## Verification

- Exercise missing, expired, future-issued and not-yet-valid tokens, excess lifetime, wrong issuer, algorithm or type, malformed claims, different audience, single- and multi-element audience arrays, and system tokens on tenant bearer-only routes.
- Exercise RFC 8705 discovery and exchange with a valid registration, invalid client IDs, absent or multiple resources, unregistered resources, forwarded certificate headers and client secrets. Apply the same negative registration and liveness tests to in-process issuance.
- Reject same-host credential substitution, cross-region duplicate node IDs, wrong assignment or generation, mismatched certificate thumbprints or `cv_node`, and disabled, recreated or epoch-mismatched accounts. Reject the old leaf after replacing an assignment that reused the node ID.
- Verify that clients reject server leaves with the wrong component kind or assignment ID before sending requests, including to co-located services on the expected node.
- Deny an RPC lacking its exact grant and verify that granting it permits the authorized scope. Test distinct MetaStore grants for `ReadIndex` and each `Admin` action. Deny unauthorized operations, key ranges, transaction comparisons or branches, leases and origins in `Forward`, and deny ordinary agents raw access.
- Race first-owner creation against the system reservation and stop upgrades with either a tenant reservation or tombstone. Deny tenant policy references, system-account keys and impersonation, and system-role bindings to selectors or stale UIDs.
- Exercise lost IAM watches, cache expiry and revocation, retirement and credential withdrawal on open channels, and changes to authorization or assignment revisions between admission and commit. Verify that withdrawing one control registration preserves other authorized instances sharing its account.
- Exercise an own-node `AuthorizeCommand` query and deny cross-node queries. Reject a mismatched principal or UID, a stale credential epoch, an inactive registration and a disabled account. Deny reuse of a decision under a different cache key. Deny `Ping`, `PingStream` and `Describe` when a valid allow decision is unavailable.
- Exercise cold bootstrap, first issuance and leader failover without recursive calls to token-protected RPCs. Probe a fresh learner before IAM replication and an existing voter during `update_address`. Verify that an allowlisted non-leader peer can `Probe` both targets, that the response contains only the responder's certificate identity and that neither call mutates state. Reject `Probe` with the wrong credential kind, a peer outside the allowlist or a sender or recipient mismatch.
- Reject missing delegation and substitution of the principal, action, resource UID, caller or recipient. Exercise the 0005 and 0006 workload checks with both service authentication and valid delegation.
- Exercise leaf and signing-key rollover, unknown-`kid` refresh throttling and issuer outage. Verify continued replication and service calls only while their respective authentication and freshness conditions hold. Run a one-hour refresh soak under load without failed calls.
- Replay a mutation with a fresh token and the same 0004 idempotency key. Observe one side effect and reject changed arguments.
- Verify the TLS connection failure and gRPC and HTTP error mappings for invalid credentials, missing grants and unavailable authoritative state.

## Revisions

2026-12-02 — Assigned `Observe` the existing `system:nodes.register` grant and its own-node scope.

2026-12-02 — Assigned `PingStream` the existing `system:commands.ping` grant and required an exact `PingStream` registry decision on every stream message.
