# 0002 · Keys on OpenBao

- **Status** — Accepted
- **Milestone** — M3

**Provenance.** [spec] marks a published cloudverve requirement. [design] marks a choice from the milestone design, including OpenBao mappings and defaults.

## Intent

Keep platform key custody in OpenBao. cloudverve exposes project-scoped KMS and Secrets APIs, uses envelope encryption for LUKS disks, buckets using server-side encryption with a managed key, and secrets, and issues fabric identities through OpenBao PKI. The data plane uses local data keys for encryption and decryption. All cloudverve rustls endpoints share the hybrid TLS configuration. [Architecture for identity and keys](0001-v1-architecture.md#9-identity-iam-and-keys)

OpenBao Transit holds KMS key material. MetaStore holds resource metadata, including labels, primary version, version state and rotation and destruction schedules. The cloudverve API checks the required `kms:` permission before it invokes OpenBao. IAM distinguishes key administration (`kms.admin`), scoped key import (`kms.importer`), encryption and decryption (`kms.key-user`), asymmetric signing and MAC generation and verification (`kms.signer`), public-key retrieval for enabled asymmetric versions (`kms.public-key-reader`) and metadata viewing (`kms.viewer`). Asymmetric verification uses a separately retrieved public key. Resource names, principals, permissions, roles and enum values follow [spec 0003](0003-naming.md).

## KMS

A key ring groups keys in a project and region. A key defines the purpose and version policy. A key version identifies the backing material used for a cryptographic operation.

| Resource | Canonical name |
| --- | --- |
| Key ring | `projects/{project}/regions/{region}/kms/key-rings/{key-ring}` |
| Key | `projects/{project}/regions/{region}/kms/key-rings/{key-ring}/keys/{key}` |
| Key version | `projects/{project}/regions/{region}/kms/key-rings/{key-ring}/keys/{key}/versions/{version}` |
| Import job | `projects/{project}/regions/{region}/kms/import-jobs/{job}` |

The API supports only create, get and list for key rings and create, get, list and configuration updates for keys. Destroy operates on versions and preserves their metadata.

### Purposes and operations

| Key purpose | OpenBao Transit types [design] | Operations |
| --- | --- | --- |
| `symmetric-encrypt` | `aes256-gcm96` [design] | Encrypt and decrypt with additional authenticated data (AAD), using `kms:keys.encrypt` and `kms:keys.decrypt` respectively |
| `asymmetric-sign` | `ecdsa-p256` [design], `ecdsa-p384` [design], `rsa-2048` [design], `rsa-3072` [design], `rsa-4096` [design], `ed25519` [design] | Sign with `kms:keys.sign`. Retrieve the public key with `kms:versions.get-public-key` and verify locally. |
| `asymmetric-decrypt` | `rsa-2048` [design], `rsa-3072` [design], `rsa-4096` [design] | Decrypt using RSA-OAEP with `kms:keys.decrypt`. Retrieve the public key for encryption with `kms:versions.get-public-key`. |
| `mac` | `hmac` | Generate and verify message authentication codes with `kms:keys.generate-mac` and `kms:keys.verify-mac`, respectively. |

Protection is `software` only in v1 [spec]. Raw symmetric encryption and decryption are outside the v1 API [design]. The facade rejects purpose and algorithm mismatches before calling Transit. Asymmetric and MAC operations select an explicit key version. [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/)

### Primary and rotation

Symmetric encryption and DEK wrapping use the enabled primary version. The facade explicitly selects that version in Transit. Decryption uses the version recorded in the ciphertext, independent of the current primary. An authorized caller can create a version and update the primary to an enabled version. For scheduled `symmetric-encrypt` rotation, `rotation-interval` determines the cadence and `rotate-at` records the next rotation. When rotation is due, create and promote a new version and advance the schedule. Existing ciphertext stays bound to its original version.

### Version lifecycle

| State | Semantics |
| --- | --- |
| `enabled` | Available for cryptographic use. An authorized update can disable it. |
| `disabled` | Cryptographic use is blocked. An authorized update can enable it. |
| `destroy-scheduled` | Cryptographic use is blocked. An authorized restore before `restore-until` returns the version to `disabled`. Enabling it requires a separate update. |
| `destroyed` | Terminal state. Metadata is retained and cryptographic use is permanently blocked. |

Destroy moves an `enabled` or `disabled` version to `destroy-scheduled` and sets `restore-until`, the exclusive restoration deadline, using the duration set at key creation. The default is 30 days [spec] and the supported range is 1–120 days inclusive [spec]. Cryptographic use and public-key retrieval require `enabled`. The facade returns `FAILED_PRECONDITION` before calling Transit for an ineligible version, including when decrypting ciphertext whose version is still usable in Transit.

A lease-protected worker records `destroyed` when the deadline is reached. The deadline ends the restore window even if the worker is delayed. Destruction permanently denies access to ciphertext bound to that version through cloudverve. Physical removal in Transit follows when a contiguous prefix of the oldest versions is destroyed and can be trimmed without affecting other versions. A version awaiting physical trim remains unusable through the facade. [OpenBao Transit trim](https://openbao.org/docs/api/secret/transit/#trim-key), [Architecture decisions on disaster recovery and CMEK](0001-v1-architecture.md#11-decisions)

### Bring your own key

A `kms.importer` binding pairs one preselected import job with one existing target key in the same project and region. The importer creates the bound job with `kms:import-jobs.create` and retrieves its public wrapping key with `kms:import-jobs.get`. The importer wraps customer-supplied material in the supported RSA-OAEP-based format and submits it with `kms:keys.import` on the bound target key. The facade checks that the request and recorded job match the same authorized job and key pair, validates the requested purpose and algorithm and imports the material into Transit as a new key version. The imported version follows the normal lifecycle, and import cannot reactivate a destroyed version. Public-key retrieval returns only the public component of eligible `enabled` asymmetric versions. [Import authorization](0003-naming.md#resource-specific-authorization), [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/)

## Secrets

Secrets are project-scoped and named `projects/{project}/secrets/{secret}`. A version has the canonical name `projects/{project}/secrets/{secret}/versions/{version}`, an immutable payload and an `enabled`, `disabled` or `destroyed` state. Authorized callers can add versions, enable or disable them, or permanently destroy them. Version IDs are canonical decimal integers in `1..18446744073709551615`, inclusive, with no leading zero. User aliases are 1–63-byte IDs starting with a letter and resolve to their assigned versions. Reserve `latest` for the newest enabled version [design]. Resolve aliases before applying state, expiry and access checks. Reading the payload requires an `enabled` version of an unexpired secret and `secrets:versions.access`, which the `secrets.accessor` role grants. [Version naming and ID rules](0003-naming.md#resource-names)

`secrets.admin` manages secret metadata and version lifecycle. Payload reads require an explicit `secrets.accessor` binding. Granting that role requires `secrets:secrets.set-policy`, held by `project.owner` and `secrets.policy-admin`, subject to the [delegation rules in spec 0003](0003-naming.md#delegation).

Secret metadata includes labels, annotations, an expiration time or TTL, a rotation schedule and a replication policy. The schedule emits an event for consumers to rotate the payload by adding a version. The API records `automatic` or `user-managed` replication with its declared locations. Cross-region copying is delivered in M13 [spec]. Version payloads are stored in the configured OpenBao KV v2 [design] mount, scoped by project and secret, with per-secret CMEK supported through envelope encryption. [Architecture decisions on cross-region sequencing](0001-v1-architecture.md#11-decisions)

## Envelope encryption and CMEK

The service generates a data encryption key (DEK), wraps it with a key encryption key (KEK) in OpenBao Transit and holds the usable DEK locally in memory. The resource records its wrapped DEK and the canonical name of the exact key version used to wrap it. LUKS disks, buckets using server-side encryption with a managed key, and secrets use a platform-managed KEK by default. The platform creates that key lazily per project, including when concurrent creates first need it.

For a customer-managed encryption key (CMEK), the compute, storage or secrets service agent of the resource's project must hold `kms.key-user` on the selected `symmetric-encrypt` key. The principal uses `agent:{project}/{service}`, with `compute`, `storage` or `secrets` as the service. The API checks the grant before persisting the resource. If the grant is missing, create fails with HTTP 400 [spec] and identifies the missing role and principal.

### DEK cache and the hot path

The in-memory cache indexes unwrapped DEKs by a digest of the wrapped DEK. Cache use follows resource authorization and binding checks. Entries expire after 15 minutes [design] by default, with a maximum lifetime of 15 minutes [spec]. Cache hits do not extend expiry, and unused cached key material is zeroized on eviction. The first use or a cache miss can require a wrap or unwrap. With the DEK in memory, a request to the S3-compatible API or disk I/O performs its cryptographic work locally and makes zero OpenBao calls on the hot path [spec].

In memory, plaintext key material is held in secret containers that zeroize on release. Plaintext keys, secret payloads and tokens are excluded from debug output, logs and errors. MetaStore records the wrapped form of each DEK and its wrapping key reference.

### Disable and destroy effects

A cold unwrap checks the wrapping version's state before calling Transit. After the cached DEK expires, within 15 minutes [spec], a version in `disabled`, `destroy-scheduled` or `destroyed` state blocks new disk attaches, VM starts and server-side decryption of affected objects encrypted with a managed key. Running workloads keep material already unlocked for their use until stop or detach. Restoring a scheduled version makes it eligible for explicit re-enablement. A destroyed version cannot be restored, and replacing a primary leaves older data dependent on the version that wrapped its DEK. [Architecture decisions on CMEK](0001-v1-architecture.md#11-decisions)

## Node PKI

The operator assigns the host's region and node ID before issuance. Scope bootstrap and renewal credentials to that assignment and reject signing requests for any other identity. When the assignment is retired, fence its outstanding bootstrap and renewal credentials and issued leaves. [Node identity](0004-node-agent-and-fabric.md#node-identity) · [Node registry](0004-node-agent-and-fabric.md#registry)

A node that has no valid cached identity uses AppRole with its `role_id` and a single-use [design], response-wrapped `secret_id` supplied in a file with mode `0600` [design]. It generates an ECDSA P-256 [design] private key on the node and submits a certificate signing request (CSR) to its configured OpenBao PKI role. The CSR uses the node ID as its common name and requests subject alternative names for `cloudverve-fabric` and the node ID. The private key stays on the node. Once issued, the node certificate authenticates the node to OpenBao through cert auth for normal operation and renewal. [OpenBao AppRole](https://openbao.org/docs/auth/approle/)

The node caches its certificate and private key on disk with mode `0600` [design], replaces the cache atomically and syncs its parent directory. Certificates are valid for 72 hours [design]. Renewal starts at 2/3 [design] of the certificate lifetime and atomically swaps the client and server certificate resolvers without restarting the node. The OpenBao address, trust CA and mount names are configured. An example endpoint is `https://openbao.example.internal`.

Provision a distinct OpenBao PKI role named `meta-peer` for control-plane MetaStore processes. Restrict each role grant to its assigned node ID. Issue a leaf with the node ID as CN and exactly the DNS SANs `cloudverve-meta` and the node ID. Store its private key in an owner-only file readable by the control-plane service user. Keep the MetaStore issuance and renewal credentials scoped to that service. Command callers use `cloudverve-command` leaves from a separate command issuing CA. Scope their credential access to the command-issuing service. [Service credentials](0004-node-agent-and-fabric.md#node-identity)

OpenBao session tokens are memory-only and renewal starts at 2/3 [design] of their TTL. On token expiry the client logs in again using cert auth and retries an idempotent read at most once [design]. Non-idempotent operations surface the error to the caller without automatic replay.

## Hybrid post-quantum TLS

The shared `cv-tls` crate configures TLS 1.3 [design] as the sole protocol and passes the `aws-lc-rs` provider explicitly. It offers `X25519MLKEM768` [spec] first for hybrid key exchange, with `X25519` [design] as the classical fallback for peers that lack hybrid support. Endpoints configured for mutual TLS require a client certificate that chains to the configured trust roots. `cv-meta` and `cv-control` use the shared configuration. [Architecture for post-quantum TLS](0001-v1-architecture.md#9-identity-iam-and-keys)

## OpenBao availability and recovery

- **Boot.** A node with a valid cached certificate and matching key starts during an OpenBao outage. A node that cannot load a valid identity and cannot obtain one from OpenBao fails closed. A node using its cached identity resumes certificate renewal once OpenBao is reachable.
- **Runtime.** KMS and Secrets operations that require OpenBao return HTTP 503 [spec] `UNAVAILABLE` with retry guidance while it is unreachable. Cached DEKs serve until expiry. Operations requiring a fresh DEK or a cold unwrap fail until OpenBao recovers. A missed certificate renewal is retried, and an expired identity fails new authenticated handshakes.
- **Disaster recovery.** Send MetaStore and OpenBao Raft snapshots to configured off-site object storage with an S3-compatible API on a 1-hour [spec] cadence for a default control-plane RPO of 1 hour [spec]. Preserve the key versions needed for protected backups. Recovery must honor revocations and destruction that occurred after the restored snapshot. Measure the RTO in the restore drill. [Architecture decisions on disaster recovery](0001-v1-architecture.md#11-decisions)

## OpenBao policies

Issue distinct policies for bootstrap, node identity and the service roles that back the tenant APIs. Scope every capability to the configured mount, role or resource paths it needs. Apply cloudverve IAM at the facade for every tenant operation.

| Identity | Allowed operations |
| --- | --- |
| AppRole bootstrap | Obtain a bootstrap token and submit a CSR to the assigned node PKI signing role. The bootstrap wrapping credential authorizes only its own use of `sys/wrapping/unwrap`. |
| Node certificate | Log in with cert auth, renew its own session token and submit renewal CSRs for its assigned node identity. Processes hosting the envelope facade use a separate service policy for Transit. |
| KMS service roles | Read key metadata and public keys and perform only the required Transit cryptographic operations on assigned keys, including wrap and unwrap after facade checks. Scope create, rotate and import to the corresponding lifecycle roles, and configuration changes for trimming and `trim` to the destruction worker. |
| Secrets service | Read or write version data and metadata and destroy versions on the assigned KV paths. Use scoped Transit wrap and unwrap for the associated envelope keys. |

Authenticated cloudverve node and service policies deny `auth/token/create` and its variants, `sys/*`, Transit export and plaintext key backup. Transit keys are configured as non-exportable. Public-key retrieval uses the public component from key metadata rather than Transit export. Operator credentials handle mount, policy, CA and auth-role administration. [OpenBao token auth](https://openbao.org/docs/auth/token/), [OpenBao wrapping unwrap](https://openbao.org/docs/api/system/wrapping-unwrap/), [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/)

## Verification

| Area | Acceptance checks |
| --- | --- |
| KMS | Check IAM and purpose validation, primary selection, rotation, AAD round trips and wrapped import. Verify that an importer can create and use its bound job and key pair and that mismatched pairs are rejected. Verify that decryption refuses ciphertext bound to a version in `disabled` or `destroy-scheduled` state before reaching Transit. Exercise restore, destruction under a lease and trimming of the oldest contiguous destroyed versions. |
| Secrets | Exercise add, access, disable, enable and destroy, alias resolution, expiration and CMEK. Verify that `secrets.admin` can manage lifecycle and is denied payload reads and accessor delegation. Assert that payloads never appear in logs or errors. |
| Envelope and cache | Reject a missing service-agent grant with HTTP 400 [spec] and no resource persisted. Check concurrent creation of a project KEK, zeroization on cache eviction, and refusal after expiry for a disabled or destroyed wrapping version. Count zero OpenBao calls [spec] for repeated cached encrypt and decrypt operations. |
| PKI and outage | Exercise AppRole bootstrap followed by cert auth, boot with a valid cached identity during an outage, and fail-closed boot with an expired identity. Check file permissions, cache durability, renewal without restart, recovery after an outage, and HTTP 503 [spec] for unavailable backing operations. Confirm token expiry retries an idempotent read at most once [design] and never replays a mutation. |
| TLS | Negotiate `X25519MLKEM768` [spec] between capable peers, exercise `X25519` [design] fallback, refuse TLS 1.2 [design], and verify client certificates are required when configured. |
| Policy and recovery | Exercise permitted routes with a real OpenBao server, including Transit, KV and CSR signing. Verify that node tokens cannot create tokens, access `sys/*` or export private or symmetric keys. Verify that restoration of older snapshots keeps destroyed versions unusable. |

The cold unwrap performance target on a local network is p99 [design] ≤ 3 ms [design]. Measure it separately from the functional CI acceptance checks.

## Revisions

2026-12-02 — Restored Accepted status and aligned key and secret naming, cryptographic permissions and requirement provenance with the naming review.

2026-12-02 — Added the service-scoped `meta-peer` PKI role and command credential requirements.
