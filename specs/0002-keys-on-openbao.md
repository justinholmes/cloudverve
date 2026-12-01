# 0002 · Keys on OpenBao

- **Status** — Accepted
- **Milestone** — M3

**Provenance.** [GCP] marks behavior adopted from Google Cloud KMS or Secret Manager. [spec] marks a published cloudverve requirement. [design] marks a choice from the milestone design, including OpenBao mappings and defaults.

## Intent

Keep platform key custody in OpenBao. cloudverve exposes project-scoped Cloud KMS and Secret Manager APIs, uses envelope encryption for LUKS disks, SSE-KMS buckets and secrets, and issues fabric identities through OpenBao PKI. The data plane uses local data keys for encryption and decryption. All cloudverve rustls endpoints share the hybrid TLS configuration. [Architecture for identity and keys](0001-v1-architecture.md#9-identity-iam-and-keys)

OpenBao Transit holds KMS key material. MetaStore holds resource metadata, including labels, primary version, version state and rotation and destruction schedules. The cloudverve API checks `cloudkms.*` permissions before it invokes OpenBao. IAM distinguishes key administration, cryptographic use, public-key retrieval and metadata viewing.

## Cloud KMS

A `KeyRing` groups keys in a project and location. A `CryptoKey` defines the purpose and version policy. A `CryptoKeyVersion` identifies the backing material used for a cryptographic operation. The canonical version name is `projects/{p}/locations/{loc}/keyRings/{kr}/cryptoKeys/{k}/cryptoKeyVersions/{v}` [GCP]. The API supports only create, get and list for key rings and create, get, list and configuration updates for keys. Destroy operates on versions and preserves their metadata. [Cloud KMS resource hierarchy](https://docs.cloud.google.com/kms/docs/resource-hierarchy)

### Purposes and operations

| Cloud KMS purpose [GCP] | OpenBao Transit types [design] | Operations |
| --- | --- | --- |
| `ENCRYPT_DECRYPT` | `aes256-gcm96` [design] | `Encrypt` and `Decrypt`, with additional authenticated data (AAD) |
| `ASYMMETRIC_SIGN` | `ecdsa-p256` [design], `ecdsa-p384` [design], `rsa-2048` [design], `rsa-3072` [design], `rsa-4096` [design], `ed25519` [design] | `AsymmetricSign` and `GetPublicKey` for verification |
| `ASYMMETRIC_DECRYPT` | `rsa-2048` [design], `rsa-3072` [design], `rsa-4096` [design] | `AsymmetricDecrypt` using RSA-OAEP and `GetPublicKey` for encryption |
| `MAC` | `hmac` | `MacSign` and `MacVerify` |

Protection is `SOFTWARE` only in v1 [spec]. `RAW_ENCRYPT_DECRYPT` is outside the v1 [design] API. The facade rejects purpose and algorithm mismatches before calling Transit. Asymmetric and MAC operations select an explicit key version. [Cloud KMS purposes and algorithms](https://docs.cloud.google.com/kms/docs/algorithms), [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/)

### Primary and rotation

Symmetric encryption and DEK wrapping use the enabled primary version. The facade explicitly selects that version in Transit. Decryption uses the version recorded in the ciphertext, independent of the current primary. An authorized caller can create a version and promote an enabled version using `UpdatePrimaryVersion`. Scheduled rotation for `ENCRYPT_DECRYPT` uses `rotation_period` and `next_rotation_time` to create and promote a new version and advance the schedule. Existing ciphertext stays bound to its original version. [Cloud KMS rotation](https://docs.cloud.google.com/kms/docs/key-rotation)

### Version lifecycle

| State [GCP] | Semantics |
| --- | --- |
| `ENABLED` | Available for cryptographic use. An authorized update can disable it. |
| `DISABLED` | Cryptographic use is blocked. An authorized update can enable it. |
| `DESTROY_SCHEDULED` | Cryptographic use is blocked. An authorized restore before `destroy_time` returns the version to `DISABLED`. Enabling it requires a separate update. |
| `DESTROYED` | Terminal state. Metadata is retained and cryptographic use is permanently blocked. |

Destroy moves an enabled or disabled version to `DESTROY_SCHEDULED` and sets `destroy_time` using the duration set at key creation. The default is 30 days [GCP] and the supported range is 1 day [GCP] through 120 days [GCP]. Cryptographic use and public-key retrieval require `ENABLED`. The facade returns `FAILED_PRECONDITION` before calling Transit for an ineligible version, including when decrypting ciphertext whose version is still usable in Transit. [Cloud KMS key states](https://docs.cloud.google.com/kms/docs/key-states), [Cloud KMS destroy and restore](https://docs.cloud.google.com/kms/docs/destroy-restore)

A lease-protected worker records `DESTROYED` when the deadline is reached. The deadline ends the restore window even if the worker is delayed. Destruction permanently denies access to ciphertext bound to that version through cloudverve. Physical removal in Transit follows when a contiguous prefix of the oldest versions is destroyed and can be trimmed without affecting other versions. A version awaiting physical trim remains unusable through the facade. [OpenBao Transit trim](https://openbao.org/docs/api/secret/transit/#trim-key), [Architecture decisions on disaster recovery and CMEK](0001-v1-architecture.md#11-decisions)

### Bring your own key

An authorized customer creates an `ImportJob`, uses its public wrapping key to wrap customer-supplied material in the supported RSA-OAEP-based format, and submits the wrapped material for import. The facade validates the requested purpose and algorithm and imports the material into Transit as a new `CryptoKeyVersion`. The imported version follows the normal lifecycle, and import cannot reactivate a destroyed version. `GetPublicKey` returns only the public component of eligible enabled asymmetric versions. [Cloud KMS key wrapping](https://docs.cloud.google.com/kms/docs/key-wrapping), [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/)

## Secret Manager

Secrets are project-scoped. A version has the canonical name `projects/{p}/secrets/{s}/versions/{v}` [GCP], an immutable payload and an `ENABLED`, `DISABLED` or `DESTROYED` state. Authorized callers can add versions, enable or disable them, or permanently destroy them. The `latest` alias resolves to the newest enabled version [design]. User-defined aliases resolve to their assigned versions and enforce the same state and access checks as version names. `AccessSecretVersion` requires `secretmanager.versions.access` and an enabled version of an unexpired secret. [Secret Manager API](https://docs.cloud.google.com/secret-manager/docs/reference/rpc/google.cloud.secretmanager.v1)

Secret metadata includes labels, annotations, an expiration time or TTL, a rotation schedule and a replication policy. The schedule emits an event for consumers to rotate the payload by adding a version. The API records `automatic` or `user_managed` replication with its declared locations. Cross-region copying is delivered in M13 [spec]. Version payloads are stored in the configured OpenBao KV v2 [design] mount, scoped by project and secret, with per-secret CMEK supported through envelope encryption. [Architecture decisions on cross-region sequencing](0001-v1-architecture.md#11-decisions)

## Envelope encryption and CMEK

The service generates a data encryption key (DEK), wraps it with a key encryption key (KEK) in OpenBao Transit and holds the usable DEK locally in memory. The resource records its wrapped DEK and the exact wrapping `CryptoKeyVersion`. LUKS disks, SSE-KMS buckets and secrets use a platform-managed KEK by default. The platform creates that key lazily per project, including when concurrent creates first need it.

For a customer-managed encryption key (CMEK), the compute, storage or secrets service agent of the resource's project must hold `roles/cloudkms.cryptoKeyEncrypterDecrypter` on the selected symmetric key. The API checks the grant before persisting the resource. If the grant is missing, create fails with HTTP 400 [GCP] and identifies the missing role and principal. A service agent principal may look like `service-{project}@compute.iam.example.internal`. [Compute Engine CMEK](https://docs.cloud.google.com/compute/docs/disks/customer-managed-encryption), [Cloud Storage CMEK](https://docs.cloud.google.com/storage/docs/encryption/using-customer-managed-keys), [Secret Manager CMEK](https://docs.cloud.google.com/secret-manager/docs/cmek)

### DEK cache and the hot path

The in-memory cache indexes unwrapped DEKs by a digest of the wrapped DEK. Cache use follows resource authorization and binding checks. Entries expire after 15 minutes [design] by default, with a maximum lifetime of 15 minutes [spec]. Cache hits do not extend expiry, and unused cached key material is zeroized on eviction. The first use or a cache miss can require a wrap or unwrap. With the DEK in memory, an S3 request or disk I/O performs its cryptographic work locally and makes zero OpenBao calls on the hot path [spec].

In memory, plaintext key material is held in secret containers that zeroize on release. Plaintext keys, secret payloads and tokens are excluded from debug output, logs and errors. MetaStore records the wrapped form of each DEK and its wrapping key reference.

### Disable and destroy effects

A cold unwrap checks the wrapping version's state before calling Transit. After the cached DEK expires, within 15 minutes [spec], a disabled, destruction-scheduled or destroyed version blocks new disk attaches, VM starts and SSE-KMS decrypts for affected data. Running workloads keep material already unlocked for their use until stop or detach. Restoring a scheduled version makes it eligible for explicit re-enablement. A destroyed version cannot be restored, and replacing a primary leaves older data dependent on the version that wrapped its DEK. [Architecture decisions on CMEK](0001-v1-architecture.md#11-decisions)

## Node PKI

A node that has no valid cached identity uses AppRole with its `role_id` and a single-use [design], response-wrapped `secret_id` supplied in a file with mode `0600` [design]. It generates an ECDSA P-256 [design] private key on the node and submits a certificate signing request (CSR) to its configured OpenBao PKI role. The CSR uses the node ID as its common name and requests subject alternative names for `cloudverve-fabric` and the node ID. The private key stays on the node. Once issued, the node certificate authenticates the node to OpenBao through cert auth for normal operation and renewal. [OpenBao AppRole](https://openbao.org/docs/auth/approle/)

The node caches its certificate and private key on disk with mode `0600` [design], replaces the cache atomically and syncs its parent directory. Certificates are valid for 72 hours [design]. Renewal starts at 2/3 [design] of the certificate lifetime and atomically swaps the client and server certificate resolvers without restarting the node. The OpenBao address, trust CA and mount names are configured. An example endpoint is `https://openbao.example.internal`.

OpenBao session tokens are memory-only and renewal starts at 2/3 [design] of their TTL. On token expiry the client logs in again using cert auth and retries an idempotent read at most once [design]. Non-idempotent operations surface the error to the caller without automatic replay.

## Hybrid post-quantum TLS

The shared `cv-tls` crate configures TLS 1.3 [design] as the sole protocol and passes the `aws-lc-rs` provider explicitly. It offers `X25519MLKEM768` [spec] first for hybrid key exchange, with `X25519` [design] as the classical fallback for peers that lack hybrid support. Endpoints configured for mutual TLS require a client certificate that chains to the configured trust roots. `cv-meta` and `cv-control` use the shared configuration. [Architecture for post-quantum TLS](0001-v1-architecture.md#9-identity-iam-and-keys)

## OpenBao availability and recovery

- **Boot.** A node with a valid cached certificate and matching key starts during an OpenBao outage. A node that cannot load a valid identity and cannot obtain one from OpenBao fails closed. A node using its cached identity resumes certificate renewal once OpenBao is reachable.
- **Runtime.** KMS and Secret Manager operations that require OpenBao return HTTP 503 [spec] `UNAVAILABLE` with retry guidance while it is unreachable. Cached DEKs serve until expiry. Operations requiring a fresh DEK or a cold unwrap fail until OpenBao recovers. A missed certificate renewal is retried, and an expired identity fails new authenticated handshakes.
- **Disaster recovery.** Send MetaStore and OpenBao Raft snapshots to configured off-site object storage on a 1-hour [spec] cadence for a default control-plane RPO of 1 hour [spec]. Preserve the key versions needed for protected backups. Recovery must honor revocations and destruction that occurred after the restored snapshot. Measure the RTO in the restore drill. [Architecture decisions on disaster recovery](0001-v1-architecture.md#11-decisions)

## OpenBao policies

Issue distinct policies for bootstrap, node identity and the service roles that back the tenant APIs. Scope every capability to the configured mount, role or resource paths it needs. Apply cloudverve IAM at the facade for every tenant operation.

| Identity | Allowed operations |
| --- | --- |
| AppRole bootstrap | Obtain a bootstrap token and submit a CSR to the assigned node PKI signing role. The bootstrap wrapping credential authorizes only its own use of `sys/wrapping/unwrap`. |
| Node certificate | Log in with cert auth, renew its own session token and submit renewal CSRs for its assigned node identity. Processes hosting the envelope facade use a separate service policy for Transit. |
| KMS service roles | Read key metadata and public keys and perform only the required Transit cryptographic operations on assigned keys, including wrap and unwrap after facade checks. Scope create, rotate and import to the corresponding lifecycle roles, and configuration changes for trimming and `trim` to the destruction worker. |
| Secret Manager service | Read or write version data and metadata and destroy versions on the assigned KV paths. Use scoped Transit wrap and unwrap for the associated envelope keys. |

Authenticated cloudverve node and service policies deny `auth/token/create` and its variants, `sys/*`, Transit export and plaintext key backup. Transit keys are configured as non-exportable. Public-key retrieval uses the public component from key metadata rather than Transit export. Operator credentials handle mount, policy, CA and auth-role administration. [OpenBao token auth](https://openbao.org/docs/auth/token/), [OpenBao wrapping unwrap](https://openbao.org/docs/api/system/wrapping-unwrap/), [OpenBao Transit API](https://openbao.org/docs/api/secret/transit/)

## Verification

| Area | Acceptance checks |
| --- | --- |
| KMS | Check IAM and purpose validation, primary selection, rotation, AAD round trips and wrapped import. Verify that decrypt refuses a disabled or destruction-scheduled ciphertext version before reaching Transit. Exercise restore, destruction under a lease and trimming of the oldest contiguous destroyed versions. |
| Secrets | Exercise add, access, disable, enable and destroy, alias resolution, expiration, accessor authorization and CMEK. Assert that payloads never appear in logs or errors. |
| Envelope and cache | Reject a missing service-agent grant with HTTP 400 [GCP] and no resource persisted. Check concurrent creation of a project KEK, zeroization on cache eviction, and refusal after expiry for a disabled or destroyed wrapping version. Count zero OpenBao calls [spec] for repeated cached encrypt and decrypt operations. |
| PKI and outage | Exercise AppRole bootstrap followed by cert auth, boot with a valid cached identity during an outage, and fail-closed boot with an expired identity. Check file permissions, cache durability, renewal without restart, recovery after an outage, and HTTP 503 [spec] for unavailable backing operations. Confirm token expiry retries an idempotent read at most once [design] and never replays a mutation. |
| TLS | Negotiate `X25519MLKEM768` [spec] between capable peers, exercise `X25519` [design] fallback, refuse TLS 1.2 [design], and verify client certificates are required when configured. |
| Policy and recovery | Exercise permitted routes with a real OpenBao server, including Transit, KV and CSR signing. Verify that node tokens cannot create tokens, access `sys/*` or export private or symmetric keys. Verify that restoration of older snapshots keeps destroyed versions unusable. |

The cold unwrap performance target on a local network is p99 [design] ≤ 3 ms [design]. Measure it separately from the functional CI acceptance checks.
