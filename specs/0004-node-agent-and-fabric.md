# 0004 · Node agent and fabric

- **Status** — Draft
- **Milestone** — M4

Every cloudverve host runs one node agent, `cv-node`. It registers the host with the control plane, publishes the host's inventory and liveness, and serves the control plane's requests for that host over the fabric: the mutually authenticated RPC network between cloudverve components. This spec defines node identity, registration, inventory, liveness, the fabric and agent restarts. Workload-specific agent functions (VMs, disks, networking, load balancing) are defined by their own milestones and plug into this agent.

## Node identity

- The operator assigns each host a region and node ID before issuance. The ID is unique within the region and immutable for the life of the assignment. It follows the 0003 rule for 1–63-byte IDs and rejects all-numeric DNS labels and the reserved labels `cloudverve-fabric`, `cloudverve-meta`, and `cloudverve-command`. [Identifier rules](0003-naming.md#resource-names)
- Scope bootstrap and renewal credentials to the node assignment and service. Each leaf has the node ID as its CN and exactly two DNS SANs, the node ID and the marker for its credential kind. Use `cloudverve-fabric` for ordinary node fabric traffic, `cloudverve-meta` for MetaStore peers, and `cloudverve-command` for control-plane command callers. Each regional fabric uses trust roots scoped to that region. Synchronize host wall clocks for certificate validation. [Node PKI](0002-keys-on-openbao.md#node-pki)
- Mutually authenticate every fabric connection and check each leaf's service marker against the credential kind required by the RPC. Derive the sender's region and node ID from the verified TLS trust domain and client leaf and check any claimed sender against them. Check the request's target against the receiving node.
- Include the component kind and assignment ID in every server leaf as CA-signed attributes. Before sending a request, verify that the server's region, node ID, component kind and assignment ID match the expected target from the registry or endpoint configuration, including when dialing an IP address.
- Authorize each MetaStore RPC before dispatch and reject a missing or mismatched cluster digest. For `AppendEntries`, `Vote`, `PreVote` and `InstallSnapshot`, require meta-peer mTLS, the peer allowlist and sender, recipient and membership checks. Allow any allowlisted meta-peer to `Probe` any MetaStore member or learner using meta-peer mTLS and the sender and recipient checks against the configured certificate bindings. Require a distinct client credential and a certificate-bound `cv:meta` token for `Forward`, `ReadIndex` and `Admin`, and apply the sender, recipient, membership, action and target checks. [MetaStore service identity](0007-service-identity.md#metastore)
- Bind numeric Raft member IDs to certificate identities through operator-controlled membership. Before the first membership commits, the durable initial voter map also supplies bindings. A receiver with neither a persisted vote nor a log may accept an allowlisted peer for replication catch-up, subject to its known bindings. Election votes require a stored membership binding. Later members get their membership bindings through the Raft log.

## Bootstrap

Unseal OpenBao and provision regional trust, node identities and distinct instance credentials. Configure every MetaStore node with the same `initial_members` map of Raft IDs to certificate node IDs and a cluster-specific `cluster_token`. On an empty data directory, persist both the map and its cluster digest atomically before serving RPCs or voting. Compute the digest as SHA-256 of the UTF-8 token followed by the canonical map. Encode the map with opening and closing braces around concatenated `raft-id:node-id;` entries in numeric Raft ID order, using decimal IDs and no whitespace.

Supply identical initial peer addresses and identities on every initial voter. Each initial voter writes the genesis membership locally on first startup before voting or serving Raft RPCs. A majority of the initial voters can elect a leader and commit the membership. Initialization is idempotent for the same genesis membership, and restarts use durable Raft history.

At the elected leader, seed the operator-assigned control records from deployment configuration along with issuer trust, system accounts, instance registrations and grants. Follow the 0007 bootstrap sequence and establish verifiable authorization state before accepting service traffic or agent registrations. [0001 §11](0001-v1-architecture.md#11-decisions) · [0002 Node PKI](0002-keys-on-openbao.md#node-pki) · [0007 bootstrap](0007-service-identity.md#bootstrap-and-failover)

Configure each agent with regional trust roots and an ordered list of control addresses with their expected server identities. Retry across that list with bounded backoff.

## Registry

The registry lives in the region's MetaStore. Only the control-plane registry service writes `nodes/{node}` and its children, including through forwarded requests.

| Record | Key | Content |
| --- | --- | --- |
| Node | `nodes/{node}` | unleased record with node ID, region, zone, roles, fabric address, agent version, labels, `schedulable` (true/false), `drain` state, registration time and registration generation |
| Liveness | `nodes/{node}/alive` | attached to the lease for the current registration generation |
| Inventory | `nodes/{node}/inventory` | latest inventory snapshot under the same lease |

- **Ownership.** Operators own admission, region, zone, roles, labels, cordon and drain. The registry service admits nodes from operator assignments. Roles are `control`, `compute`, `storage` and `lb`, in any combination. An admitted agent may report only its own address, version, inventory and liveness through authenticated registry RPCs. Ordinary agents have no raw MetaStore write, forwarding or lease authority.
- **Registration.** Registration is idempotent and preserves operator fields. The registry service verifies the existing admission for the authenticated assignment and accepts a renewed leaf for that assignment. The first registration establishes an agent session, whose generation identifies subsequent inventory and renewal requests. Retrying the same registration returns its generation without starting another session.
- **Liveness.** Lease TTL is an integer in 1–3600 seconds, default 15 s [design]. The agent uses a monotonic timer to request renewal before expiry, every 5 s [design] by default. Configure the renewal interval shorter than the TTL. The registry service manages the MetaStore lease. It checks the current generation and renews only the lease for that generation. Each inventory write checks the same generation atomically and explicitly supplies the current lease because `put(..., None)` clears the lease attachment. Use committed MetaStore lease state for liveness. Leader changes or loss of quorum can delay expiry. On committed expiry, both leased keys disappear at one revision, the node becomes unreachable and the unleased node record persists.
- **Operator authorization.** Check the corresponding `org:nodes.{get,list,cordon,drain,delete}` permission at `org` for every operator registry RPC. Register the permissions in `cv-iam` and use explicit grants matching 0003. `org.node-viewer` grants get and list. `org.node-admin` grants all five actions. Both roles are bindable only at `org`. [Permission registry and role grants](0003-naming.md#permissions)
- **Cordon and drain.** Cordon sets `schedulable = false` to stop new placements. Setting `drain` requests workload evacuation. M4 records and exposes the drain state. The milestones that own each workload kind execute the drain.
- **Deletion.** Delete the node record and leased keys, and durably retire its assignment so outstanding bootstrap, renewal and fabric credentials are fenced. Enforce the retirement on later RPCs, including on existing connections, under the 0007 verification rules. [Service-token verification](0007-service-identity.md#verification-on-every-call)

## Inventory

The agent publishes an inventory snapshot at registration, whenever it changes and every 30 s [design] otherwise. Each serialized inventory value is limited to 1 MiB. Reject oversized inventory atomically and preserve the previous snapshot. The snapshot contains the following fields.

- CPU: model, sockets, cores, threads, NUMA nodes, and the CPU feature flags used for migration compatibility;
- memory: total and allocatable bytes;
- block devices: path, size, rotational or not, model, and whether the device is reserved for cloudverve;
- network interfaces: name, MAC, MTU, link speed and addresses;
- kernel version, and the presence and versions of required components (Cloud Hypervisor, DRBD, nvmet, nftables) for the node's roles.

Inventory values come from the host's own interfaces (`/proc`, `/sys`, component version commands). Report missing components required by the node's roles. Placement requires current liveness, inventory attached to the current lease, operator approval for scheduling and readiness for the requested role.

## Fabric

- The fabric is gRPC over TLS from `cv-tls` (TLS 1.3, hybrid post-quantum key exchange, session resumption disabled and mutual authentication under the applicable regional trust roots). Require 0007's certificate-bound service token on each service RPC. [Service-token verification](0007-service-identity.md#verification-on-every-call)
- **Agent → control plane.** Register, request lease renewal, publish inventory and report events. Authorize each action with its `system:nodes.*` permission at `projects/cv-system`. Match reports to the admitted assignment from TLS and enforce the applicable registration generation. Event reports cannot modify registry fields. Workload milestones define additional methods and their service credential requirements. [Internal RPC authorization](0007-service-identity.md#internal-rpc-authorization) · [M5 workload identity](0005-tenant-networking.md#metadata-and-dns)
- **Control plane → agent.** Later milestones define commands for the host's roles. M4 defines the service, authentication, timeouts, a `Ping` call and a `Describe` call (node ID, version, roles, uptime).
- On every control-plane call to an agent, including on established connections, require the method-specific mTLS command credential and a valid certificate-bound `cv:node-agent` token for the registered control instance. Require a valid allow decision that covers the caller's operator-assigned `control` role, command authority and receiving node's eligibility. Keep command private keys and their issuance and renewal credentials isolated from co-located services. [Control instance authorization](0007-service-identity.md#internal-rpc-authorization)
- Requests carry a deadline. Mutating commands carry an idempotency key scoped to the caller's account UID and instance registration, target and method across token and leaf rotations. Persist the key, argument fingerprint and pending state before executing. Reject key reuse with different arguments, coalesce identical requests in progress and persist the result or confirmed failure before returning it. Return a recorded result only after applicable authorization and workload revision checks. After restart, reconcile pending outcomes with workload state before repeating a side effect.
- Limit each RPC message to 4 MiB.

### Command authorization

- The registry RPC `AuthorizeCommand(caller_assignment_id, caller_principal, cv_uid, cv_epoch, method, target_node)` returns `{allowed, valid_until, decision_revision}` bound to those request values. The agent takes the assignment ID from the command caller's verified TLS leaf and the service-account principal (`sub`), `cv_uid` and `cv_epoch` from its verified service token. Require the querying agent's `cv:registry` token and `system:commands.authorize` at `projects/cv-system`. Derive the querying agent's region and node from its mTLS identity and restrict the target to that admitted node in that region.
- Verify against current authoritative state that the caller's assignment has the operator-assigned `control` role and that the assignment and method-specific credential registration are active. Verify that the principal and UID match the registration and its live enabled account and that the credential epoch is current. Check the account's IAM permission for the command at `projects/cv-system` and the target's eligibility. Return the revision used for the decision and set `valid_until` no later than 30 seconds after authoritative observation.
- Before executing any command, including `Ping` and `Describe`, obtain an allow decision from `AuthorizeCommand` or reuse an unexpired allow decision keyed by `(caller assignment, principal, UID, epoch, method, target)`. Invalidate cached decisions on relevant revision changes or a gap in a watch used to invalidate them. Deny execution if the registry denies the command or no valid allow decision is available. Apply the same checks on established connections. Compare the authorization and assignment revisions at mutation commit as required by 0007.
- Agent command authorization has a maximum revocation latency of 30 s [design] from the authoritative revocation.

## Agent restarts and upgrades

- The agent holds no workload state that only exists in its memory. Workload processes (Cloud Hypervisor VMs, DRBD resources, the nvmet configuration, nftables rules) run independently of the agent process and survive agent restarts.
- On start, the agent re-derives its view from the host and MetaStore and re-attaches to running workloads; it never restarts a workload because the agent restarted.
- On restart, the registry grants a fresh lease and, conditional on the observed registration generation, atomically advances the generation and replaces `alive` and `inventory` under the fresh lease. Fence the previous generation so stale publishers and renewals cannot affect the current registration. A restart preserves continuous liveness only if the replacement commits before the old keys expire.
- Agents are upgraded one node at a time. [Rolling upgrades](0001-v1-architecture.md#11-decisions)

## Verification

- Verify valid A→B traffic and deny wrong-sender and wrong-recipient requests across RPC families, including each MetaStore method. When dialing by name or IP, reject a same-host server with the wrong component kind or assignment ID before sending a request. Deny MetaStore methods that the authenticated caller lacks permission to use.
- Deny issuance and renewal for identities outside the credential's assignment and accept a renewed leaf for the same assignment. Verify that deletion fences outstanding credentials. Deny self-promotion and direct registry writes by agents, and preserve operator fields on registration retries.
- Verify command decisions for `Ping` and `Describe` and deny queries for another agent's node. Deny reuse of a decision when any cache key field changes. Verify revocation on open connections within 30 s of authoritative revocation. Exercise removal of the `control` role immediately after issuance of a cached decision with no cache invalidation. Deny execution when no valid allow decision is available, including a registry outage after cache expiry. Deny calls from co-located services without command authority and calls with an unauthorized method or ineligible target.
- Verify that each initial MetaStore voter initializes idempotently and the remaining majority can commit genesis after the first candidate crashes after receiving votes. Verify recovery from a stored vote without a first log entry, reject mismatched initial members or cluster tokens, and verify that later learners get bindings from membership log entries. Bootstrap the first control node from the configured membership and operator assignments. Exercise failover across configured control endpoints.
- Check the exact `org.node-viewer` and `org.node-admin` grants at `org`. Deny project bindings of either role and verify that `project.owner` alone cannot perform any of the five operator actions.
- Race a restart against lease expiry and a stale publisher. Verify that a running workload survives, the stale generation is fenced and continuous liveness depends on the replacement committing before expiry. Verify that the leased keys reappear when the agent registers after expiry.
- After a second inventory write, let the current lease expire and verify that both leased keys disappear at one revision, the node record survives and placement excludes the node. Verify that placement also excludes a cordoned node and a node unready for the requested role.
- Parse inventory from a real Linux host and from fixture `/proc` and `/sys` trees. Verify atomic rejection of oversized inventory and enforcement of the RPC size limit.
- Retry a mutating command with a fresh token and the same idempotency key. Verify that identical arguments produce one side effect and that changed arguments are rejected. Restart after an uncertain outcome and verify reconciliation before any side effect is repeated.

## Revisions

2026-12-02 — Applied 0007 service identity to fabric bootstrap and RPC authorization, with IAM command grants and per-instance fencing.

2026-12-02 — Added server component and assignment verification, learner `Probe` peer authentication and registry-backed command decisions.

2026-12-02 — Extended read-only `Probe` to all MetaStore members and learners and bound command decisions to the caller's account identity and credential epoch.
2026-12-02 — Defined service-scoped node, MetaStore peer and command credentials, constrained the MetaStore catch-up exception, and specified durable command idempotency.

2026-12-02 — Defined durable MetaStore cluster identity, one-voter initialization and digest checks on peer RPCs.

2026-12-02 — Made every initial MetaStore voter initialize locally so a surviving majority can bootstrap.
