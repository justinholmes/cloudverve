# cv-meta

Revisioned metadata storage with transactions, leases, and prefix watches.

## Membership and registry access

Only control-plane processes are MetaStore members. Use the distinct OpenBao PKI
role `meta-peer-{assignment-id}` to issue each member's `meta.tls.cert`. The leaf must have the node
ID as its CN and exactly the DNS SANs `cloudverve-meta` and the node ID. Keep
`meta.tls.key` readable only by the control-plane service user and scope the
issuance and renewal credentials to that service. Every MetaStore RPC checks the
peer credential kind. The `Forward` RPC also requires a Raft membership binding. Members can submit registry
transactions over MetaStore, including conditional lease renewal to fence stale
registration generations. Node agents use the authenticated registry fabric service
and have no direct access to MetaStore keys, forwarding, or leases.

## Error handling

`MetaError::Unavailable` is retryable for reads and writes that are safe to repeat.
A write with an unknown outcome may already have committed. `MetaError::PermissionDenied`
is terminal for the request under the current credentials and permissions.

## Membership administration

Set `meta.admin_identities` to the certificate node IDs allowed to mutate membership over
the Admin RPC. The allowlist defaults to empty and should be consistent across potential
leaders. The RPC also requires a current Raft membership binding and a `cv:meta` token
on a separate client leaf. Grant Status, AddLearner, Promote, Remove and
UpdateAddress independently. Registry operator permissions remain at `org`.

Forward and ReadIndex also require the separate client leaf and `cv:meta`
token, with registration grants scoped to the exact cluster and operation.
A Forward relay presents an additional issuer-signed delegation for the exact
command and recipient. The leader verifies the origin and forwarder scopes
against leader-local state and fences their revisions at commit.

Adding a learner or changing an endpoint requires a successful Probe. The
reply identifies the responder's certificate node ID, numeric Raft ID,
credential kind and signed assignment. Configure the peer allowlist in
`meta.raft.peer_identities` and the signed assignment for each expected peer
node ID in `meta.raft.peer_assignments`. Use a separate
`meta.raft.service_client_ca` trust bundle for token-protected clients.

Use the same `cluster_token` and `initial_members` Raft-ID-to-certificate-ID map
on every node, including later learners. Choose a distinct token per cluster.
On first startup, each node persists the map and cluster digest before it
serves RPCs. Starts with a changed map or token fail against that data directory.
An existing Raft data directory must already contain the persisted cluster identity.
Configure every initial voter with identical `peers` addresses and identities
matching the persisted map. On first startup each initial voter writes the
genesis membership locally before participating in an election. Any majority
of the initial voters can elect a leader and commit that membership. Restarts
use the durable Raft history.

Peer RPCs carry the cluster digest. Before the first membership is committed,
receivers can authenticate original voters from the durable identity map.
Once a membership commits, a Raft sender must match all known committed and
appended bindings for its claimed Raft ID, and at least one binding must exist.
A receiver with neither a stored vote nor a log can accept an allowlisted peer
for catch-up if the peer has no conflicting binding. Election votes require
a binding. Later learners get their bindings from the Raft log. Add planned
learners to the allowlist before joining them.

When retiring a node, remove it from Raft membership if present and remove its
certificate node ID from `peer_identities` on every MetaStore node. Restart the
services with the updated configuration. Registry retirement alone leaves these
operator-controlled bindings in place. Issuer-side retirement enforcement,
command-CA key isolation, and assignment seeding are part of M4.5 (#70). Workload
survival across agent restart is verified in M7, when managed workloads exist.

When an empty receiver cannot match the leader's append prefix and the leader has
committed logs, the receiver asks for a snapshot. The leader replicates a snapshot
to that receiver before proceeding with log replication.

If a snapshot exceeds the receiver's `max_snapshot_bytes`, the leader replays
from the retained genesis only when it binds the current leader's certificate
identity. Replaying from a later membership entry would skip earlier state.
When no safe replay is possible, `ClusterStatus.replication_errors` reports that
the learner requires a snapshot larger than its configured limit.

## Deterministic Raft simulation

The simulator requires the `sim` feature and the Tokio cfg. Keep the compiler
flag scoped to the simulation command so Turmoil can seed Tokio's runtime RNG.

```sh
RUSTFLAGS="--cfg tokio_unstable" CARGO_TARGET_DIR=target/sim \
  cargo test -p cv-meta --features sim --test sim -- --show-output
```

The suite runs 100 seeds per scenario by default. Set `SIM_SEEDS` to a positive
count to override it. To replay a failure, set `SIM_SEED` to the reported seed
and run the named scenario with `SIM_SEEDS=1`.

```sh
RUSTFLAGS="--cfg tokio_unstable" CARGO_TARGET_DIR=target/sim SIM_SEED=42 SIM_SEEDS=1 \
  cargo test -p cv-meta --features sim --test sim \
  random_partitions_preserve_linearizability -- --exact
```

Run the ignored 10,000-seed test as follows.

```sh
RUSTFLAGS="--cfg tokio_unstable" CARGO_TARGET_DIR=target/sim \
  cargo test -p cv-meta --features sim --test sim \
  random_partitions_preserve_linearizability_nightly -- --ignored --show-output
```
