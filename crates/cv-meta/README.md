# cv-meta

Revisioned metadata storage with transactions, leases, and prefix watches.

## Membership and registry access

Only control-plane processes are MetaStore members. The `Forward` RPC requires a
Raft membership binding to the caller's certificate. Members can submit registry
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
leaders. The RPC also requires a current Raft membership binding. In-process calls on the
leader's `RaftStore` have operator authority. A follower forwards a mutation using its own
certificate, which the leader checks against the allowlist. Registry operator permissions
are checked separately through organization IAM.

Adding a learner or changing an endpoint requires the expected certificate node ID and a
successful probe of the receiver's Raft ID before the binding can commit.

Set the required, non-empty `meta.peer_identities` allowlist on every MetaStore node.
It controls certificate admission for Raft RPCs. Known committed and appended
Raft member bindings must also agree with the sender's certificate. An allowlisted
sender with no known binding can replicate to a new learner. Add planned learners
to the allowlist before joining them. After removing a voter from Raft membership,
remove its certificate node ID from `peer_identities` on every node and restart the
services with the updated configuration to revoke its Raft authority.

When an empty receiver cannot match the leader's append prefix and the leader has
committed logs, the receiver asks for a snapshot. The leader replicates a snapshot
to that receiver before proceeding with log replication.

If a snapshot exceeds the receiver's `max_snapshot_bytes`, the leader replays the
retained log when it can. If the needed entries have been purged,
`ClusterStatus.replication_errors` reports the affected node and its snapshot size limit.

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
