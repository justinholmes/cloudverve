# cv-meta

Revisioned metadata storage with transactions, leases, and prefix watches.

## Membership and registry access

Only control-plane processes are MetaStore members. The M4.1 peer allowlist
enforces that membership, including for the `Forward` RPC. Members can submit
registry transactions over MetaStore. Node agents use the authenticated registry
fabric service and have no direct access to MetaStore keys, forwarding, or leases.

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
