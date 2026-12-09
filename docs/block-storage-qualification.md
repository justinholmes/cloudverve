# Block storage qualification

Real-kernel qualification is pending a bare-metal lab. M6.8 has no kernel runs, measurements or pass verdicts. Live storage commissioning remains closed until the deployment profile passes the [spec 0006 acceptance criteria](../specs/0006-block-storage.md#verification) and the native kernel configuration path passes the authenticated DRBD peer credential non-disclosure check in [issue #106](https://github.com/justinholmes/cloudverve/issues/106).

## Unverified acceptance criteria

These four combinations are pending. Each must pass the applicable criteria in the table below.

| Zonal layout | Attachment method | Real-kernel status |
| --- | --- | --- |
| Two diskful and a diskless tiebreaker | NVMe/TCP | Pending lab |
| Two diskful and a diskless tiebreaker | DRBD diskless | Pending lab |
| Three diskful | NVMe/TCP | Pending lab |
| Three diskful | DRBD diskless | Pending lab |

| Area | Pass criteria still to verify |
| --- | --- |
| Durability and writer authority | Record flush- or FUA-covered acknowledgements before each covered fault, keep both writers issuing competing I/O through each transition, and verify every durable block after recovery. Show no overlapping write authority, no successful old-writer I/O after fencing, a definitive rejection of post-fence submissions by each retired writer, and bounded transport errors. |
| Primary loss and repair | Kill the primary host or stop its DRBD resource under load. A current, quorate candidate takes over after the committed fence proof. Restart the controller during permanent member repair and confirm the returning retired member stays fenced. |
| Retained snapshot repair | On both two-diskful profiles, capture multiple snapshots and lose one member. Keep disk and snapshot redundancy degraded after the live replica is current while any copy is delayed or corrupt. Block deletion and cleanup of the last copy. Complete repair, lose the other original member and verify every rebuilt snapshot extent. |
| Partitions | Independently isolate the primary and control fabric, including asymmetric partitions. For both two-diskful profiles, isolate the tiebreaker and rejoin it on the other side after degraded writes. Observe `io-error` on quorum loss, deny stale or forced promotion and automatic selection between divergent generations, and recover toward the verified current copy with durable acknowledgements preserved. |
| Paths and compute fencing | Flap NVMe/TCP under load and preserve namespace identity, correct ANA and the attachment generation. Close revoked NVMe sessions or block excluded diskless peer reconnects before opening the replacement path. Exercise NVMe-to-NVMe and handoffs in both directions between NVMe/TCP and diskless, plus diskless-to-diskless, on each layout. Qualify authenticated NVMe/TCP discovery, I/O and reconnect on aarch64 and verify diskless selection for affected zonal nodes. For diskless, verify the consumer cannot substitute for the configured tiebreaker or leave a path to a fenced primary and that NVMe exports remain inaccessible while diskless serves. |
| Agent, controller and MetaStore recovery | Crash after intent, during host mutation (including partial nvmet apply), and before acknowledgement. Replay delayed promote and export commands and stale proofs across two primary changes with the same attachment, including after reboot. They cannot reopen a writer. NVMe/TCP retains the NQN for storage-only changes. During MetaStore interruption, existing I/O remains subject to quorum and new access changes are blocked. |
| Admission and QoS | Verify policy revocation, resource recreation, node cordon and leased inventory races reauthorize and replan. Verify competing reservations, reserved headroom, the measured mixed capacity envelope and 70% per-node admission limit. Measure the binding IOPS or throughput limit within 5% of provisioned after warm-up with 4 KiB, larger and mixed I/O for VM and non-VM consumers, including after online changes and failover. Retain the workload and window, and apply the 550 MB/s ceiling to the three-diskful 10 GbE reference profile. |
| Reference latency | For both two-diskful 10 GbE attachment methods, publish the 4 KiB read p50 and p99 against 200 µs and 1 ms and write p50 and p99 against 400 µs and 2 ms. Record the measured host, media, replication and workload profiles, with confirmed or lower targets. |
| Snapshot and clone | Kill the agent with I/O suspended and delay a replica receipt beyond the watchdog deadline. Verify I/O resumes and the invalidated snapshot stays unpublished. Race clone admission with deletion and verify point-in-time data, clone independence, fresh DEKs and reservation cleanup. |
| Lifecycle and keys | Verify online grow, reuse of a matching LUKS header after interrupted formatting, quarantine of unexpected headers, denial of wrong-node and swapped-envelope requests with a warm cache, fenced cleanup after failed unlock and mapping closure on stop and detach. After key rotation, preserve the recorded wrapping version. For disabled, destroy-scheduled or destroyed versions, verify cache expiry preserves existing unlocked I/O and blocks new starts, attaches and clone-source unlocks. Separately qualify the `local` evaluation lifecycle and production rejection. |
| Authorization and transport | Verify role and delegation checks, denial of busy-disk attach and transfer without source detach authority, denial of cross-project or cross-zone attach and clone, and denial of automatic recovery under a replacement VM UID. Verify metadata-only and cross-project isolation in reads, lists, operation polling and errors. Reject substituted targets on connect and reconnect without TLS, wrong NQNs and DH-HMAC-CHAP credentials, plaintext on TLS-required ports, and unauthorized fabric commands. |

## Prepare the lab

- Dedicate a Linux control host and observer outside the fault domain, at least three storage nodes in one zone and two separate compute nodes. Include an aarch64 compute node. Give the observer persistent storage for the ledger, fio JSON, controller and kernel observations, and fault timing.
- Use disposable disks, pools, tenants, keys and workload guests. Use a distinct storage network, test TLS-required ports and authenticated reconnects with TLS disabled. Use separate control, storage and compute fault controls so a storage partition does not implicitly interrupt MetaStore or the observer.
- Configure the 0007 service credentials and exact grants for the controller and agents. Qualify the storage pools with the same media, link, replication and durability settings used by the tests. Confirm VM per-disk limiters and accounting on the dedicated non-VM cgroup under mixed I/O.
- Cover both zonal layouts with both attachment methods. Qualify local storage separately in the evaluation profile. Use the two-diskful 10 GbE profile for the reference latency measurements.

## Run the controller tests

Run the HTTP acceptance test without sockets.

```sh
cargo test --offline -p cv-control --test storage_api storage_api_permissions_and_redaction_cover_success_replay_and_failure
```

On the observer, configure an absolute path to the lab driver and a persistent directory outside the fault domain. Run one test at a time for shared lab resources.

```sh
export CV_STORAGE_LAB_DRIVER=/absolute/path/to/lab-driver
export CV_STORAGE_LAB_RESULTS=/absolute/path/to/observer-results
cargo test --offline -p cv-control --test storage_lab -- --ignored --nocapture --test-threads=1
```

The driver supplies the lab's power, network, process and device controls. Configure those controls using the lab's inventory. The Rust tests invoke the driver as `lab-driver RESULTS_DIRECTORY COMMAND [ARGUMENTS]`. Return one JSON value on standard output for each command. Write raw, time-correlated observations and fio JSON to the results directory. Keep credentials, envelopes, private paths, equipment identifiers and key material out of published results.

- `start SCENARIO LAYOUT METHOD` provisions a fresh disposable workload through the controller and returns the applied layout and method, kernel, generic host and media descriptions, and booleans for authenticated DRBD and service identity. Use the `single` layout for a `local` disk in the evaluation profile.
- `step NAME` triggers the named fault or controller operation and reads the postconditions from kernel and controller observations. Return their named values as a JSON object. `handoff METHOD` also returns the applied method. Use the case assertions in [storage_lab.rs](../crates/cv-control/tests/storage_lab.rs) for the required values. Wait for observable states and capture timeouts as evidence.
- `capture-snapshots` and `read-rebuilt-snapshots` return maps from snapshot name to the digest of the full captured extent. Re-read the repaired images from the replacement after the other original member is unavailable.
- `expire-wrapping-version STATE` changes the exact recorded version, including after rotation, and reports that version state, the configured cache TTL and elapsed wait in milliseconds. Use the real expiry on each relevant consumer.
- `measure-qos MODE LOAD PHASE` returns the provisioned binding limit and observed value in the same units and the warm-up and measurement duration in milliseconds. Run reads and writes through a common limiter with sufficient offered load. Record IOPS and decimal MB/s for every sample and retain fio JSON, throttle counters and the applied limit. Repeat after an online limit change and after failover. A measured binding limit must be within 5% of the provisioned value.
- `measure-4k DIRECTION` returns the block size, link rate, I/O count, measurement duration, latency percentiles in nanoseconds, measured IOPS and MB/s, and corresponding admission ceilings. Use direct I/O, record read and write p50/p99 separately and put the raw reports in `fio-results.jsonl`. Record queue depth, job count, read/write mix, FUA or flush policy and measurement window. Publish lower profile ceilings if qualification cannot confirm the reference targets. Apply the 70% per-node admission rule and the three-diskful 550 MB/s reference ceiling independently.
- `cleanup` returns JSON `true` after removing the disposable workload, restoring fault controls and releasing reservations. Preserve the evidence directory on success or failure.

### Durable write ledger

The `start-competing-fio-writers` step starts the incumbent and candidate workloads through their controller-provisioned paths. Use fio direct 4 KiB writes with `verify=crc32c` and a unique verification pattern at each globally unique aligned byte offset. Use the same verification pattern and recorded offset for the recovery readback. Record submission and completion for both writers even when a path is fenced or unavailable. Record durable completion only for successful FUA or successful explicit flush covering individually recorded writes. Keep the ledger on the observer and flush its updates there.

Write `ledger.jsonl` as an ordered stream with a contiguous one-based sequence and observer-monotonic nanoseconds. Each writer identity uses its attachment generation, primary epoch and opaque path identifier. Record these events.

- `fault` carries the `name` of each covered injection using the case's step name. Record the marker immediately before injecting the fault. Obtain a new flush- or FUA-covered acknowledgement from the current writer since the preceding marker.
- `promote` and `fence` identify the writer and correspond to committed controller evidence and verified kernel postconditions.
- `submit` carries the writer, offset and pattern.
- `complete` carries the offset, result and FUA flag. The accepted result categories are `success`, `io-error`, `disconnected` and `timeout`.
- `flush` identifies the writer and the offsets covered by a completed flush.

Use the same observation timeline for faults, controller fences and I/O. Record each required transition between its fault marker and the next injection or the end of the ledger. At each fence, the incumbent and the writer promoted next must both have outstanding writes submitted since the later of the fault marker and the preceding fence. Record successful I/O from the replacement, plus a new submission from the retired writer and its definitive I/O error or disconnect within the transport error bound. Finish recording that evidence before the next fault marker. Preserve the underlying causal evidence when collecting from multiple hosts. An uncertain order leaves the run failed or inconclusive. `stop-writers` waits for visible completions and returns the event count and the configured maximum transport error time in milliseconds. `read-acked-blocks` reports each durable offset, pattern, fio error and bytes verified through the recovered path. The test compares the entire recovered set to the observer's ledger and checks writer authority, old-generation failures and bounded completion.

### Earlier kernel cases

Run the M6.2 and M6.4–M6.7 ignored tests in the same qualified lab. Use the prerequisites recorded with each test and the [node qualification driver](../crates/cv-node/tests/storage_qualification/README.md).

```sh
cargo test --offline -p cv-storage-model --test kernel -- --ignored --nocapture --test-threads=1
cargo test --offline -p cv-node --test storage_transport -- --ignored --nocapture --test-threads=1
cargo test --offline -p cv-node --test storage_qualification -- --ignored --nocapture --test-threads=1
cargo test --offline -p cv-node --test storage_snapshot -- --ignored --nocapture --test-threads=1
```

## Result template

Record a row for every combination exercised. Use generic descriptions and attach sanitized evidence to the qualification record. A blank result means the case has no recorded measurement or verdict.

| Run field | Recorded value |
| --- | --- |
| Date, revision and lab run ID | |
| Kernel, CPU architecture, host and media profile | |
| Replication layout, authenticated transport, attachment method and link rate | |
| Pool settings, FUA or flush policy and physical durability assumptions | |
| fio version, block size, queue depth, job count and workload mix | |
| Warm-up, measurement window and sample count | |

| Scenario and profile | Durable acknowledgements | Verified offsets | Overlap or revoked completions | Maximum transport error duration | Verdict and evidence |
| --- | ---: | ---: | ---: | ---: | --- |
| | | | | | |

| 4 KiB two-diskful 10 GbE latency | Target | Measured | Window and evidence |
| --- | ---: | ---: | --- |
| Read p50 | 200 µs | | |
| Read p99 | 1 ms | | |
| Write p50 | 400 µs | | |
| Write p99 | 2 ms | | |

| QoS profile, consumer and workload | Phase | Provisioned IOPS and MB/s | Measured IOPS and MB/s | Binding error % | Window and evidence |
| --- | --- | --- | --- | ---: | --- |
| | Baseline | | | | |
| | Online change | | | | |
| | Failover | | | | |

| Confirmed profile | Admission IOPS | Admission MB/s | Per-node mixed capacity and headroom | Evidence |
| --- | ---: | ---: | --- | --- |
| | | | | |

Record snapshot repair states and verified extent digests, wrapping-version transitions and observed cache expiry, authentication and reconnect outcomes, aarch64 method selection, local lifecycle results, and any case whose evidence is incomplete.
