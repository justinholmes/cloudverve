# 0001 · cloudverve v1 architecture

- **Status** — Accepted
- **Date** — 2026-12-01
- **Milestone** — [M0](#15-delivery-milestones)

cloudverve is source-available under the Business Source License 1.1. The licensor is Justin Holmes. The Additional Use Grant permits non-commercial production use, including personal, educational, academic and non-profit use under the licence terms. Each version changes to AGPL-3.0-or-later four years after its first public release. See [LICENSE](../LICENSE) for the terms and the commercial licensing contact.

## 1. Intent

cloudverve is a self-hosted infrastructure-as-a-service platform. Its core region services cover virtual machines, block disks, object storage, identity, networking and keys. The v1 design starts with a fresh public codebase and gives these services separate responsibilities and interfaces.

v1 succeeds when an operator can stand up a region on commodity x86 servers with 10 GbE and tenants can run Linux VMs on replicated disks and use a multi-tenant S3-compatible API with project-scoped IAM, keys and access. Published tests back the platform's claims.

## 2. Goals

- **G1 · VMs.** Run Linux guests in Cloud Hypervisor, place them with zone and placement-group constraints, reattach them across control-plane restarts and live-migrate them for host maintenance. Guest access uses an identity-aware access tunnel exclusively. Windows guests follow in the next phase.
- **G2 · Disks.** Provide replicated block volumes with zonal, regional and zone-redundant layouts, consumed by default over NVMe/TCP, with per-volume enforcement of provisioned IOPS and throughput.
- **G3 · Object storage.** Run multi-tenant object storage on RustFS with an S3-compatible API, project-scoped bucket namespaces and a project boundary enforced in the request path.
- **G4 · Identity and keys.** Provide projects, IAM roles and bindings, service accounts and an OIDC provider. Back KMS and Secrets with OpenBao and support customer-managed encryption keys (CMEK).
- **G5 · Operability.** Support one-node-at-a-time rolling upgrades, drain-aware load balancing, published deployment profiles and a backup/restore drill.
- **G6 · Implementation language.** Write all cloudverve-authored components in Rust.

## 3. v1 non-goals

Windows guests, GPUs, confidential VMs, managed databases, managed Kubernetes, managed serverless containers, managed messaging, CDN, billing integration, cross-region active-active operation and migration tooling for existing deployments are outside v1. Cross-region replication and recovery are in scope after the single-region core.

## 4. Design constraints

- Keep environment-specific data, including real addresses, hostnames and credentials, out of the repository and its history.
- Use at most one redundancy layer per data path. Object storage uses its own erasure coding on dedicated capacity.
- Enforce tenant boundaries synchronously, independently of the correctness and freshness of asynchronous controllers.
- Exclude copied or translated GPL-licensed source from cloudverve, including LINSTOR and DRBD userland source.
- Adopt mature, spec-correct protocol implementations where available, including the NVMe target and consensus core.

## 5. Architecture overview

| Role | Responsibilities |
| --- | --- |
| `control` | 3 or 5 nodes run the API and console, MetaStore voters, placement, storage, object storage policy projection and networking controllers, and the OIDC provider. |
| `compute` | The node agent manages Cloud Hypervisor, the metadata server, VXLAN and bridge nftables, the NVMe/TCP initiator or DRBD diskless attach, and the tunnel relay. |
| `storage` | Hosts DRBD resources, the kernel NVMe/TCP target and RustFS with dedicated drives, and runs the node agent's storage functions. |
| `lb` | Runs an XDP direct server return (DSR) load balancer with Maglev L4 selection and announces service addresses through BGP ECMP. |

Operators assign any combination of roles per node. Dedicated, hyperconverged and mixed clusters are supported. M4 defines node registration, leased inventory, mTLS node identity and the agent-to-control-plane RPC fabric. [Node agent and fabric](0004-node-agent-and-fabric.md) · [Build vs adopt](#12-build-vs-adopt)

## 6. Control-plane state (MetaStore)

MetaStore uses pinned openraft 0.10.x with a redb log and state machine behind a narrow Rust trait. It supports the following operations.

- KV get, put and delete with revisions.
- Multi-key compare-and-swap transactions.
- TTL leases that expire their attached keys.
- Watches on a key or prefix from a revision. If the revision has been compacted, clients re-list and start a new watch from the listed revision plus one.
- Linearizable reads, snapshots and restore.
- Membership changes to add learners, promote them and remove members.

When watch history exceeds its configured window (100,000 revisions by default), automatic compaction uses the inclusive floor `current_revision - watch_history + 1`. This retains exactly `watch_history` revisions through the revision used to compute the floor. A new Raft leader waits at least one configured compaction interval before proposing its first compaction, and waits at least that long between subsequent proposals.

MetaStore holds control metadata only. It stores projects, IAM, VM, volume, bucket and network records, placement inventory and reservations, leases and an audit index. Values have a size cap, with 1 MiB as the reference limit. The default is 3 voters on separate hosts, in separate failure domains where available. Export snapshots hourly to object storage, keep an off-site copy and document the restore procedure.

Run openraft's storage conformance suite against the redb adapter. Kill processes during writes, snapshots and membership changes and verify that acknowledged writes survive. Use deterministic simulation for lease expiry and watch recovery and Jepsen-style partition tests in a representative test environment. MetaStore is detailed in a later spec (milestone M1).

## 7. Block storage

**Data path.** DRBD 9 uses synchronous protocol C, quorum and a single primary on per-node LVM-thin pools. The kernel NVMe/TCP target (`nvmet`) exports volumes with ANA state Optimized on the primary and Inaccessible elsewhere. Consumers use the kernel initiator with native multipath, and Cloud Hypervisor presents the namespace as a virtio disk.

**Attach methods.** Each compute node uses `nvme-tcp` by default or `drbd-diskless`. Validate the aarch64 NVMe/TCP initiator against the kernel target and use diskless attach if initiator issues persist.

**Controller.** Implement the Rust storage controller in a clean room using DRBD documentation and man pages, without reading or using LINSTOR source. The controller and storage agent handle the following operations.

- Store resource and volume records in MetaStore and place replicas according to zone rules.
- Manage LVM-thin, generate `.res` files and call `drbdadm` for `up`, `primary` and `secondary`.
- Configure `nvmet` through configfs, including subsystems, namespaces, ANA groups, host NQN allow-lists, DH-HMAC-CHAP and optional NVMe/TCP TLS.
- Use `cryptsetup` for LUKS, and LVM-thin with DRBD I/O suspend for snapshots and clones.
- Support online resize and failover with quorum-fenced promotion and an ANA state change. `drbd-reactor` is optional.

| Disk type | Availability model | Replica layout |
| --- | --- | --- |
| `local` | Persistent storage for evaluation only | 1 replica. The production profile rejects this type. |
| `zonal` (default) | Redundancy within one zone | 2 diskful replicas plus a diskless tiebreaker in one zone, with a 3-diskful option. |
| `regional` | Synchronous protection across two zones | 2 diskful replicas in 2 zones plus a tiebreaker in a third failure domain. Force-attach requires confirmed fencing. |
| `zone-redundant` | Diskful redundancy across three zones | 3 diskful replicas, one per zone. |

**Single writer.** Promotion requires DRBD quorum on the new primary and confirmed quorum loss on the old primary, which returns I/O errors without quorum. Takeover is refused until fencing can be confirmed. [Decisions](#11-decisions) covers fencing the previous compute host for automatic VM recovery.

**Performance model.** Each volume has a size, provisioned IOPS and throughput in MB/s, subject to the ratios for its performance class. Enforce limits on the host through Cloud Hypervisor's per-disk rate limiters for VMs or cgroup `io.max` for other consumers. Benchmark each storage node with fio during onboarding and admit workloads against 70% of measured capacity. Allow online volume growth and performance changes. Expose per-volume IOPS, throughput, latency histograms and throttle metrics.

**Backups.** v1 ships full snapshots through an S3-compatible API and v1.1 adds incremental `thin_delta`-based shipping. Consistency groups capture multiple volumes at one point in time. Restore into a new volume.

The block storage controller is detailed in a later spec (milestone M6). Regional and zone-redundant disks, backups and disaster recovery are detailed in a later spec (milestone M12).

### 7a. 10 GbE reference profile

Benchmark these targets on a representative 10 GbE profile and publish confirmed or lower targets.

| Performance class | Baseline | Maximum per volume | Class constraint |
| --- | --- | --- | --- |
| `standard` | 3,000 IOPS, 125 MB/s | 16,000 IOPS, 500 MB/s | ≤ 500 IOPS/GiB |
| `performance` | 6,000 IOPS, 250 MB/s | 50,000 IOPS, 1,000 MB/s | NVMe with power-loss protection only |

- On 10 GbE, cap 3-diskful layouts (`zone-redundant` and the 3-replica zonal option) at about 0.55 GB/s per volume.
- For 4 KiB I/O with 2 replicas in one zone, target NVMe read latency of p50 ≤ 200 µs and p99 ≤ 1 ms, and write latency of p50 ≤ 400 µs and p99 ≤ 2 ms.

## 8. Object storage

cloudverve implements the S3-compatible protocol through RustFS and uses S3 protocol terms as compatibility names.

**Engine.** Pin a stable RustFS release. Spread erasure sets across 3 zones where available. Use dedicated drives formatted with XFS or 1:1 exclusively reserved volumes. Exclude shared thin pools and replicated disks from the RustFS data path.

**Data path.** Clients use S3 SDKs against the S3-compatible API implemented by RustFS. The client connects to the object storage VIP. The LVS-style XDP DSR and Maglev L4 load balancer selects a RustFS node, which responds directly to the client without a proxy hop.

**Drain.** The load balancer takes its backends from MetaStore. When a node is marked `draining` and fails readiness, give it weight 0 for new flows. The flow table pins existing flows until they finish or a timeout passes, with a default of 5 minutes. The orchestrator upgrades one storage node at a time and waits for healing and readiness before proceeding. Load balancing and drain orchestration are detailed in a later spec (milestone M10).

**Tenancy.** Compose the default bucket name as `<name>-<project-id>-<region>-cv` using the creating project's ID and the bucket's region. Operators can opt into classic global names. Atomically reserve the complete bucket name in the applicable namespace and bind it to its owning project. Reject collisions and names over 63 bytes after composition. Authorize from the stored ownership record and tombstone deleted bucket names. [Bucket naming rules](0003-naming.md#resource-names)

**Enforcement.** cloudverve is the source of truth for IAM and RustFS enforces the resulting policy.

- cloudverve acts as the OIDC issuer. RustFS uses web-identity token exchange (S3-compatible STS) to issue scoped credentials with a 15–60 minute lifetime. The cross-project sharing limit is described in [Decisions](#11-decisions).
- The projection controller creates long-lived keys as RustFS service accounts and reconciles cloudverve IAM into RustFS roles and policies.
- Every credential carries a project boundary policy limited to buckets whose stored ownership records identify the project, with named exceptions through explicit two-sided cross-project shares. RustFS intersects that boundary with role grants. Projection errors can under- or over-grant only within the applicable boundary.
- Block public access by default for each project.
- Scope writer multipart permissions to uploads they initiated. Object administrators can list and abort any upload in their scope. Object readers have read-only access to versions. [Resource-specific authorization](0003-naming.md#resource-specific-authorization)

**Encryption and accounting.** The S3-compatible API supports server-side encryption with KMS keys (SSE-KMS in S3-compatible terms). RustFS uses `vault_transit` with OpenBao and defaults to the platform-managed project key unless a CMEK is configured. Enforce hard quotas per bucket, track project totals through the controller, send the RustFS audit webhook to the cloudverve audit log and expose usage metrics.

**Adoption gates.** Before building on RustFS, verify all four gates.

1. Run the compatibility, durability, failure-safety and performance harness on representative hardware.
2. Verify that boundary policies intersect with role grants and enforce multipart upload ownership as specified.
3. Verify that service-account deletion takes effect immediately on every node.
4. Verify the policy conditions required for service perimeters.

If any of gates 2–4 fails, implement the affected capability through a co-located cloudverve gateway on each RustFS node. That retains the DSR path and adds one loopback hop. If the gateway is needed, isolate SigV4 and presigned request verification in a crate. See [Decisions](#11-decisions) for the engine adoption rule.

**CI release gate.** Prove cross-project denial on API requests, presigned URLs, list operations and copy-source access. Verify that colliding names can be reserved by only one project, that overlong composed names are rejected, and that authorization follows the stored owner. Test revocation within the documented bound, tombstone behaviour and restore safety. Integration of the S3-compatible API is detailed in a later spec (milestone M9).

## 9. Identity, IAM and keys

**IAM model.** Define projects, principals and predefined roles with service-qualified names. Bind `org.admin` and `org.project-creator` at `org` and evaluate project creation there. Write the creator's first `project.owner` binding atomically with project creation and give the creator access to poll its own creation operation. List projects using per-project authorization. Project and descendant-resource bindings cannot grant organization-level authority. The standalone `iam` crate (`cv-iam`) owns the model and evaluator and persists data through MetaStore. Follow the names, grants, binding scopes and delegation rules in [spec 0003](0003-naming.md).

**Authentication.** The console uses OIDC login with an upstream identity provider. Clients exchange access keys for short-lived JWTs. Workloads obtain identity tokens from the metadata server. cloudverve is the OIDC issuer for web-identity token exchange (S3-compatible STS) and external federation and serves discovery and JWKS. Identity and the core API are detailed in a later spec (milestone M2).

**Keys.** OpenBao backs KMS and Secrets. Support CMEK for LUKS disks, buckets using server-side encryption with a managed key, and secrets. Default to platform-managed per-project keys. Issue fabric and node certificates through OpenBao PKI and cache them on disk. Obtain service addresses and certificate authorities only from configuration.

**Post-quantum TLS.** Use hybrid `X25519MLKEM768` on every rustls endpoint and pass the `aws-lc-rs` provider explicitly. [Keys on OpenBao](0002-keys-on-openbao.md) details KMS, Secrets, PKI and the hybrid TLS provider for milestone M3.

## 10. Compute and networking

**Virtual machine monitor.** Run Cloud Hypervisor v55.x from a templated systemd unit per VM. Use its REST API over a Unix socket, reattach on agent restart, use direct I/O for disks and provide a serial console.

Attaching a disk or network requires permission to create or update the VM and `use` permission on the attached resource. [Resource-specific authorization](0003-naming.md#resource-specific-authorization)

**Placement.** Filter for current liveness, leased inventory, operator approval, role readiness and workload feasibility. Score candidates across resources including disk IOPS and throughput budgets and optional replica locality, then make a relaxed randomized selection. Support zones and placement groups. Commit optimistically at the node and retry on contention. Return `RESOURCE_EXHAUSTED` with reason `insufficient-capacity` and identify the exhausted placement constraint. Group hosts into CPU-compatibility pools for migration. Placement is detailed in a later spec (milestone M7). [Node inventory and eligibility](0004-node-agent-and-fabric.md#inventory)

**Live migration.** Use pre-copy with `downtime_ms`, maintenance-event metadata and a drain orchestrator. Migrate only between hosts in the same CPU-compatibility pool. The destination reconnects through NVMe/TCP multipath for the disk handoff. Live migration and maintenance are detailed in a later spec (milestone M11).

**Access tunnel.** A WebSocket edge connects to an mTLS relay, which dials from the metadata address on the tenant bridge. Authorize with `compute:vms.tunnel` and audit access. The `cloudverve` CLI provides `auth login`, `compute start-tunnel` and `compute ssh`. Access is detailed in a later spec (milestone M8).

**Networking.** Use VXLAN per project. Apply per-tenant bridge nftables with default-deny ingress, a tunnel allow rule and a metadata exception. Use per-tenant conntrack zones and bind metadata access and anti-spoofing to each VM's TAP interface and addresses. See [Decisions](#11-decisions) for IPAM, addressing, NAT and MTU. Networking is detailed in a later spec (milestone M5).

## 11. Decisions

1. **Atomic reservations.** VM creation reserves host RAM and vCPU, disk replica capacity and IOPS budget, and project quota in one MetaStore transaction so that concurrent placements cannot partially reserve resources. Every create, attach and delete carries a client-supplied idempotency ID so it can be retried safely.
2. **Overcommit.** Default CPU overcommit is up to 4:1 and operator-configurable. RAM is 1:1. Admit thin-provisioned disks against physical capacity with headroom for snapshots, rebuilds and metadata. Alert on pool data and metadata usage at 70% and 85% to give operators time to act.
3. **Bootstrap and out-of-band access.** Bring up dependencies before their consumers in this order.

   1. Start and unseal OpenBao, then issue operator-assigned node identities. [Node PKI](0002-keys-on-openbao.md#node-pki)
   2. Initialize the configured MetaStore voters.
   3. Start the rest of the control plane and seed the assigned control records before accepting agent registrations. [Fabric bootstrap](0004-node-agent-and-fabric.md#bootstrap)
   4. Storage nodes with DRBD, `nvmet` and RustFS.
   5. Load balancers, with BGP announcement after health checks pass.
   6. Compute nodes.

   Use the provider console or IPMI for out-of-band recovery and document the procedure so recovery is independent of the access tunnel.
4. **Tenant networking.** Inject static addresses through metadata and cloud-init to keep address assignment under IPAM control. Omit DHCP from tenant bridges. CIDRs within a project must be non-overlapping. For VXLAN, set MTU to underlay MTU minus 50 bytes. Send NAT egress through the node gateway and tenant DNS through a resolver on the metadata address.
5. **Snapshot consistency.** Default to crash-consistent snapshots so they work without guest software. Add guest-quiesced snapshots in a later phase when a guest agent is present.
6. **S3-compatible API contract.** Support multipart upload, versioning, object lock, conditional writes and ranges as defined by the published RustFS compatibility matrix. Verify RustFS read-after-write and list-after-write consistency in the harness so the contract reflects engine behaviour.
7. **Deployment profiles.** Publish a single-site evaluation profile with 1 control, 1 storage and 1 compute role and no HA. Role co-location and the single-replica `local` disk type let an evaluation on one node boot persistent VMs. The production minimum is 3 control voters, at least 4 storage nodes for RustFS erasure sets, at least 2 storage nodes per zone for disks, a tiebreaker domain and at least 2 compute nodes per CPU pool. The production profile rejects `local` disks and provides capacity for replication and migration.
8. **Automatic VM recovery.** Restart VMs with `automatic_restart` on another host after host loss. Fence at the storage layer and verify withdrawal of the old tenant-network attachment before activating the replacement. Revoke the old compute host's NQN on `nvmet`, or remove its DRBD diskless connection, before the new attach. For DRBD primary takeover, confirm that the old primary has lost quorum and returns I/O errors, and that the new primary has quorum. Wait and alert if either storage fencing or network withdrawal cannot be confirmed. [Network attachment withdrawal](0005-tenant-networking.md#ipam-and-guest-bootstrap)
9. **Cross-project bucket sharing.** Use an explicit two-sided grant that widens the recipient project's boundary only to the named bucket. The recipient uses its own credentials, preserving its identity. Withdrawal takes effect immediately for service accounts and new STS sessions. Existing STS sessions keep access until expiry, with a documented maximum of 15 minutes for shared access. Presigned URLs carry the signer's rights and expire as signed.
10. **Disaster recovery.** Send MetaStore snapshots and OpenBao Raft snapshots hourly to an operator-configured off-site target with an S3-compatible API, separate from the region's RustFS. Send volume backups there when policy requires it. Keep needed key versions with backups. Re-derive credentials from restored IAM and prevent reactivation of revoked credentials or destroyed key versions. The default control-plane RPO is 1 hour. Document the RTO measured in the restore drill. The separate target allows recovery after loss of the region's own object store.
11. **RustFS durability.** Passing the durability gate is required to adopt the engine. The design assumes the engine will pass, so fallback work is limited to policy capabilities as described in [Object storage](#8-object-storage).
12. **CMEK disable and destroy.** After the DEK cache expires (within 15 minutes), block new attaches, VM starts and server-side decryption of affected objects encrypted with a managed key. Running VMs retain unlocked disks until stop or detach, trading immediate interruption for workload continuity. Destroying a key version makes the data permanently unreadable after the scheduled destruction.
13. **Cross-region sequencing.** Deliver the single-region core first, then add asynchronous region-to-region disk replication with RPO ≤ 2 minutes, consistency groups and failover, Secrets replication, and off-site backup restore into another region. This provides regional recovery without requiring active-active writes. Cross-region recovery is detailed in a later spec (milestone M13).
14. **Production envelope.** Set overridable v1 targets of 50 compute hosts, 2,000 VMs, 5,000 volumes, 12 storage nodes, 100 million objects and 5,000 requests per second on the S3-compatible API. Run placement and MetaStore acceptance tests at target scale in simulation and run scaled-down acceptance tests on representative hardware, including a one-node outage. The deployment profiles, reference benchmark and envelope verification are detailed in a later spec (milestone M14).

## 12. Build vs adopt

cloudverve implements the cloud-facing API, console and CLI, MetaStore adapter, IAM and OIDC integration, placement and VM orchestration, clean-room storage controller, metadata service and tunnel, network policy, load balancing, and the object storage and KMS integration layers. Upstream components supply the protocol, persistence and data-plane primitives.

| Upstream component | Use | Licence |
| --- | --- | --- |
| openraft | Rust library for the MetaStore consensus core | [MIT OR Apache-2.0](https://github.com/databendlabs/openraft/blob/main/Cargo.toml) |
| redb | Embedded Rust library for the Raft log and state machine | [MIT OR Apache-2.0](https://docs.rs/crate/redb/latest/source/Cargo.toml.orig) |
| Cloud Hypervisor | Separate Rust VMM process per VM, managed through its local REST API | [Apache-2.0 with BSD-3-Clause terms for applicable code](https://github.com/cloud-hypervisor/cloud-hypervisor/blob/v55.0/vmm/src/cpu.rs) |
| DRBD 9 | Linux kernel module for synchronous block replication and quorum | [GPL-2.0-only](https://github.com/LINBIT/drbd/blob/master/drbd/drbd_main.c) |
| `drbd-utils` | Separate user-space programs, including `drbdadm`, invoked by the storage agent | [GPL-2.0-or-later](https://github.com/LINBIT/drbd-utils/blob/master/drbd.spec.in) |
| `drbd-reactor` | Optional separate Rust daemon for resource events and failover | [Apache-2.0](https://github.com/LINBIT/drbd-reactor/blob/master/Cargo.toml) |
| Linux `nvmet` | Kernel NVMe/TCP target configured through configfs | [GPL-2.0-only](https://codebrowser.dev/linux/linux/drivers/nvme/target/tcp.c.html) |
| LVM2 | Separate tools for thin pools, volumes, snapshots and clones | [GPL-2.0 for the command-line tools](https://github.com/lvmteam/lvm2/blob/main/tools/lvm.c) |
| `cryptsetup` | Separate command-line tool for LUKS disk encryption | [GPL-2.0-or-later](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/README.licensing) |
| Linux XFS | Kernel filesystem for dedicated RustFS drives | [GPL-2.0-only](https://codebrowser.dev/linux/linux/fs/xfs/xfs_super.c.html) |
| fio | Separate benchmark program for storage-node onboarding | [GPL-2.0](https://fio.readthedocs.io/en/latest/fio_doc.html#license) |
| `thin_delta` | Separate thin-provisioning tool for incremental snapshot shipping in v1.1 | [GPL-3.0-only](https://sources.debian.org/src/thin-provisioning-tools/1.1.0-4/Cargo.toml/) |
| RustFS | Separate Rust service for the S3-compatible API, erasure coding and policy enforcement | [Apache-2.0](https://github.com/rustfs/rustfs/blob/main/LICENSE) |
| OpenBao | Separate Go service for keys, secrets and PKI | [MPL-2.0](https://github.com/openbao/openbao/blob/main/LICENSE) |
| rustls | Rust TLS library for platform endpoints | [Apache-2.0 OR ISC OR MIT](https://github.com/rustls/rustls#license) |
| `aws-lc-rs` | Rust cryptography library configured as the rustls provider | [`ISC AND (Apache-2.0 OR ISC)`](https://docs.rs/crate/aws-lc-rs/latest/source/Cargo.toml.orig) |

## 13. Repository and process

- **Workspace.** Use focused Cargo crates. `cv-config` handles shared configuration, `cv-meta` handles MetaStore, `cv-iam` handles IAM and `cv-api` serves the API. `cv-compute` handles VM operations, `cv-storage` contains the controller and storage agent, and `cv-s3` integrates RustFS. `cv-net` handles networking, `cv-lb` handles load balancing, `cv-kms` provides the OpenBao facade and `cv-cli` provides the CLI. `cv-node` is the node-agent binary that composes crates by role. `cv-control` is the control-plane binary.
- **Configuration.** Use a TOML file with `CV_*` environment overrides. Use reserved example domains and RFC 5737 documentation addresses in examples.
- **CI and publication checks.** Run formatting, Clippy, tests and dependency licence and advisory audits. Deny GPL in the Cargo dependency tree. Run gitleaks and an out-of-repository denylist check. Run the object storage isolation gate in CI and the storage fault-injection suite on representative hardware.
- **Contributions.** Maintain `SECURITY.md` and use `NOTICE` for bundled Apache-2.0 components.
- **Delivery.** Work from a spec and implementation plan for each milestone. Write later implementation plans as their prerequisites near completion. Track each milestone in an epic, break work into linked child issues and mark dependencies between them. Review issues and commits for environment-specific details before publication. Each milestone delivers working, tested software.

## 14. Implementation choices

Use a resource-oriented API and resource-oriented names, with idempotency IDs and long-running operations. Implementers choose crate internals, exact wire and API schemas, CLI ergonomics beyond the named commands, Prometheus metric names and the test harness tooling, such as madsim or turmoil.

## 15. Delivery milestones

M3–M6 can partly overlap after M2, subject to their listed dependencies.

| Milestone | Scope | Depends on |
| --- | --- | --- |
| M0 | Repository foundation, workspace, licence, governance, CI, configuration and this spec | — |
| M1 | MetaStore | M0 |
| M2 | Identity, IAM and core API | M1 |
| M3 | Keys, secrets, PKI and TLS | M2 |
| M4 | Node agent and fabric | M1, M3 |
| M5 | Tenant networking and metadata | M4 |
| M6 | Block storage controller, `local` and `zonal` disks, and fault injection | M4 |
| M7 | Compute, placement and automatic recovery | M5, M6 |
| M8 | Access tunnel, CLI and console for projects, IAM, VMs and disks | M7 |
| M9 | S3-compatible API integration, isolation gate and console bucket browser | M2, M3, M4 |
| M10 | L4 load balancer and storage drain | M4 |
| M11 | Live migration and maintenance | M7 |
| M12 | Regional and zone-redundant disks, backups and restore drill | M6, M9 |
| M13 | Cross-region replication and recovery | M12 |
| M14 | Production readiness, deployment and upgrade guides, benchmarks, envelope tests, security review and first tagged release | M0–M13 |

## Security

The [Cloudverve threat model](../docs/security/threat-model.md) records the
assets, attackers, trust boundaries, current controls and residual risks.
Its boundary ranking informs review priorities.

## Revisions

Revised to remove vendor references and adopt spec 0003 naming.

2026-12-02 — Clarified the tenant-network withdrawal requirement for automatic VM recovery.
