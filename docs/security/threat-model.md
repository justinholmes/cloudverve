# Cloudverve threat model

This model covers the v1 architecture and this repository's implementation.
The design assumes operator-controlled hosts, trust roots and infrastructure
networks. A host compromise can affect every role on a shared host.
[Architecture](../../specs/0001-v1-architecture.md)

## Assets and attackers

| Asset | What must be protected |
| --- | --- |
| Tenant data | The confidentiality, integrity and availability of guest memory and disks, snapshots, clones, objects and backups. |
| Keys and secrets | KMS keys, decrypted data keys, tenant secret values, signing keys, node credentials, service tokens and storage peer credentials. |
| Host integrity | The host kernel, hypervisor, privileged agents and tools, local state and device configuration. |
| Cross-tenant isolation | Each project's resources, traffic, credentials and access grants, including when projects reuse IP addresses or choose similar names. |
| Control-plane integrity | IAM, node assignments and leases, placement, desired network and storage state, Raft state and recovery decisions. |

- A malicious guest controls its OS, virtual device inputs and traffic. It can
  use whatever workload credentials the VM can obtain.
- A malicious tenant controls requests made with its own API or S3 credentials,
  including resource names, object names and concurrent operations. Public
  listeners also receive input from unauthenticated clients.
- A compromised node can use its local credentials and devices, send traffic
  from its assigned networks, and lie about its inventory or observations.
- A network attacker can observe, inject, replay or drop traffic on a storage,
  management or public network they can reach. The overlay also depends on the
  operator's underlay.
- A supply-chain attacker can tamper with dependencies, build tools, CI
  inputs, images or packages that run on Cloudverve hosts.

## Guest to VMM through virtio

**Attacker and input.** A malicious guest controls virtio-blk and virtio-net
requests, queue descriptors, buffer contents, packet data and request timing.

**Parsers and placement.** Cloud Hypervisor (Rust) will parse those inputs in a
per-VM userspace process on the compute host. Linux KVM (C) runs in the host
kernel. Spec 0001 names Cloud Hypervisor v55.x and its Unix-socket REST API.
This tree has no Cloudverve VMM integration or virtio parser.
[Compute design](../../specs/0001-v1-architecture.md#10-compute-and-networking)

**Controls.** M7 is planned. The design calls for one systemd unit per VM and
VM and resource-use permissions for attachments. Per-VM UIDs, syscall and
filesystem restrictions, TAP-only access and socket protections are in [#162].

**Residual risk.** A flaw in device emulation or KVM can let a guest escape or
disrupt the host. Review the VMM sandbox before enabling M7. [#156] [#163]

## Guest to metadata HTTP and DNS

**Attacker and input.** A malicious guest controls HTTP methods, targets,
headers and query parameters, plus UDP datagrams and TCP-framed DNS queries.
An on-path attacker or compromised resolver can supply DNS responses.

**Parsers and placement.** [metadata.rs](../../crates/cv-net/src/metadata.rs)
uses Hyper (Rust) for HTTP/1.1 and parses the metadata request and token audience.
[listeners.rs](../../crates/cv-net/src/metadata/listeners.rs) opens HTTP and DNS
sockets in each project's service namespace. The code runs in a host userspace
runtime in the infrastructure namespace, where
[dns.rs](../../crates/cv-net/src/dns.rs) sends queries to configured resolvers.
[wire.rs](../../crates/cv-net/src/dns/wire.rs) parses DNS queries and replies in
Rust. The upstream resolver implementation is deployment-specific.

**Controls.** The listener code requires checked local TAP provenance and a live
project and attachment binding, including the TAP index, MAC and IP. HTTP
requires the exact Host and `Metadata-Request: true`, allows only bodyless GET,
rejects proxy-style headers, sets deadlines and disables keep-alive. Each listener
caps concurrency. Token minting requires a live delegation. DNS checks reply ID
and question, bounds its project-keyed cache and caps UDP replies at 1,232 bytes.
Listener ingress checks are library, not wired except in tests.
[Networking spec](../../specs/0005-tenant-networking.md#metadata-and-dns)

**Residual risk.** A process in an admitted guest can request that guest's
metadata and credentials. Abuse can exhaust per-project service capacity.
Plain UDP and TCP to configured resolvers leave on-path reply tampering in
scope. Fuzz the HTTP path and both sides of DNS parsing. [#155]

## Guest packets to host firewall and overlay

**Attacker and input.** A malicious guest controls Ethernet frames, ARP, IP
packets, fragments and connection volume from its TAP. A compromised peer or
underlay attacker can send encapsulated traffic. A tenant can submit firewall
selectors through the API.

**Parsers and placement.** The Linux bridge, VXLAN, netfilter/nftables and
conntrack code (C) parse packets in the compute host kernel.
[firewall.rs](../../crates/cv-net/src/firewall.rs) compiles tenant policy to nft
JSON. [overlay.rs](../../crates/cv-net/src/overlay.rs) programs links and
underlay admission. [firewall_owner.rs](../../crates/cv-net/src/firewall_owner.rs)
hands generated rules to libnftables (C) in a separate privileged host
userspace process. The [Linux NAT gateway](../../crates/cv-net/src/gateway/linux.rs)
library invokes nftables, iproute2 and conntrack-tools (C) as host subprocesses.

**Controls.** Overlay protections are library, not wired into the `cv-node`
command server. The library uses a bridge and VNI per project and locally
distinct conntrack zones. It checks TAP source addresses, drops ingress by
default, and gates metadata access to locally bound traffic. VXLAN uses
explicit forwarding entries with learning disabled. Underlay rules check the
incoming interface, source endpoint and VNI, and drop outer fragments. A
persistent drop floor and quarantine paths protect against failed policy
application.
[Forwarding and firewall spec](../../specs/0005-tenant-networking.md#forwarding-and-firewall)

**Residual risk.** VXLAN relies on the isolated underlay for packet integrity.
A compromised authorized peer, faulty underlay, rule compiler defect or kernel
bug can break isolation or cause an outage. The NAT gateway runs `nft`, `ip`
and `conntrack` without subprocess deadlines or output caps. Review rule loading
and IPC as well as packet enforcement. [#152] [#153] [#154] [#155] [#156] [#165]

## Tenant to API

**Attacker and input.** An unauthenticated public client or malicious tenant
controls HTTP framing, headers, paths, query parameters, bodies, bearer tokens
and request rate. A public-network attacker can attempt to intercept or disrupt
connections.

**Parsers and placement.** The control-plane process uses axum, Hyper, Serde
and rustls (Rust, with AWS-LC C crypto). [main.rs](../../crates/cv-control/src/main.rs)
mounts the routers, including [router.rs](../../crates/cv-api/src/router.rs)
and [iam_routes.rs](../../crates/cv-api/src/iam_routes.rs).
[auth.rs](../../crates/cv-api/src/auth.rs) extracts bearer credentials,
[jwt.rs](../../crates/cv-token/src/jwt.rs) verifies tokens, and
[authorization.rs](../../crates/cv-iam/src/repo/authorization.rs) evaluates
permissions on the requested resource.
Public [`POST /v1/token`](../../crates/cv-control/src/tokens.rs) parses the form
and access-key credentials (HTTP Basic or form fields) outside bearer
middleware. Access-key verification authenticates the exchange before a bearer
token is issued.

**Controls.** Non-loopback TCP listeners require TLS. Protected routes validate
tokens and check resource-scoped IAM. After project-level permission is denied,
the [firewall-operation route](../../crates/cv-api/src/router.rs) can still
authorize the recorded submitter by stable identity when the operation has a
recorded origin and its firewall target belongs to the project. Project grants
cannot grant organization authority. IAM policy updates carry authorization
conditions into the state transaction. Axum extractors such as JSON and Form
default to a 2 MiB limit. Secret version uploads cap the body at 88,408 bytes
and the decoded payload at 64 KiB.
[Listener](../../crates/cv-control/src/listener.rs) ·
[Secrets routes](../../crates/cv-secrets/src/routes.rs) ·
[Resource and permission model](../../specs/0003-naming.md)

**Residual risk.** A missing or mis-scoped permission check can expose another
project's resources. Parser bugs and repeated valid requests can disrupt service.
Explicit route-sized limits across the API remain open. [#154] [#166]

## Tenant to S3

**Attacker and input.** A malicious tenant or public client controls S3 requests,
SigV4 fields, presigned URLs, bucket and object names, copy sources, multipart
operations and STS input. A public-network attacker can target the connection.

**Parsers and placement.** RustFS (Rust) is the planned S3, SigV4, STS and policy
parser in userspace on storage nodes. The design sends clients directly to a
RustFS backend selected by the L4 load balancer. A co-located Cloudverve gateway
is a fallback for specific policy capabilities that fail the adoption gates.
This tree has no S3 router or SigV4 parser.
[Object storage design](../../specs/0001-v1-architecture.md#8-object-storage)

**Controls.** M9 is planned. The spec requires stored bucket ownership,
project-bound credentials intersected with role grants, explicit two-sided
sharing, blocked public access by default, and multipart upload ownership.
The release gate includes cross-project list, copy-source and presigned access.
RustFS revocation, policy behavior and durability still need qualification.

**Residual risk.** Authorization can diverge across ordinary requests, copy,
list, STS, multipart operations and presigned URLs. The design permits existing
shared STS sessions to retain access for up to 15 minutes. [#157] [#169]

## Peer node to storage network

**Attacker and input.** A compromised storage or compute node or a network
attacker on the storage network can send DRBD messages and NVMe/TCP PDUs,
including connect and DH-HMAC-CHAP exchanges. An admitted peer can exercise
its authorized replication or I/O path.

**Parsers and placement.** DRBD 9 (C) runs in the kernel on storage peers and
diskless consumers. The Linux NVMe/TCP target (`nvmet-tcp`, C) runs in the
storage host kernel, and the initiator (C) runs in the consumer host kernel.
They parse the wire protocols. Cloudverve validates and applies configuration
and reads back state in [drbd.rs](../../crates/cv-node/src/storage/drbd.rs),
[nvme.rs](../../crates/cv-node/src/storage/nvme.rs) and
[nvmet.rs](../../crates/cv-storage-model/src/nvmet.rs).

**Controls.** The storage command handlers are library, not wired into
`cv-node`. The DRBD configuration uses assigned storage addresses,
pair-specific shared secrets with HMAC-SHA-256, synchronous protocol C,
majority quorum, one primary and I/O errors on quorum loss. The NVMe library
configures explicit host NQN allowlists and both DH-HMAC-CHAP keys. Proof of
mutual authentication and TLS PSK provisioning are library, not wired, with
adapters implemented only in tests. Fencing, ANA and LUKS2 are library, not wired.
Fencing proof gates takeover, ANA controls path availability, and the LUKS2
mapping sits above the backing device so replicas and snapshots carry ciphertext.
Live commissioning is closed pending real-kernel qualification and the
authenticated DRBD peer credential check in
[#106](https://github.com/justinholmes/cloudverve/issues/106).
[Block storage spec](../../specs/0006-block-storage.md) ·
[Qualification status](../block-storage-qualification.md)

**Residual risk.** Kernel parsers receive traffic before peer authentication
completes. A network attacker can observe traffic without transport encryption.
A compromised authorized peer can disrupt storage and access data available to
its role. Fencing and reconnect behavior still need real-kernel evidence.
[#155] [#156] [#164]

## Controller to node RPC

**Attacker and input.** A management-network attacker controls connection
attempts. A compromised control instance or node controls token requests,
RPC metadata and messages under the credentials it holds, including command
requests, registry reports and MetaStore requests.

**Parsers and placement.** rustls (Rust with AWS-LC C crypto), tonic and prost
(Rust) parse TLS, gRPC and protobuf in controller and node processes.
[transport.rs](../../crates/cv-fabric/src/transport.rs) binds peer identity.
[command.rs](../../crates/cv-node/src/command.rs) serves the base node commands.
[verify.rs](../../crates/cv-fabric/src/service/verify.rs) checks service identity,
and [service/command.rs](../../crates/cv-registry/src/service/command.rs) applies
registry command authorization. On a dedicated mTLS listener when configured,
the [service-token endpoint](../../crates/cv-control/src/service_tokens.rs)
parses `POST /v1/token` forms and issues certificate-bound tokens. The
[MetaStore RPC server](../../crates/cv-meta/src/raft/node.rs) decodes postcard
payloads (Rust).

**Controls.** The fabric uses configured roots, TLS 1.3 mTLS, separate command
and agent credentials, and a 4 MiB command message cap. The shared TLS
configuration prefers `X25519MLKEM768` with an `X25519` fallback. Tokens bind
issuer, audience, node, certificate and account epoch to the call. The registry
checks method, caller and target assignment and caps decisions at 30 seconds
from authoritative observation. The node requires a live registration and
rechecks streamed calls. The [node executable](../../crates/cv-node/src/main.rs)
registers `Ping`, `Describe` and `PingStream` as its entire command surface.
MetaStore `Forward` and `Admin` check service credentials before postcard
decoding, then authorize the decoded action. Raft replication shares the
MetaStore mTLS listener with these service RPCs and applies its own peer
allowlist.
[Fabric spec](../../specs/0004-node-agent-and-fabric.md#fabric) ·
[Service identity spec](../../specs/0007-service-identity.md)

Remote host mutations are library, not wired. The
[network](../../crates/cv-node/src/network/wire.rs) and
[storage](../../crates/cv-node/src/storage/commands.rs) handlers differ:
network mutations check service authorization and revisions, while storage
`Execute` requires a delegation and passes it to a supplied authorization
adapter. The storage-key HPKE receive path is
library, not wired. The [HPKE implementation](../../crates/cv-storage/src/key_hpke.rs)
calls AWS-LC directly.

**Residual risk.** At the live node command listener, credential theft, stale
decisions or authorization defects can expose node descriptions or enable
unwanted calls and streams. Service-token issuance and MetaStore authorization
also gate access to management-plane state. [#152] [#155] [#166]

## Node agent to host tools and kernel

**Attacker and input.** A compromised node or local process can tamper with
eligible files, device state and local IPC. A tenant or compromised controller
can influence desired state that the host libraries translate into tool
arguments or generated config. The node consumes command output, disk metadata,
netlink replies and kernel pseudo-files.

The [node executable](../../crates/cv-node/src/main.rs) dispatches two local
entry points before loading daemon settings. The
[`--storage-watchdog` helper](../../crates/cv-node/src/storage/watchdog.rs)
loads JSON state from a caller-supplied file path. The
[`--storage-qualification-io` worker](../../crates/cv-node/src/storage/benchmark/descriptor.rs)
decodes a serialized JSON request, verifies the inherited block-device
descriptor on stdin and runs the requested qualification I/O.

**Parsers and placement.** On node hosts, drbd-utils, LVM2 (including dmsetup),
cryptsetup, nftables, iproute2 and conntrack-tools are C userspace components.
Tools run as subprocesses, and the firewall owner loads libnftables in-process
with `dlopen`. Linux (C) handles configfs, netlink, sysfs and device-mapper
operations in the host kernel. Cloudverve reads and translates inputs in the
following code.

- [DRBD](../../crates/cv-node/src/storage/drbd.rs) and
  [DRBD netlink](../../crates/cv-node/src/storage/drbd_netlink.rs) for dry-run
  plans, command output and generic netlink replies.
- [LVM](../../crates/cv-node/src/storage/lvm.rs),
  [LUKS](../../crates/cv-node/src/storage/crypt.rs),
  [NVMe initiator](../../crates/cv-node/src/storage/nvme.rs) and
  [target apply](../../crates/cv-storage-model/src/apply.rs) for tool replies,
  device data, `/dev/nvme-fabrics`, sysfs and configfs.
- [Firewall owner](../../crates/cv-net/src/firewall_owner.rs),
  [overlay](../../crates/cv-net/src/overlay.rs),
  [link floor](../../crates/cv-net/src/overlay/floor.rs),
  [conntrack](../../crates/cv-net/src/conntrack.rs) and
  [inventory](../../crates/cv-node-inventory/src/probe.rs) for local IPC, tool
  output, rtnetlink replies and host inventory. Inventory also parses
  [procfs and sysfs](../../crates/cv-node-inventory/src/host.rs).

**Controls.** Tool calls pass argv directly. Live inventory uses absolute tool
paths, a cleared environment, deadlines and output caps. Storage code wraps many
calls with timeouts. DRBD validates dry-run plans and applies peer secrets via
generic netlink. The `drbdadm` dry run still receives the real secrets in a
memory-backed config and can emit them into the captured plan. [#170] The
firewall owner library uses a private directory and mode-0600 socket, typed
requests, I/O timeouts and a 64 MiB frame cap.

**Residual risk.** Tool lookup, inherited environment, option handling and
output bounds vary across call paths. The rtnetlink fencing ACK parser checks
the received byte count, message type and sequence. It leaves `nlmsg_len` and
the echoed request header unchecked. [#152] Selected local journals and
idempotency files also lack explicit read caps. The firewall owner loads a
library by SONAME and relies on socket permissions for client access. A flaw
in a tool, local parser or kernel interface runs close to host privilege.
Harden command execution, IPC, bounds, unsafe code and process isolation.
[#132] [#152] [#153] [#154] [#155] [#156] [#160] [#161] [#164] [#165] [#167]

## Control plane to OpenBao

**Attacker and input.** A management-network attacker can interfere with
connections. A compromised service can send requests under its OpenBao role,
and a compromised OpenBao server can send crafted replies. Tenant operations
can influence KMS and Secrets inputs through Cloudverve authorization.

**Parsers and placement.** OpenBao (Go) runs as a separate service and parses
HTTP/JSON, auth, Transit, KV and PKI requests. On the client side,
[lib.rs](../../crates/cv-bao/src/lib.rs) handles general responses using
reqwest and Serde (Rust), and [secret_http.rs](../../crates/cv-bao/src/secret_http.rs)
handles sensitive HTTP/1.1 responses using httparse (Rust). rustls and AWS-LC
handle client TLS. These clients run in Cloudverve userspace where configured,
including the control plane and node PKI renewal.
The [OpenBao operator CLI](../../crates/cv-control/src/node_pki_cli.rs) reads
`BAO_TOKEN` from its environment for PKI role setup, enrollment and retirement.

**Controls.** The production client requires HTTPS with configured trust
roots, TLS 1.3, deadlines, no redirects, and bounded responses (1 MiB by
default). Sensitive responses use bounded, zeroizing buffers. AppRole uses a
wrapped bootstrap credential, and certificate auth uses a client identity.
Sessions renew their leases where supported. Runtime and operator policies
are distinct in the design. The repository includes the scoped
[node provisioning policy](../../crates/cv-control/openbao-node-provisioning.hcl).
The spec requires non-exportable Transit keys and separate backend roles.
The [KMS envelope service](../../crates/cv-kms/src/envelope.rs) binds cached data
encryption keys (DEKs) to the resource. Service authorization is conditional
on an envelope service client. In evaluation mode without that client,
platform-managed DEK cache hits can return without the service check. [#171]
[OpenBao spec](../../specs/0002-keys-on-openbao.md#openbao-policies)

**Residual risk.** A compromised OpenBao server or overprivileged backend role
can affect key use, secret access, certificate issuance and recovery. Theft of
`BAO_TOKEN` exposes the operator's PKI grants. A backend outage can block
operations after cached credentials or data keys expire.
[#155] [#166] [#168]

## Supply chain

**Attacker and input.** A supply-chain attacker controls a dependency, build
script, generated tool, image or package upstream of a Cloudverve build or
host installation.

**Parsers and placement.** Cargo and rustc (Rust) process dependencies and
build scripts on build and CI hosts. Build scripts in
[cv-fabric](../../crates/cv-fabric/build.rs),
[cv-meta](../../crates/cv-meta/build.rs),
[cv-registry](../../crates/cv-registry/build.rs) and
[cv-storage](../../crates/cv-storage/build.rs) invoke vendored protoc (C++)
to parse protobuf definitions. AWS-LC (C and assembly) builds through
`aws-lc-sys` and runs in the processes that use it for TLS and cryptography,
including the direct HPKE calls in
[key_hpke.rs](../../crates/cv-storage/src/key_hpke.rs). GitHub Actions and
Crow images run during CI. Linux modules, runtime packages and services
execute on the hosts covered above.

**Controls.** [Cargo.lock](../../Cargo.lock) records resolved dependencies and
registry checksums. [deny.toml](../../deny.toml) denies unknown registry and
Git sources and sets a license policy. GitHub CI checks advisories, licenses,
bans and sources, pins actions by commit, and pins the OpenBao test image by
digest. The Crow test script checks the downloaded OpenBao archive checksum.
[GitHub CI](../../.github/workflows/ci.yml) ·
[Crow pipeline](../../.crow/verify.yaml) ·
[Crow test script](../../scripts/ci/verify-tests.sh)

**Residual risk.** Valid checksums can identify an already compromised input.
Crow's base image uses a tag and its test-time iproute2 install is unpinned.
The runtime component manifest, drift checks, additional provenance checks
and auditing gaps are tracked here. [#157] [#158] [#159] [#166]

## Ranking and review order

Exposure at the intended v1 entry points is 5 for public listeners, 4 for routine
guest input, 3 for restricted infrastructure networks, 2 for backend or
local privileged interfaces, and 1 for upstream build or install access.
Impact is 5 for host compromise or fleet-wide control or trust loss and 4 for
cross-project exposure or service disruption. At equal products, prioritize
wired paths, then implemented libraries with planned entry points. Also consider
parsers that run before authentication and services holding credentials.

| Rank | Boundary | Exposure × impact | Status and main consequence |
| ---: | --- | ---: | --- |
| 1 | Tenant to API | 5 × 4 = 20 | Public token exchange and protected routes are wired. Credential issuance and cross-project access are at stake. |
| 2 | Guest packets to firewall and overlay | 4 × 5 = 20 | Library, not wired. In v1, guest traffic reaches host kernel parsers and isolation rules. |
| 3 | Guest to VMM | 4 × 5 = 20 | M7 planned. Device emulation is a direct guest-to-host path. |
| 4 | Tenant to S3 | 5 × 4 = 20 | M9 planned. Public object requests can cross project boundaries if policy fails. |
| 5 | Guest to metadata HTTP and DNS | 4 × 4 = 16 | Listener ingress is wired only in tests. Workload identity and tenant name resolution are at stake. |
| 6 | Controller to node RPC | 3 × 5 = 15 | Node diagnostics, configured service-token exchange and MetaStore service RPCs are wired. The MetaStore path can affect control-plane state. |
| 7 | Peer node to storage network | 3 × 5 = 15 | Library controls, commissioning closed. Kernel parsers and replicated write authority are at stake in v1. |
| 8 | Control plane to OpenBao | 2 × 5 = 10 | Runtime clients and operator CLI are implemented. Backend compromise can affect regional keys and identity. |
| 9 | Node agent to host tools and kernel | 2 × 5 = 10 | Inventory and local entry points are wired. Host mutation RPCs are library, not wired. Local parser and execution failures can affect the host. |
| 10 | Supply chain | 1 × 5 = 5 | Build and install access can affect every deployment of a compromised artifact. |

- **Cloudverve fuzzing [#155].** Start with overlay rtnetlink replies, then
  metadata HTTP and DNS queries and answers. Follow with Raft postcard and
  storage-key HPKE, then DRBD netlink and NVMe-fabrics replies, then OpenBao
  HTTP responses. Finish with the remaining host inputs, including JSON tool
  output, DRBD dry-run plans and procfs/sysfs data. API read bounds are tracked
  in [#154].
- **Third-party lab fuzzing [#156].** Start with libnftables via the firewall
  owner. Next exercise Cloud Hypervisor's upstream targets when the M7
  version is pinned, then the DRBD and nvmet-tcp paths, then cryptsetup.
- **Source audits.** Start with public TLS and AWS-LC [#166], including the
  storage-key HPKE library. Follow with the firewall and networking tools [#165],
  Cloud Hypervisor [#163], RustFS [#169], DRBD and nvmet-tcp [#164], OpenBao [#168],
  and cryptsetup and LVM2 [#167]. Audit the pinned VMM and S3 versions before
  enabling M7 and M9. Continue other audits while those versions are pending.

[#132]: https://github.com/justinholmes/cloudverve/issues/132
[#152]: https://github.com/justinholmes/cloudverve/issues/152
[#153]: https://github.com/justinholmes/cloudverve/issues/153
[#154]: https://github.com/justinholmes/cloudverve/issues/154
[#155]: https://github.com/justinholmes/cloudverve/issues/155
[#156]: https://github.com/justinholmes/cloudverve/issues/156
[#157]: https://github.com/justinholmes/cloudverve/issues/157
[#158]: https://github.com/justinholmes/cloudverve/issues/158
[#159]: https://github.com/justinholmes/cloudverve/issues/159
[#160]: https://github.com/justinholmes/cloudverve/issues/160
[#161]: https://github.com/justinholmes/cloudverve/issues/161
[#162]: https://github.com/justinholmes/cloudverve/issues/162
[#163]: https://github.com/justinholmes/cloudverve/issues/163
[#164]: https://github.com/justinholmes/cloudverve/issues/164
[#165]: https://github.com/justinholmes/cloudverve/issues/165
[#166]: https://github.com/justinholmes/cloudverve/issues/166
[#167]: https://github.com/justinholmes/cloudverve/issues/167
[#168]: https://github.com/justinholmes/cloudverve/issues/168
[#169]: https://github.com/justinholmes/cloudverve/issues/169
[#170]: https://github.com/justinholmes/cloudverve/issues/170
[#171]: https://github.com/justinholmes/cloudverve/issues/171
