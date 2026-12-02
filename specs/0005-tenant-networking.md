# 0005 · Tenant networking

- **Status** — Accepted
- **Milestone** — M5

**Provenance.** [spec] marks requirements from 0001. [design] marks M5 choices and defaults. The model, API and agent contracts below are [design] unless marked otherwise.

## Intent

Isolate each project's VM traffic and give guests stable addresses, outbound connectivity and workload identity. Use VXLAN per project, per-host bridges and per-tenant bridge nftables [spec]. The control plane owns allocations and desired policy. The compute node enforces them where guest packets enter and leave the host. [0001 §10](0001-v1-architecture.md#10-compute-and-networking) · [0001 §11 decision 4](0001-v1-architecture.md#11-decisions)

## Model

| Object | Identity and state |
| --- | --- |
| Project overlay | One regional VXLAN network identifier (VNI) per project. Store the VNI, current endpoint membership and a monotonic topology revision in MetaStore. |
| Network | `projects/{project}/networks/{network}`. One IPv4 subnet in the project overlay, with a canonical CIDR, gateway and optional labels. The gateway is the first usable address [design]. CIDR and gateway are immutable. |
| Attachment | An internal record keyed by the VM and NIC identity. Store the network, reserved IP and MAC, assigned node, immutable attachment ID and assignment generation. Record one primary NIC for each networked VM and keep the workload subject on its identity record. |
| Firewall rule | `projects/{project}/firewalls/{firewall}`. One rule with priority, direction, action, protocol and optional address and port selectors. Mutations advance the project's desired firewall generation. |
| Node realization | One Linux bridge per realized project on each compute host, with one VXLAN port, local VM TAPs and a port to a project-local Layer 3 namespace. Assign a distinct local conntrack zone to each realized project [spec]. Persist the project-to-zone mapping. |

M5 uses IPv4 for the tenant and the VXLAN underlay [design]. A project's subnets share its VNI. CIDRs must be non-overlapping within a project [spec]. Different projects can use identical CIDRs and addresses. Keep the address, forwarding, service and conntrack lookups in the corresponding project's context.

Expose network and firewall CRUD under `/v1/projects/{project}/networks` and `/v1/projects/{project}/firewalls`. Use the M2 API idempotency framework for mutations and page collection reads. Network updates change labels. Firewall mutations return a project operation, and firewall reads return the desired rule and generation.

## Behaviour

### Overlay and underlay

Reserve the VNI on first network creation in the same MetaStore transaction as the network and the project allocation record. Allocate a free value in `1..16777215` [design] across the regional underlay, keep it for the life of the project and retire it on project deletion. Retain the reservation for retired values throughout M5. Report allocator exhaustion as `RESOURCE_EXHAUSTED`.

Operators configure an IPv4 underlay interface, endpoint address and path MTU for each compute node. Admit endpoint addresses against operator configuration and current leased inventory. Carry unicast VXLAN on the configured underlay using UDP destination port 4789 [design]. The control plane distributes the authorized endpoint and attachment membership by project. Use installed forwarding database entries for remote MACs and replicate permitted broadcast traffic only to the project's authorized endpoints. Reject unknown unicast and disable VXLAN endpoint learning [design]. Before decapsulation, require an authorized destination and VNI and admit each source endpoint address only on its operator-assigned ingress path. Enforce source-address filtering on the underlay and make its interfaces and infrastructure addresses unreachable from tenant ports. Fabric mTLS authenticates commands. VXLAN relies on the isolated operator-controlled underlay for packet integrity.

Set VM link, TAP, bridge and VXLAN MTU to the configured minimum underlay path MTU minus 50 bytes [spec]. The 50 bytes cover outer IPv4, UDP, VXLAN and the inner Ethernet header. Admit hosts only when the path can carry the resulting frames without outer fragmentation. Publish the resulting MTU in the guest configuration. Quarantine an incompatible path until it meets the profile and report the affected project and node.

### IPAM and guest bootstrap

- Validate canonical CIDRs, reject subnets too small for a gateway and at least one VM, and exclude network, broadcast, gateway and configured platform service addresses from guest allocation. Reserve address ranges used to reach the underlay, fabric and node transit on that deployment. Keep the configured metadata address outside tenant subnet CIDRs.
- Serialize subnet changes against a per-project revision. Commit NIC address and MAC reservations with the VM's create or attach intent in one MetaStore transaction under the same client `request_id`. Support one IPv4 address per NIC [design]. Accept an explicit free in-subnet IP or allocate a free address [design]. Allocate a locally administered unicast MAC unique within the project, including gateway MACs. Return `ALREADY_EXISTS` for an explicitly requested address already reserved and `RESOURCE_EXHAUSTED` when no address is free. Preserve the allocation across a stop and start. Reject network deletion while any attachment refers to it with `FAILED_PRECONDITION`.
- Before committing a networking mutation or VM attachment intent, check each MetaStore value, the encoded transaction and every resulting topology or policy RPC against its respective size limit. A rejected request leaves no new reservations.
- Inject static addresses through instance metadata and cloud-init [spec]. Present a per-VM NoCloud seed [design] with `meta-data`, `network-config` and `user-data` at boot so cloud-init can configure networking before it can reach HTTP metadata. Match interfaces by MAC and supply each NIC's address, prefix and MTU. Configure the default route, on-link metadata host route and DNS only on the primary NIC. Generate the seed and instance metadata from the same committed snapshot and use the immutable VM identity for the seed's instance ID. Omit DHCP servers and relays on tenant bridges [spec].
- Keep a new TAP blocked until the current topology, source binding, service path and firewall are installed. Withdraw the binding and block the TAP before teardown, then remove old forwarding and connection state. Before reassignment or address reuse, require durable proof tied to the old attachment ID and generation that it cannot send or receive through any local TAP, service, gateway or overlay path. Keep the replacement blocked while proof is unavailable. Count a node as fenced for the project only when this proof covers all its affected attachments.

### Metadata and DNS

Bind metadata access to each VM's TAP and assigned addresses [spec]. Use one configured metadata IPv4 service address [design] on each project's local service port. The bridge admits requests addressed to the local service MAC and metadata IP only from the live local TAP with the assigned MAC and source IP. Bind listeners inside the project namespace and authenticate the originating attachment through its checked TAP and active source-IP binding. Bind the response to that attachment generation, recheck it before replying and close sessions on withdrawal. A guest that deliberately relays its own requests or responses acts within that VM's trust boundary.

| Guest endpoint | Response |
| --- | --- |
| `GET /v1/instance` | The caller's canonical VM name, immutable instance ID, zone and its committed NIC configuration. |
| `GET /v1/user-data` | The caller's cloud-init user-data bytes. Return `404` when absent. |
| `GET /v1/identity-token?audience={audience}` | A short-lived signed workload identity JWT for one permitted audience. |
| `GET /v1/maintenance-events` | Reserved for M11 [spec]. Return `404` in M5 [design]. |

Serve HTTP on port 80 [design]. Require `Metadata-Request: true` and an exact match to the configured metadata authority, and reject proxy headers. Return `Cache-Control: no-store` for metadata responses. Exclude response bodies, tokens and user-data from logs. Keep durable user-data and seed artifacts restricted to the services and VM that need them.

Workloads obtain identity tokens from metadata [spec]. The compute service calls `MintWorkloadIdentity` with the attachment ID, generation and guest-requested audience over the M4 fabric using `cv-tls`. Give that method a compute-service credential whose private key and renewal authority are isolated from co-located services. On every call, verify method authority from the service credential and check the current compute role, registry session and live attachment assignment and generation against committed state. Accept only an audience from the issuer's configured allowlist [design]. Return only a `cv-token` identity JWT from the configured issuer with published discovery and JWKS. Use `workload:{project}/{subject}` as `sub`, a single permitted `aud` and the existing 15-minute lifetime [design]. Assign the workload subject once per VM and never reuse it within the project. Keep issuer signing material out of compute credentials, seeds and command journals. Serve newly issued tokens for each request. [0001 §9](0001-v1-architecture.md#9-identity-iam-and-keys) · [0002 hybrid TLS](0002-keys-on-openbao.md#hybrid-post-quantum-tls) · [0003 tokens](0003-naming.md#tokens)

Serve recursive DNS at the same metadata address [spec], on UDP and TCP port 53 [design]. Apply the same TAP and address checks before accepting queries. Forward to configured upstream resolvers over infrastructure egress. Scope DNS caches to the project when answers depend on project context. Permit local ARP for the metadata and gateway addresses only through the local service port. Suppress those requests and replies on VXLAN.

### Forwarding and firewall

- **Mandatory checks.** Use per-tenant bridge nftables, default-deny ingress, a metadata exception, a tunnel allow rule and TAP-bound anti-spoofing [spec]. On TAP ingress require the recorded MAC and IPv4 source. For ARP, validate sender MAC and IP against the same binding and permit address probing only for the TAP's assigned IP. Permit ARP for known same-subnet neighbors and local service addresses. Drop guest VLAN tags, unsupported EtherTypes, invalid connection state and guest claims of gateway or metadata ownership. Deliver IP unicast to a TAP only for its assigned MAC and IP. At a VXLAN port validate source ownership against the sending endpoint and current topology. For a routed guest packet, require both the sending endpoint's registered gateway MAC and an inner source IP assigned to a live attachment on that endpoint. Drop mismatches before forwarding.
- **Direction.** Evaluate `egress` as traffic sent by a VM and `ingress` as traffic delivered to a VM. Enforce both applicable sides of same-host VM forwarding. For cross-host traffic enforce egress at the source TAP and ingress at the destination TAP. For traffic routed between subnets, retain the original IPs and apply the same checks at the guest edges.
- **Exceptions.** Allow the local metadata and DNS exchanges after mandatory checks and before user rules. The tunnel exception allows only a flow originated by the authorized local relay from the metadata address to the exact VM and destination port of an audited `compute:vms.tunnel` request. Match the trusted relay socket context as well as the tuple. Keep that exception inactive until the M8 relay authorizes a flow. Packets from tenant TAPs or VXLAN never qualify by source address alone. [0001 §10 access tunnel](0001-v1-architecture.md#10-compute-and-networking)
- **User rules.** Sort matching rules by ascending priority (`0..65535` [design]) and then by canonical resource name in byte order. First match wins. Match optional IPv4 source and destination CIDRs, protocol (`any`, `tcp`, `udp`, `icmp`) and optional inclusive destination port ranges for TCP or UDP. An omitted selector matches all values of that field. Reject invalid CIDRs, port ranges or combinations before persisting. Actions are `allow` and `deny`. Default to deny ingress [spec] and allow egress subject to the mandatory checks and gateway egress restrictions [design].
- **State.** Select the tenant conntrack zone before the first connection lookup on bridge and tenant routing paths, including the reverse path. Allow established replies and related ICMP errors only for flows admitted through the applicable checks in the active policy generation. Record admission only after all applicable checks on that node succeed. Switch the state-admission generation with the rules so old state cannot preserve a removed allow. Flush state before reassigning a zone. Reject packets whose required selectors cannot be classified safely.

Each node compiles a complete project snapshot and replaces the active policy and admission generation in one nftables transaction [design]. Preserve the previous complete ruleset on compile or kernel rejection. Record the applied generation and snapshot digest in the owned kernel objects and acknowledge only after verifying the committed state. During convergence, different nodes can serve different complete generations.

Commit the desired generation, required serving-node set and project operation in one MetaStore transaction under the client's `request_id`. Include every node that can still serve the project and remove a node from the obligation only on verified teardown or fencing. Bind acknowledgements to the project, generation, snapshot digest and current node session. Complete successfully only after every obligation is satisfied. Serialize forwarding admission and completion with membership changes, and require joining nodes to install the desired generation before forwarding.

Allow one firewall generation in flight per project [design] and return `FAILED_PRECONDITION` for a different mutation while it is pending. On permanent rejection, record the affected nodes and error and allow an authorized correction at a strictly higher generation. Atomically mark the superseded operation `done` with an error and carry all outstanding node obligations into the correction until its application or fencing is verified.

### Gateway and NAT

Send outbound traffic via the local node gateway with source NAT [spec]. The project namespace answers for each subnet gateway IP using a node-local gateway MAC and routes traffic between subnets in that project. For off-project egress, source NAT to a distinct node transit address for each local project [design]. Reserve each transit address exclusively until both NAT stages, routes and reverse mappings for its previous owner have been withdrawn. The node gateway source NATs transit traffic to the configured uplink address [design]. Reverse both translations for replies, using the transit link and address to select the project before the tenant connection lookup. Enforce forwarding and source checks at each transition. Admit only replies to active NAT mappings from the uplink for delivery to tenants and block tenant egress to infrastructure, service addresses and other projects' transit or attachment paths.

Uplink NAT identifiers are project-exclusive by construction, so a late reply can never reach a different project. Each gateway address's TCP and UDP source-port space and its ICMP Echo identifier space are divided into fixed blocks [design: 1,024 ports or identifiers per block], and each block is allocated to at most one project for the lifetime of that gateway address. A project's egress flows are translated only to ports (TCP, UDP) or Echo identifiers (ICMP Echo) within its own blocks; a project that exhausts its blocks is allocated another free block or its new flows fail with `RESOURCE_EXHAUSTED`. Blocks are never transferred between projects. When a project is deleted, its blocks are retired permanently for that gateway address, and the address itself can be reused only after an operator rotates it out of service. Replies whose destination port or Echo identifier belongs to a block not owned by an active attachment's project are dropped. Persist block ownership and retirement across restarts, and flush the project's conntrack entries at both NAT stages atomically with block retirement.

### Compute agent commands

Implement the Linux networking functions in `cv-net` and wire them into the compute role of `cv-node` [spec]. Use the M4 command service, certificate-bound callers, current role and method authorization, deadlines, idempotency journal and 4 MiB message limit. Derive configuration from committed intent in MetaStore through the control plane. Reject stale revisions and commands for foreign assignments. Keep control of both local and remote topology updates with the authorized controller. [0004 fabric](0004-node-agent-and-fabric.md#fabric) · [0001 workspace](0001-v1-architecture.md#13-repository-and-process)

| Command | Effect |
| --- | --- |
| `EnsureProjectNetwork` | Reconcile project bridge, VXLAN, endpoint membership, routes, gateway, metadata and DNS from a versioned desired snapshot. |
| `AttachVmNetwork` | Reconcile a TAP for the given VM, attachment and assignment generation on this node. Install anti-spoofing and metadata binding before activation. |
| `DetachVmNetwork` | Record the withdrawal at a higher attachment intent revision. Block and remove only the named assignment generation's TAP, bindings and attachment-scoped state. Succeed on an identical replay once that generation is absent. |
| `ApplyProjectFirewall` | Validate and install the named project's complete firewall generation. Report the active generation and digest. |
| `RemoveProjectNetwork` | Remove local project objects for the specified topology revision after its final attachment is withdrawn. |
| `DescribeProjectNetwork` | Report observed topology and policy revisions, active attachment IDs and generations, and path or service health. |

Use a single host writer for networking state. Before side effects, persist the command journal and highest accepted revision and intent digest for each project topology, firewall policy and attachment, including withdrawal tombstones. Reject older revisions and conflicting content at the same revision, including before replaying recorded results. Bind kernel objects to project and attachment IDs so a reused link name cannot acquire stale authority. Keep owned links and rules in the kernel and local services supervised independently of the command process. At startup compare the journal, kernel objects and live VMM TAP ownership with current control-plane intent. Adopt matching objects and reconcile uncertain outcomes before retrying. Report networking readiness and minimum usable underlay MTU through inventory, and exclude unready nodes from new placements. [0004 inventory](0004-node-agent-and-fabric.md#inventory) · [0004 agent restarts](0004-node-agent-and-fabric.md#agent-restarts-and-upgrades)

## Failure model

| Failure | Behaviour |
| --- | --- |
| Control-plane partition or lost quorum | Existing attachments keep their last applied topology and policy. Freeze new allocations and activations without committed intent. Lease expiry stops new placement and is insufficient evidence to release addresses or declare a policy update applied. |
| Transient or unacknowledged apply | Keep the operation `running`, report affected nodes and reconcile with bounded retries. Resolve an uncertain acknowledgement from the observed kernel generation and digest in the current session. A restarted or replaced controller resumes from durable intent. |
| Agent restart or crash during mutation | Bridges, VXLAN, conntrack, running VMs and nftables state survive the agent process. Adopt live attachment identities and recover the journal before allowing mutations. Quarantine objects whose ownership or security state cannot be verified until reconciled. |
| Host reboot or loss | On reboot build the default-drop base and current desired policy before enabling any TAP or VXLAN forwarding. After loss, keep replacement and reuse blocked until the old attachment's dataplane withdrawal is proven. |
| MetaStore restore | Keep forwarding, allocation and minting closed until post-snapshot retirements and generation floors have been recovered or all affected paths have been fenced and rebuilt from verified intent. Preserve VNI, attachment and workload-subject retirements and current firewall policy in either case. An unreachable former member remains subject to this gate. |
| Broken underlay or gateway | Report the path or egress as degraded. A broken underlay path interrupts remote traffic. Existing work on functioning local paths can continue. NAT state is node-local and connections can reset when the gateway or host is replaced. |
| Metadata, DNS or issuer unavailable | Fail the affected endpoint closed. Retry service recovery under supervision. Return `503` for minting when the issuer or current assignment cannot be verified. Existing tokens keep the M2 expiry and validation semantics. DNS upstream failure returns `SERVFAIL` when no cached answer is available. |

## IAM

Add canonical `Network` and `Firewall` resource kinds to `cv-iam` in M5. Authorize create and list at the owning project and get, update and delete at the canonical resource using inherited project grants. Update `authorize_vm_attachments` to check `compute:vms.create` at the parent project or `compute:vms.update` at the existing VM, plus `compute:networks.use` on each stored network. Require project equality even when the caller has grants in both projects, and compare the IAM epoch and resource ownership revisions in the allocation transaction. Audit mutations with the caller, project, target, desired generation where applicable and operation ID. [0003 permissions and roles](0003-naming.md#permissions) · [0003 resource-specific authorization](0003-naming.md#resource-specific-authorization)

Persist the firewall mutation kind, canonical target and stable submitter identity in the operation record, using the account UID for service accounts. Enforce the conditional `operations:operations.get` grant in `compute.network-admin` against that record so it covers only firewall mutations submitted by the caller in the bound project. [0003 resource-specific authorization](0003-naming.md#resource-specific-authorization)

## Verification

| Area | Acceptance checks |
| --- | --- |
| Isolation and MTU | Exercise two projects with overlapping CIDRs and identical guest IPs on the same host and on separate hosts. Verify no cross-project Layer 2 or Layer 3 reachability across TAPs, VXLAN, gateways or service ports. Exercise same-project traffic allowed by policy and reject spoofed source and nonmember VTEP traffic. Verify encapsulated frames at the supported maximum and check that guest and host links use underlay MTU minus 50. |
| IPAM and guest boot | Race overlapping subnet creation and reservations of the same address. Verify allocation idempotency, stop/start persistence, VNI uniqueness, withdrawal before reuse and atomic rejection of oversize requests. Boot a multi-NIC guest from the generated seed and verify addresses, MTU, primary routes and DNS, and the absence of DHCP. |
| Metadata and DNS | Verify that each VM receives its own metadata, user-data and scoped token only through the checked local TAP, MAC and address. Exercise wrong TAP, proxy headers, wrong HTTP authority, stale attachment and node sessions, denied audiences and a co-located service credential without mint authority. Check issuer discovery and JWKS and DNS over UDP and TCP. |
| Firewall and NAT | Exercise rule ordering, selectors, defaults and service exceptions. Verify that both NAT stages handle replies, conntrack isolates identical tenant tuples, and replies to retired mappings cannot reach a new transit address owner. Drive traffic through atomic replacement, permanent rejection and correction. Verify that old state cannot preserve a removed allow and a partitioned node still blocks completion after membership removal. |
| Restart and IAM | Restart the agent after kernel commit and before acknowledgement with active VM flows and rules. Verify survival, adoption and idempotent reconciliation. Reboot a node and verify default-drop before reactivation. Exercise the exact project role grants, both VM attach checks, cross-project denial, and denial of unauthorized or stale fabric commands. |

Run traffic through the real Linux data plane during partition, detach, reassignment and restart with a same-host peer active. After withdrawal and an agent restart, replay the old attach. Send a routed packet from a valid but wrong endpoint, race a node join against firewall completion and restore a snapshot predating withdrawal. Assert at most one live attachment per VM NIC and zero stale metadata responses or cross-project deliveries throughout.

Give two projects egress through the same gateway address and verify their translated TCP and UDP source ports and ICMP Echo identifiers come from disjoint blocks. Delete one project, then inject delayed replies addressed to its retired ports and Echo identifiers, including after an agent restart, and verify they are dropped and never delivered to the other project. Verify a retired block is never allocated to another project, that exhausting a project's blocks allocates a new free block or fails with `RESOURCE_EXHAUSTED`, and that block ownership survives restarts.

## Revisions

2026-12-02 — Accepted. Uplink NAT uses project-exclusive port and ICMP Echo identifier blocks that are never transferred between projects, so late replies can't cross projects.
