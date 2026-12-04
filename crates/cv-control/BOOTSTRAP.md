# Bootstrapping a regional control plane

## 1. Assign identities and provision OpenBao

Choose the region, node IDs and assignment UUIDs before provisioning. Use a
separate instance UUID for each credential on an assignment. A replacement
uses fresh assignment and instance UUIDs, including when it uses the same node ID.

Unseal OpenBao and point `BAO_ADDR` at its active HTTPS API endpoint. Set
`BAO_CACERT` to the server trust file. Use OpenBao 2.7 or later for ACL policy
compare-and-set.

Run `setup-signing-role` with an OpenBao administrator token in `BAO_TOKEN`
for each assignment and credential kind. It pins the signing role to the
issuer UUID. Repeating setup preserves the UUID when the issuer name changes.

```sh
cargo run --offline -p cv-control -- node-pki setup-signing-role \
  --region region-one --node compute-one --kind fabric-node \
  --assignment-id 651b36f3-cf49-4625-a4a3-37f9ae0e7cc1 \
  --instance-id f1f99679-2bab-49cd-b353-603887d9250c
```

Render the [minimum enrollment policy](openbao-node-provisioning.hcl) for the
assignment and credential kind. Have an OpenBao administrator install the
rendered policy and issue a short-lived token with only that policy. Use the
token as `BAO_TOKEN` for `provision` and `wrap`. The enrollment policy grants
read access to the assigned signing role. [OpenBao ACL policies](https://openbao.org/docs/concepts/policies/)

```sh
cargo run --offline -p cv-control -- node-pki provision-policy \
  --region region-one --node compute-one --kind fabric-node \
  --assignment-id 651b36f3-cf49-4625-a4a3-37f9ae0e7cc1 \
  --instance-id f1f99679-2bab-49cd-b353-603887d9250c > compute-one-enrollment.hcl

bao policy write compute-one-enrollment compute-one-enrollment.hcl
bao token create -policy=compute-one-enrollment -no-default-policy -ttl=10m
```

For each required credential, provision its enrollment and save the public CA
from the pinned issuer. This example provisions the node-agent credential.

```sh
cargo run --offline -p cv-control -- node-pki provision \
  --region region-one --node compute-one --kind fabric-node \
  --assignment-id 651b36f3-cf49-4625-a4a3-37f9ae0e7cc1 \
  --instance-id f1f99679-2bab-49cd-b353-603887d9250c > compute-one-ca.pem

cargo run --offline -p cv-control -- node-pki wrap \
  --region region-one --node compute-one --kind fabric-node \
  --assignment-id 651b36f3-cf49-4625-a4a3-37f9ae0e7cc1 \
  --wrapped-secret-file compute-one.secret
```

The second command prints the AppRole ID and puts the single-use wrapping
token in a new mode-0600 file. Deliver both to the credential's owning service.
The PKI mount is `cv-{region}-{kind}`, and the signing and AppRole names are
`{kind}-{assignment-id}`. The AppRole and renewal auth mounts are
`cv-{region}-approle` and `cv-{region}-cert`. Set the node's `pki.assignment_id`,
`pki.instance_id`, `pki.pki_mount`, `pki.pki_role`, `pki.cert_auth_mount` and
`pki.approle` to the provisioned values. The agent makes its own key and CSR.

| Credential | Provisioning kind | Trust and ownership |
| --- | --- | --- |
| Node agent | `fabric-node` | Regional fabric roots, agent-owned cache and enrollment |
| Registry server | `registry` | Regional fabric roots, registry-owned key and enrollment |
| MetaStore peer | `meta-peer` | Dedicated regional peer roots, MetaStore-owned key and enrollment |
| Control command caller | `command` | Separate command CAs in the agent's method grants, command worker-owned key and enrollment |
| Token-protected MetaStore client | `meta-client` | Separate MetaStore client credential and issuer registration |

Each signing role has its own CA key in OpenBao. The tool tunes the dedicated
PKI mount for the issuer lifetime and keeps the issuer's subject CN out of
the root certificate's DNS SANs. Provisioning rejects shared issuer keys
across its credential mounts. [OpenBao PKI API](https://openbao.org/docs/api/secret/pki/)

For a signing role created with an issuer name, replace the earlier enrollment
policy with the current rendered policy before running administrator setup.
Supply `--issuer-id` with the UUID verified against the CA already deployed
for that credential. Then rerun `provision` with the scoped token.

Include only the relevant public CAs in each regional trust bundle. Put the command CAs in
the node's `service_identity.command_cas`, outside its ordinary fabric trust
bundle. Use meta-peer CAs in `meta.raft.tls.ca` and the separate MetaStore
client CAs in `meta.raft.service_client_ca`. Bind the signed peer assignment
UUIDs in `meta.raft.peer_assignments`. Store the peer and command leaf keys and
their bootstrap files in private directories owned by their respective service
users, with mode 0600 for keys and wrapping tokens. Generate each leaf key
under that service user. For static credentials, use a P-256 CSR and exchange
the wrapped SecretID through its AppRole. Post the CSR with `common_name` set
to the node ID, `alt_names` set to `<marker>,<node>`, `serial_number` set to the
assignment UUID, `user_ids` set to the instance UUID, and `ttl` set to `72h`
at `/v1/cv-{region}-{kind}/sign/{kind}-{assignment-id}`. Save the returned
certificate as the service leaf. Renew by presenting the current leaf and its
key to the regional cert-auth mount and signing a new CSR with the same
assignment and instance fields. The marker is `cloudverve-meta` for peers,
`cloudverve-command` for command callers and `cloudverve-fabric` for other kinds.

Give the controller's issuer-fence verifier a dedicated OpenBao cert-auth
credential with read access to its region's assignment policies and permission
to renew its own authentication token.

```hcl
path "sys/policies/acl/cv-node-region-one-*" { capabilities = ["read"] }
path "auth/token/renew-self"                 { capabilities = ["update"] }
```

## 2. Configure Raft voters and seed assignments

Configure each initial voter with the same `meta.raft.initial_members`,
`meta.raft.peers` and cluster-specific `meta.raft.cluster_token`. The
[control configuration example](README.md#configuration) shows the format.
Distribute the regional peer allowlist and the first voter identities before
starting MetaStore.

Use the same initial assignment list on each control replica. Include each
initial Raft voter and each control instance's matching node assignment. You
can also include the compute assignments approved for the initial deployment.

```toml
[bootstrap]
region = "region-one"

[bootstrap.pki_retirement]
address = "https://openbao.example.internal:8200"
ca = "/etc/cloudverve/openbao/ca.pem"
cert = "/etc/cloudverve/retirement-verifier/client.pem"
key = "/etc/cloudverve/retirement-verifier/client.key"
auth_mount = "control-retirement-cert"

[[bootstrap.nodes]]
node_id = "control-one"
assignment_id = "d2db141e-95c2-42ba-9bc2-aca90970166b"
zone = "zone-one"
roles = ["control"]
schedulable = false

[[bootstrap.nodes]]
node_id = "compute-one"
assignment_id = "651b36f3-cf49-4625-a4a3-37f9ae0e7cc1"
zone = "zone-one"
roles = ["compute"]
schedulable = true
labels = { pool = "general" }
```

Production requires `service_identity`. Set `service_identity.controls` to the configured control instances with the
same node and assignment UUIDs, their own instance IDs, and the fingerprints
of their command CAs. Each initial voter starts its local Raft history. The
elected leader commits the registry records, `cv-system` reservation,
issuing CA trust, control instance registrations, accounts and grants in
one transaction through the local state machine. It obtains a quorum read barrier before
opening the service listeners. Followers open their listeners after they know
the leader and the seed is locally applied. The controller allows 20 seconds
for leadership and bootstrap readiness. Route token exchanges to the elected leader.

Use the original seed configuration on restart. The persisted digest
covers the issuer, trust, control registrations, accounts and grants.
A mismatch stops startup and identifies the changed fields. Older metadata
without the original digest also fails readiness.
Operator changes to live records, including cordons and retirements, survive
restart. Route agents to the configured registry endpoints once startup is
complete. Placement requires liveness and ready inventory for the requested role
as well as the record's scheduling permission.

## 3. Retire an assignment

First fence issuance at OpenBao with the administrator's retirement session.
This operation changes the assignment's
permanent ACL policy and withdraws its AppRole and cert-auth roles. The deny
policy applies to previously issued OpenBao session tokens.

```sh
cargo run --offline -p cv-control -- node-pki retire \
  --region region-one --assignment-id 651b36f3-cf49-4625-a4a3-37f9ae0e7cc1
```

Then issue the authorized
`DELETE /v1/org/nodes/compute-one?assignment_id=651b36f3-cf49-4625-a4a3-37f9ae0e7cc1`.
The registry verifies the issuer fence and commits the node tombstone with
the removal of live records. Repeat either operation after interruption.
Preserve the OpenBao deny policy and the MetaStore retirement record in
backups. Remove a departed peer from Raft membership, the peer allowlist and
the MetaStore trust bundle on the surviving voters.

## Controller tests

`cargo test --offline -p cv-control first_control_bootstraps_three_node_lifecycle`
uses in-memory TLS and the operator API without TCP sockets.

`cargo test --offline -p cv-control --bin cv-control first_control_raft_genesis_seeds_once -- --ignored`
uses TCP loopback for the first voter and verifies the durable restart path.

Run `cargo test --offline -p cv-control --test openbao_node_pki -- --ignored`
with `BAO_ADDR`, `BAO_TOKEN` and `BAO_CACERT` set for a disposable OpenBao
server. Its HTTPS listener must request TLS client certificates and leave
client authorization to cert auth. The Rust test creates isolated PKI and auth
mounts, exercises AppRole and certificate issuance and renewal, and removes its
resources afterward.
