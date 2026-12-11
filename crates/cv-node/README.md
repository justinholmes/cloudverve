# cv-node

The regional node agent loads TOML with `CV_NODE__` overrides. Its ordinary node
identity comes from `cv-node-pki` and registers through the control plane's registry
service. Each control endpoint supplies its address, expected registry node ID
and signed registry assignment ID. Registry calls and command decisions share
the last good endpoint and bounded per-endpoint backoff.

Configure `service_identity.client_id`, `issuer`, `issuer_ca` and
`token_endpoint` for the registered agent instance. Set `token_server.component`
and `token_server.assignment_id` to the issuer's signed certificate identity. The agent exchanges its
current leaf for a `cv:registry` token and replaces the token and channel as a
pair when the leaf renews.

Each `service_identity.command_cas` entry supplies `region`, `ca_pem`,
`component` (defaults to `control`), and the exact RPC names in `methods`. Command
callers present the `cloudverve-command` leaf with a `cv:node-agent` token.
The node asks the registry to authorize the exact caller, method and target
on each call and on every streamed message.

MetaStore uses a service-private `meta-peer` credential with the
`cloudverve-meta` marker. Keep that credential, its private key, and its
issuance and renewal access with the control-plane service user.

## Storage command service

The command listener also serves `NodeStorage/Execute` and
`NodeStorage/ValidateDrbd`. Allow each method explicitly on the dedicated
`storage-worker` command CA. The registry checks the worker's
`system.storage-worker` grant for the requested method and live target.

The Linux storage agent keeps its command journal and host state in a private
directory owned by the agent. At the default path, `/var/lib/cv-node/storage`,
startup creates the root-owned `/var/lib/cv-node` directory with mode `0755`
if needed and requires it to prohibit group and other writes. Startup creates
`storage` with mode `0700`. For a custom path, set an absolute path in
`storage.state_directory` or `CV_NODE__STORAGE__STATE_DIRECTORY` and provide a
parent on trusted local storage. Every path component must be a real directory.
If storage setup fails, authorized storage calls return `UNAVAILABLE` with
reason `cv.storage.node-state-unavailable`. The agent continues to serve
`Ping` and `Describe`.

Live storage commissioning remains closed. The binary starts without qualified
pools, assigned storage endpoints or a committed-intent authority.
See [block storage qualification](../../docs/block-storage-qualification.md).

## Recovery and deployment

Registry retirement fences the assignment on the registry and command services.
If the node had Raft membership, remove it. Remove every retired node's certificate
node ID from `meta.peer_identities` on all MetaStore nodes and restart them with the
updated configuration. Follow the [regional bootstrap and retirement procedure](../cv-control/BOOTSTRAP.md)
for OpenBao provisioning, credential scopes and retiring an assignment.

The built-in diagnostics are side-effect free. Workload mutations can use the
durable `cv_node::idempotency` journal. Open the journal in a trusted directory on
local storage. After authenticating and authorizing the call, pass its scoped key,
canonical arguments and a reconciliation hook that checks the workload's durable
state. A pending command can run again only when the hook confirms that its side
effect was never applied. Workload survival and reattachment across agent restart
will be tested in M7, when managed workloads exist.
